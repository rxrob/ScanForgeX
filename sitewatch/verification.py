from __future__ import annotations

import re
import shutil
import subprocess
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from sitewatch.assets import verification_status_label
from sitewatch.config import AppConfig
from sitewatch.db import utc_now


TXT_METHOD = "dns_txt"
FILE_METHOD = "file"
META_METHOD = "meta_tag"
AUTO_METHOD = "auto"
VERIFICATION_METHODS = [TXT_METHOD, FILE_METHOD, META_METHOD]


class VerificationMetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.token: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta" or self.token is not None:
            return
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        if attr_map.get("name", "").lower() == "sitewatch-verification":
            self.token = attr_map.get("content", "").strip()


class AssetVerificationService:
    def __init__(
        self,
        config: AppConfig,
        *,
        fetch_text: Callable[[str], str] | None = None,
        resolve_txt: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.config = config
        self._fetch_text = fetch_text or self._default_fetch_text
        self._resolve_txt = resolve_txt or self._default_resolve_txt

    def build_instructions(self, asset: dict[str, Any]) -> dict[str, Any]:
        root_hostname = str(asset.get("root_hostname") or asset.get("host") or "")
        token = str(asset.get("verification_token") or "")
        file_url = f"https://{root_hostname}/.well-known/sitewatch-verification.txt"
        return {
            "root_hostname": root_hostname,
            "token": token,
            "status": str(asset.get("verification_status") or "unverified"),
            "status_label": verification_status_label(asset.get("verification_status")),
            "methods": {
                TXT_METHOD: {
                    "label": "DNS TXT",
                    "record_name": f"_sitewatch-challenge.{root_hostname}",
                    "record_value": token,
                },
                FILE_METHOD: {
                    "label": "File",
                    "url": file_url,
                    "body": token,
                },
                META_METHOD: {
                    "label": "Meta tag",
                    "url": f"https://{root_hostname}/",
                    "tag": f'<meta name="sitewatch-verification" content="{token}">',
                },
            },
        }

    def verify(self, asset: dict[str, Any], method: str = AUTO_METHOD) -> dict[str, Any]:
        normalized_method = str(method or AUTO_METHOD).strip().lower() or AUTO_METHOD
        if normalized_method != AUTO_METHOD and normalized_method not in VERIFICATION_METHODS:
            raise ValueError(f"Unsupported verification method '{method}'.")

        methods = VERIFICATION_METHODS if normalized_method == AUTO_METHOD else [normalized_method]
        checks = [self._run_check(asset, item) for item in methods]
        checked_at = utc_now()
        for check in checks:
            if check["success"]:
                return {
                    "success": True,
                    "status": "verified",
                    "method": check["method"],
                    "checked_at": checked_at,
                    "error": "",
                    "checks": checks,
                }

        error_message = "Verification did not find the expected token."
        if checks:
            error_message = " | ".join(check["message"] for check in checks)
        return {
            "success": False,
            "status": "failed",
            "method": normalized_method if normalized_method != AUTO_METHOD else "",
            "checked_at": checked_at,
            "error": error_message,
            "checks": checks,
        }

    def _run_check(self, asset: dict[str, Any], method: str) -> dict[str, Any]:
        if method == TXT_METHOD:
            return self._check_dns_txt(asset)
        if method == FILE_METHOD:
            return self._check_file(asset)
        return self._check_meta_tag(asset)

    def _check_dns_txt(self, asset: dict[str, Any]) -> dict[str, Any]:
        root_hostname = str(asset.get("root_hostname") or asset.get("host") or "")
        token = str(asset.get("verification_token") or "")
        challenge_name = f"_sitewatch-challenge.{root_hostname}"
        try:
            records = self._resolve_txt(challenge_name)
        except Exception as exc:
            return {
                "method": TXT_METHOD,
                "success": False,
                "message": f"DNS TXT lookup failed for {challenge_name}: {exc}",
                "details": {"record_name": challenge_name},
            }
        if token in records:
            return {
                "method": TXT_METHOD,
                "success": True,
                "message": f"Found matching TXT token on {challenge_name}.",
                "details": {"record_name": challenge_name, "record_count": len(records)},
            }
        return {
            "method": TXT_METHOD,
            "success": False,
            "message": f"TXT record for {challenge_name} did not match the SiteWatch token.",
            "details": {"record_name": challenge_name, "records": records},
        }

    def _check_file(self, asset: dict[str, Any]) -> dict[str, Any]:
        root_hostname = str(asset.get("root_hostname") or asset.get("host") or "")
        token = str(asset.get("verification_token") or "")
        url = f"https://{root_hostname}/.well-known/sitewatch-verification.txt"
        try:
            body = self._fetch_text(url)
        except Exception as exc:
            return {
                "method": FILE_METHOD,
                "success": False,
                "message": f"File verification fetch failed for {url}: {exc}",
                "details": {"url": url},
            }

        lines = [line.strip() for line in body.splitlines() if line.strip()]
        if body.strip() == token or token in lines:
            return {
                "method": FILE_METHOD,
                "success": True,
                "message": f"Found matching token at {url}.",
                "details": {"url": url},
            }
        return {
            "method": FILE_METHOD,
            "success": False,
            "message": f"Verification file at {url} did not contain the SiteWatch token.",
            "details": {"url": url},
        }

    def _check_meta_tag(self, asset: dict[str, Any]) -> dict[str, Any]:
        root_hostname = str(asset.get("root_hostname") or asset.get("host") or "")
        token = str(asset.get("verification_token") or "")
        url = f"https://{root_hostname}/"
        try:
            body = self._fetch_text(url)
        except Exception as exc:
            return {
                "method": META_METHOD,
                "success": False,
                "message": f"Meta tag verification fetch failed for {url}: {exc}",
                "details": {"url": url},
            }

        parser = VerificationMetaParser()
        parser.feed(body)
        if parser.token == token:
            return {
                "method": META_METHOD,
                "success": True,
                "message": f"Found matching meta verification tag on {url}.",
                "details": {"url": url},
            }
        return {
            "method": META_METHOD,
            "success": False,
            "message": f"Meta verification tag on {url} did not match the SiteWatch token.",
            "details": {"url": url, "observed_token": parser.token or ""},
        }

    def _default_fetch_text(self, url: str) -> str:
        from sitewatch.assets import UnsafeTargetError, safe_urlopen
        request = Request(url, headers={"User-Agent": self.config.scan.user_agent})
        try:
            with safe_urlopen(request, timeout=self.config.scan.timeout_seconds) as response:
                return response.read(32_768).decode("utf-8", errors="replace")
        except HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code}") from exc
        except URLError as exc:
            raise RuntimeError(str(exc.reason)) from exc
        except UnsafeTargetError as exc:
            raise RuntimeError(f"Refusing to fetch verification target: {exc}") from exc

    @staticmethod
    def _default_resolve_txt(record_name: str) -> list[str]:
        # Preferred path: pure-Python resolver (dnspython). Works in any
        # environment without depending on system binaries like dig/nslookup.
        try:
            import dns.resolver  # type: ignore
            import dns.exception  # type: ignore
        except ImportError:
            dns = None  # type: ignore
        if dns is not None:
            try:
                resolver = dns.resolver.Resolver(configure=True)
                # Query public resolvers first (Cloudflare, then Google) for
                # consistent behavior across environments. Fall back to any
                # system-configured nameservers as additional candidates.
                system_ns = list(resolver.nameservers or [])
                preferred = ["1.1.1.1", "8.8.8.8"]
                resolver.nameservers = preferred + [ns for ns in system_ns if ns not in preferred]
                resolver.lifetime = 8.0
                resolver.timeout = 4.0
                answer = resolver.resolve(record_name, "TXT", raise_on_no_answer=True)
                values: list[str] = []
                for rdata in answer:
                    chunks = getattr(rdata, "strings", None)
                    if chunks:
                        values.append(b"".join(chunks).decode("utf-8", errors="replace"))
                    else:
                        values.append(str(rdata).strip('"'))
                return values
            except dns.resolver.NXDOMAIN as exc:  # type: ignore[attr-defined]
                raise RuntimeError(f"no DNS record found at {record_name} (NXDOMAIN)") from exc
            except dns.resolver.NoAnswer as exc:  # type: ignore[attr-defined]
                raise RuntimeError(f"no TXT records published at {record_name}") from exc
            except dns.resolver.NoNameservers as exc:  # type: ignore[attr-defined]
                raise RuntimeError(f"no DNS nameservers reachable for {record_name}") from exc
            except dns.exception.Timeout as exc:  # type: ignore[attr-defined]
                raise RuntimeError(f"DNS lookup timed out for {record_name}") from exc
            except Exception:
                # Unexpected dnspython error — fall through to legacy shell
                # resolvers as a last-resort recovery path.
                pass

        # Fallback path: shell out to dig/nslookup/host if dnspython is missing
        # or its query failed for an unexpected reason. This preserves the
        # original behavior on hosts where these utilities are present.
        dig = shutil.which("dig")
        if dig:
            return AssetVerificationService._parse_dig_output(
                subprocess.run(
                    [dig, "+short", "TXT", record_name],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                ).stdout
            )

        nslookup = shutil.which("nslookup")
        if nslookup:
            return AssetVerificationService._parse_nslookup_output(
                subprocess.run(
                    [nslookup, "-type=TXT", record_name],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                ).stdout
            )

        host = shutil.which("host")
        if host:
            return AssetVerificationService._parse_host_output(
                subprocess.run(
                    [host, "-t", "TXT", record_name],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                ).stdout
            )
        raise RuntimeError(
            "DNS resolver unavailable. Install the 'dnspython' Python package, "
            "or the 'dig', 'nslookup', or 'host' system utility."
        )

    @staticmethod
    def _parse_dig_output(stdout: str) -> list[str]:
        return [AssetVerificationService._strip_txt_quotes(line) for line in stdout.splitlines() if line.strip()]

    @staticmethod
    def _parse_nslookup_output(stdout: str) -> list[str]:
        values: list[str] = []
        for line in stdout.splitlines():
            if "text =" not in line:
                continue
            quoted = re.findall(r'"([^"]*)"', line)
            if quoted:
                values.append("".join(quoted))
        return values

    @staticmethod
    def _parse_host_output(stdout: str) -> list[str]:
        values: list[str] = []
        for line in stdout.splitlines():
            quoted = re.findall(r'"([^"]*)"', line)
            if quoted:
                values.append("".join(quoted))
        return values

    @staticmethod
    def _strip_txt_quotes(value: str) -> str:
        quoted = re.findall(r'"([^"]*)"', value)
        if quoted:
            return "".join(quoted)
        return value.strip()
