from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class ScanSettings:
    max_pages: int
    timeout_seconds: int
    passive_max_runtime_seconds: int
    user_agent: str


@dataclass(slots=True)
class ScannerToolSettings:
    nuclei_path: str
    testssl_path: str
    nuclei_timeout_seconds: int
    nuclei_full_timeout_seconds: int
    testssl_timeout_seconds: int
    testssl_full_timeout_seconds: int
    nuclei_templates: list[str]
    nuclei_full_templates: list[str]
    nuclei_rate_limit: int
    nuclei_concurrency: int
    nuclei_bulk_size: int
    # Substring patterns; any template path that contains one of these
    # is dropped from the effective template set. Used to keep noisy or
    # privacy-sensitive checks (origin-ip, technology fingerprinting) out
    # of routine scans.
    nuclei_excluded_template_patterns: list[str]
    # Max number of templates per nuclei invocation. The scanner splits the
    # full template list into batches of this size and runs them
    # sequentially against a shared time budget so a single slow template
    # category cannot block the rest of the scan.
    nuclei_batch_size: int


@dataclass(slots=True)
class QueueSettings:
    max_concurrent_scans: int
    max_queued_scans: int
    per_asset_cooldown_seconds: int
    per_asset_window_seconds: int
    per_asset_max_submissions: int
    per_user_window_seconds: int
    per_user_max_submissions: int
    queued_scan_ttl_seconds: int
    running_scan_grace_seconds: int
    watchdog_interval_seconds: int


@dataclass(slots=True)
class ScanPolicy:
    require_verified: bool
    max_runtime_seconds: int


@dataclass(slots=True)
class ScanPolicySettings:
    passive: ScanPolicy
    quick: ScanPolicy
    full: ScanPolicy

    def get(self, name: str) -> ScanPolicy:
        if name == "full":
            return self.full
        if name == "quick":
            return self.quick
        return self.passive


@dataclass(slots=True)
class AppConfig:
    base_dir: Path
    app_name: str
    host: str
    port: int
    database_path: Path
    log_path: Path
    allowlist_hosts: list[str]
    test_target_url: str
    scan: ScanSettings
    queue: QueueSettings
    scan_policies: ScanPolicySettings
    scanner_tools: ScannerToolSettings

    def is_host_allowed(self, host: str | None) -> bool:
        if not host:
            return False

        candidate = host.lower().rstrip(".")
        for allowed in self.allowlist_hosts:
            allowed_host = allowed.lower().rstrip(".")
            if candidate == allowed_host:
                return True
            if candidate.endswith(f".{allowed_host}"):
                return True
        return False

    def allow_host_runtime(self, host: str | None) -> bool:
        """Add a host to the in-memory allowlist (not persisted to config.json).

        Used when a user creates an asset with an explicit ownership
        attestation — the attestation + downstream verification flow is the
        authorization gate, so the legacy admin-curated allowlist must not
        block self-serve onboarding. Returns True if the host was newly
        added, False if it was already covered.
        """
        if not host:
            return False
        candidate = host.lower().rstrip(".")
        if not candidate:
            return False
        if self.is_host_allowed(candidate):
            return False
        self.allowlist_hosts.append(candidate)
        return True


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            merged[key] = _deep_merge(base[key], value)
        else:
            merged[key] = value
    return merged


def load_config(base_dir: Path) -> AppConfig:
    default_data = {
        "app_name": "SiteWatch",
        "host": "0.0.0.0",
        "port": 8080,
        "database_path": "sitewatch.db",
        "log_path": "sitewatch.log",
        "allowlist_hosts": ["localhost", "127.0.0.1", "example.com"],
        "test_target_url": "https://example.com",
        "scan": {
            "max_pages": 8,
            "timeout_seconds": 10,
            "passive_max_runtime_seconds": 90,
            "user_agent": "SiteWatch/0.1 (+authorized-security-assessment)",
        },
        "queue": {
            "max_concurrent_scans": 1,
            "max_queued_scans": 4,
            "per_asset_cooldown_seconds": 15,
            "per_asset_window_seconds": 600,
            "per_asset_max_submissions": 4,
            "per_user_window_seconds": 600,
            "per_user_max_submissions": 10,
            "queued_scan_ttl_seconds": 900,
            "running_scan_grace_seconds": 20,
            "watchdog_interval_seconds": 10,
        },
        "scan_policies": {
            "passive": {
                "require_verified": False,
                "max_runtime_seconds": 90,
            },
            "quick": {
                "require_verified": True,
                "max_runtime_seconds": 300,
            },
            "full": {
                "require_verified": True,
                "max_runtime_seconds": 600,
            },
        },
        "scanner_tools": {
            "nuclei_path": "nuclei",
            "testssl_path": "tools/testssl.sh/testssl.sh",
            "nuclei_timeout_seconds": 300,
            "nuclei_full_timeout_seconds": 480,
            "testssl_timeout_seconds": 300,
            "testssl_full_timeout_seconds": 600,
            "nuclei_templates": [
                "ssl/deprecated-tls.yaml",
                "ssl/detect-ssl-issuer.yaml",
                "ssl/insecure-cipher-suite-detect.yaml",
                "ssl/tls-version.yaml",
                "ssl/weak-cipher-suites.yaml",
                "http/misconfiguration/http-missing-security-headers.yaml",
                "http/misconfiguration/https-to-http-redirect.yaml",
            ],
            "nuclei_full_templates": [
                "ssl/expired-ssl.yaml",
                "ssl/mismatched-ssl-certificate.yaml",
                "ssl/revoked-ssl-certificate.yaml",
                "ssl/self-signed-ssl.yaml",
                "ssl/ssl-dns-names.yaml",
                "ssl/untrusted-root-certificate.yaml",
                "ssl/wildcard-tls.yaml",
            ],
            "nuclei_rate_limit": 10,
            "nuclei_concurrency": 4,
            "nuclei_bulk_size": 1,
            "nuclei_excluded_template_patterns": [
                "origin-ip",
                "/technologies/",
                "technologies.yaml",
            ],
            "nuclei_batch_size": 6,
        },
    }
    config_path = base_dir / "config.json"
    user_data: dict[str, Any] = {}
    if config_path.exists():
        user_data = json.loads(config_path.read_text(encoding="utf-8"))
    merged = _deep_merge(default_data, user_data)

    env_port = os.environ.get("PORT")
    if env_port:
        merged["port"] = int(env_port)

    return AppConfig(
        base_dir=base_dir.resolve(),
        app_name=str(merged["app_name"]),
        host=str(merged["host"]),
        port=int(merged["port"]),
        database_path=(base_dir / str(merged["database_path"])).resolve(),
        log_path=(base_dir / str(merged["log_path"])).resolve(),
        allowlist_hosts=[str(host) for host in merged.get("allowlist_hosts", [])],
        test_target_url=str(merged["test_target_url"]),
        scan=ScanSettings(
            max_pages=int(merged["scan"]["max_pages"]),
            timeout_seconds=int(merged["scan"]["timeout_seconds"]),
            passive_max_runtime_seconds=int(merged["scan"]["passive_max_runtime_seconds"]),
            user_agent=str(merged["scan"]["user_agent"]),
        ),
        queue=QueueSettings(
            max_concurrent_scans=int(merged["queue"]["max_concurrent_scans"]),
            max_queued_scans=int(merged["queue"]["max_queued_scans"]),
            per_asset_cooldown_seconds=int(merged["queue"]["per_asset_cooldown_seconds"]),
            per_asset_window_seconds=int(merged["queue"]["per_asset_window_seconds"]),
            per_asset_max_submissions=int(merged["queue"]["per_asset_max_submissions"]),
            per_user_window_seconds=int(merged["queue"]["per_user_window_seconds"]),
            per_user_max_submissions=int(merged["queue"]["per_user_max_submissions"]),
            queued_scan_ttl_seconds=int(merged["queue"]["queued_scan_ttl_seconds"]),
            running_scan_grace_seconds=int(merged["queue"]["running_scan_grace_seconds"]),
            watchdog_interval_seconds=int(merged["queue"]["watchdog_interval_seconds"]),
        ),
        scan_policies=ScanPolicySettings(
            passive=ScanPolicy(
                require_verified=bool(merged["scan_policies"]["passive"]["require_verified"]),
                max_runtime_seconds=int(merged["scan_policies"]["passive"]["max_runtime_seconds"]),
            ),
            quick=ScanPolicy(
                require_verified=bool(merged["scan_policies"]["quick"]["require_verified"]),
                max_runtime_seconds=int(merged["scan_policies"]["quick"]["max_runtime_seconds"]),
            ),
            full=ScanPolicy(
                require_verified=bool(merged["scan_policies"]["full"]["require_verified"]),
                max_runtime_seconds=int(merged["scan_policies"]["full"]["max_runtime_seconds"]),
            ),
        ),
        scanner_tools=ScannerToolSettings(
            nuclei_path=str(merged["scanner_tools"]["nuclei_path"]),
            testssl_path=str(merged["scanner_tools"]["testssl_path"]),
            nuclei_timeout_seconds=int(merged["scanner_tools"]["nuclei_timeout_seconds"]),
            nuclei_full_timeout_seconds=int(merged["scanner_tools"]["nuclei_full_timeout_seconds"]),
            testssl_timeout_seconds=int(merged["scanner_tools"]["testssl_timeout_seconds"]),
            testssl_full_timeout_seconds=int(merged["scanner_tools"]["testssl_full_timeout_seconds"]),
            nuclei_templates=[str(item) for item in merged["scanner_tools"]["nuclei_templates"]],
            nuclei_full_templates=[str(item) for item in merged["scanner_tools"]["nuclei_full_templates"]],
            nuclei_rate_limit=int(merged["scanner_tools"]["nuclei_rate_limit"]),
            nuclei_concurrency=int(merged["scanner_tools"]["nuclei_concurrency"]),
            nuclei_bulk_size=int(merged["scanner_tools"]["nuclei_bulk_size"]),
            nuclei_excluded_template_patterns=[
                str(item) for item in merged["scanner_tools"].get("nuclei_excluded_template_patterns", [])
            ],
            nuclei_batch_size=max(1, int(merged["scanner_tools"].get("nuclei_batch_size", 6))),
        ),
    )
