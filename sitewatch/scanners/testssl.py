from __future__ import annotations

import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from sitewatch.config import AppConfig
from sitewatch.scanners.base import Scanner
from sitewatch.scanners.models import (
    ScanArtifact,
    ScanError,
    ScanResult,
    ScannerExecutionError,
    ScannerSkippedError,
    UnifiedFinding,
    finding_fingerprint,
    normalize_scan_result,
)


from sitewatch.scanners.models import ScannerCancelledError
from sitewatch.scanners.subprocess_runner import SafeSubprocessRunner, SubprocessExecutionError
from sitewatch.scanners.tooling import resolve_configured_tool


# testssl.sh shells out to these utilities. If any are missing we cannot
# produce a meaningful scan, so we surface a structured `skipped` result
# instead of letting testssl emit a cryptic error mid-run.
_TESTSSL_REQUIRED_BINARIES = ("hexdump", "dig", "openssl")


class TestsslScanner(Scanner):
    scanner_id = "testssl"
    display_name = "testssl.sh"
    description = "Run passive-safe TLS checks with testssl.sh and normalize JSON findings."
    safe_by_default = True

    def __init__(self, config: AppConfig, runner: SafeSubprocessRunner | None = None) -> None:
        self.config = config
        self.runner = runner or SafeSubprocessRunner()

    def is_available(self) -> bool:
        return self._resolved_executable() is not None

    def path_hint(self) -> str:
        return self.config.scanner_tools.testssl_path

    def resolved_path(self) -> str:
        return self._resolved_executable() or ""

    def install_guides(self) -> dict[str, list[str]]:
        return {
            "macos": ["git clone --depth 1 https://github.com/testssl/testssl.sh.git --branch 3.3dev"],
            "linux": ["git clone --depth 1 https://github.com/testssl/testssl.sh.git --branch 3.3dev"],
        }

    def source_links(self) -> list[dict[str, str]]:
        return [
            {
                "label": "testssl.sh README",
                "url": "https://github.com/testssl/testssl.sh",
            }
        ]

    def notes(self) -> list[str]:
        return [
            "After cloning, point `scanner_tools.testssl_path` at the script, for example `tools/testssl.sh/testssl.sh`.",
            "The default SiteWatch profile runs a focused TLS protocol sweep to keep live validation fast and passive-safe.",
        ]

    def supported_modes(self) -> list[str]:
        return ["quick", "full"]

    def mode_descriptions(self) -> dict[str, str]:
        return {
            "quick": "Focused TLS protocol sweep with passive-safe defaults.",
            "full": "Expanded TLS review with server defaults and header checks.",
        }

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        if mode == "full":
            return self.config.scanner_tools.testssl_full_timeout_seconds
        return self.config.scanner_tools.testssl_timeout_seconds

    def run(self, asset: dict[str, Any], mode: str = "quick") -> ScanResult:
        executable = self._resolved_executable()
        if not executable:
            raise ScannerSkippedError(
                "testssl.sh is not installed or not available at the configured path.",
                code="binary_missing",
                category="prerequisite",
                phase="preflight",
                details={"path_hint": self.config.scanner_tools.testssl_path},
            )

        missing = self._missing_dependencies()
        if missing:
            raise ScannerSkippedError(
                (
                    "testssl.sh requires the following system utilities which are not "
                    f"installed: {', '.join(missing)}. Install them on the host (e.g. "
                    "util-linux for `hexdump`, dnsutils/bind for `dig`)."
                ),
                code="dependency_missing",
                category="prerequisite",
                phase="preflight",
                details={"missing": list(missing)},
            )

        with TemporaryDirectory(prefix="sitewatch-testssl-") as tmpdir:
            output_path = Path(tmpdir) / "testssl.json"
            args = self._build_args(executable, asset["base_url"], output_path, mode)
            try:
                execution = self.runner.run(
                    args,
                    timeout_seconds=self.max_runtime_seconds(mode),
                    env={"OFFENSIVE": "false"},
                )
            except SubprocessExecutionError as exc:
                if exc.cancelled:
                    # Operator cancel — surface the standardized signal so
                    # ScanManager writes `cancelled` rather than `failed`.
                    raise ScannerCancelledError("testssl scan cancelled by operator") from exc
                raw_output = output_path.read_text(encoding="utf-8") if output_path.exists() else ""
                artifacts = self._build_artifacts(raw_output, exc.command, exc.stdout, exc.stderr, exc.returncode, exc.duration_ms)
                raise ScannerExecutionError(
                    str(exc),
                    normalize_scan_result(
                        ScanResult(
                            scanner=self.scanner_id,
                            mode=mode,
                            artifacts=artifacts,
                            errors=[
                                ScanError(
                                    code="tool_timeout" if exc.timed_out else "tool_execution_failed",
                                    message=str(exc),
                                    category="scanner",
                                    phase="execution",
                                    retryable=bool(exc.timed_out),
                                    details={"returncode": exc.returncode, "duration_ms": exc.duration_ms},
                                )
                            ],
                        ),
                        scanner=self.scanner_id,
                        mode=mode,
                    ),
                    code="tool_timeout" if exc.timed_out else "tool_execution_failed",
                    category="scanner",
                    phase="execution",
                    retryable=bool(exc.timed_out),
                ) from exc
            raw_output = output_path.read_text(encoding="utf-8") if output_path.exists() else ""
        artifacts = self._build_artifacts(
            raw_output,
            execution.args,
            execution.stdout,
            execution.stderr,
            execution.returncode,
            execution.duration_ms,
        )

        if execution.returncode != 0:
            raise ScannerExecutionError(
                execution.stderr.strip()
                or execution.stdout.strip()
                or f"testssl.sh exited with code {execution.returncode}.",
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        artifacts=artifacts,
                        errors=[
                            ScanError(
                                code="non_zero_exit",
                                message=execution.stderr.strip()
                                or execution.stdout.strip()
                                or f"testssl.sh exited with code {execution.returncode}.",
                                category="scanner",
                                phase="execution",
                                details={"returncode": execution.returncode},
                            )
                        ],
                    ),
                    scanner=self.scanner_id,
                    mode=mode,
                ),
                code="non_zero_exit",
                category="scanner",
                phase="execution",
            )

        try:
            findings = parse_testssl_json(raw_output, str(asset["base_url"]))
        except Exception as exc:
            raise ScannerExecutionError(
                f"Failed to parse testssl.sh output: {exc}",
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        artifacts=artifacts,
                        errors=[
                            ScanError(
                                code="parse_failure",
                                message=f"Failed to parse testssl.sh output: {exc}",
                                category="parser",
                                phase="parse",
                            )
                        ],
                    ),
                    scanner=self.scanner_id,
                    mode=mode,
                ),
                code="parse_failure",
                category="parser",
                phase="parse",
            ) from exc
        return normalize_scan_result(
            ScanResult(scanner=self.scanner_id, mode=mode, findings=findings, artifacts=artifacts),
            scanner=self.scanner_id,
            mode=mode,
        )

    def _resolved_executable(self) -> str | None:
        return resolve_configured_tool(self.config.scanner_tools.testssl_path, self.config.base_dir)

    @staticmethod
    def _missing_dependencies() -> list[str]:
        return [name for name in _TESTSSL_REQUIRED_BINARIES if shutil.which(name) is None]

    def _build_artifacts(
        self,
        raw_output: str,
        args: list[str],
        stdout: str,
        stderr: str,
        returncode: int | None,
        duration_ms: int,
    ) -> list[ScanArtifact]:
        artifacts = [
            ScanArtifact(
                scanner=self.scanner_id,
                artifact_type="raw-results",
                label="testssl-json",
                content_type="application/json",
                body=raw_output,
                metadata={"args": list(args), "returncode": returncode},
            ),
            ScanArtifact(
                scanner=self.scanner_id,
                artifact_type="stdout",
                label="testssl-stdout",
                content_type="text/plain",
                body=stdout,
                metadata={"duration_ms": duration_ms, "returncode": returncode},
            ),
        ]
        if stderr.strip():
            artifacts.append(
                ScanArtifact(
                    scanner=self.scanner_id,
                    artifact_type="stderr",
                    label="testssl-stderr",
                    content_type="text/plain",
                    body=stderr,
                    metadata={"duration_ms": duration_ms, "returncode": returncode},
                )
            )
        return artifacts

    @staticmethod
    def _build_args(executable: str, target_url: str, output_path: Path, mode: str) -> list[str]:
        args = [
            executable,
            "--quiet",
            "--color",
            "0",
            "--warnings",
            "batch",
            "--severity",
            "LOW",
            "--ids-friendly",
            "--ip",
            "one",
            "--protocols",
            "--jsonfile",
            str(output_path),
            str(target_url),
        ]
        if mode == "full":
            args[12:12] = ["--server-defaults", "--headers"]
        return args


IGNORED_TESTSSL_IDS = {
    "engine_problem",
    "scanproblem",
    "scantime",
}


def parse_testssl_json(raw_output: str, default_url: str) -> list[UnifiedFinding]:
    if not raw_output.strip():
        return []

    payload = json.loads(raw_output)
    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict):
        entries = payload.get("scanResult") or payload.get("findings") or [payload]
    else:
        entries = []

    findings: list[UnifiedFinding] = []
    seen: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        if "service" in item and not item.get("id"):
            continue
        raw_id = str(item.get("id") or "").strip()
        if raw_id.lower() in IGNORED_TESTSSL_IDS:
            continue

        severity = _normalize_testssl_severity(item.get("severity"))
        if severity is None:
            continue

        rule_id = f"testssl.{raw_id or 'finding'}"
        title = _humanize_testssl_title(str(item.get("id") or item.get("finding") or "TLS finding"))
        description = str(item.get("finding") or "testssl.sh reported a TLS finding.")
        evidence_bits = []
        if item.get("cve"):
            evidence_bits.append(str(item["cve"]))
        if item.get("cwe"):
            evidence_bits.append(str(item["cwe"]))
        if item.get("hint"):
            evidence_bits.append(str(item["hint"]))
        evidence = " | ".join(evidence_bits)
        recommendation = (
            "Review the TLS configuration that triggered this result and harden the service accordingly."
        )
        finding = UnifiedFinding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            url=str(default_url),
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            source="testssl.sh",
            scanner="testssl",
            category="tls",
            metadata={
                "raw_id": item.get("id"),
                "raw_severity": item.get("severity"),
                "cve": item.get("cve"),
                "cwe": item.get("cwe"),
                "fingerprint_context": {
                    "location": str(default_url),
                    "parameter": item.get("id"),
                },
            },
            confidence="high" if severity in {"critical", "high"} else "medium",
            remediation=recommendation,
        )
        fingerprint = finding_fingerprint(
            scanner=finding.scanner,
            rule_id=finding.rule_id,
            url=finding.url,
            title=finding.title,
            category=finding.category,
            metadata=finding.metadata,
        )
        finding.fingerprint = fingerprint
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        findings.append(finding)

    return findings


def _normalize_testssl_severity(value: Any) -> str | None:
    normalized = str(value or "").strip().lower()
    if normalized in {"critical", "high", "medium", "low", "info"}:
        return normalized
    if normalized in {"ok", ""}:
        return None
    if normalized in {"warn", "fatal"}:
        return "info"
    return "info"


def _humanize_testssl_title(value: str) -> str:
    cleaned = value.replace("_", " ").replace("-", " ").strip()
    return cleaned[:1].upper() + cleaned[1:] if cleaned else "TLS finding"
