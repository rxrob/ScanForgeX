from __future__ import annotations

import json
import threading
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
from sitewatch.scanners.subprocess_runner import SafeSubprocessRunner, SubprocessExecutionError
from sitewatch.scanners.tooling import resolve_configured_tool


_TEMPLATE_BOOTSTRAP_TIMEOUT_SECONDS = 120


class NucleiScanner(Scanner):
    # Process-wide cache so we only attempt the (slow) template download
    # once per running process. Keyed by templates root path so test
    # isolation with different base_dirs still works.
    _bootstrap_lock = threading.Lock()
    _bootstrap_state: dict[str, tuple[bool, str]] = {}
    scanner_id = "nuclei"
    display_name = "Nuclei"
    description = "Run conservative Nuclei templates and normalize JSONL findings."
    safe_by_default = True

    def __init__(self, config: AppConfig, runner: SafeSubprocessRunner | None = None) -> None:
        self.config = config
        self.runner = runner or SafeSubprocessRunner()

    def is_available(self) -> bool:
        return self._resolved_executable() is not None

    def path_hint(self) -> str:
        return self.config.scanner_tools.nuclei_path

    def resolved_path(self) -> str:
        return self._resolved_executable() or ""

    def install_guides(self) -> dict[str, list[str]]:
        return {
            "macos": ["brew install nuclei"],
            "linux": ["go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
        }

    def source_links(self) -> list[dict[str, str]]:
        return [
            {
                "label": "Nuclei install docs",
                "url": "https://docs.projectdiscovery.io/opensource/nuclei/install",
            }
        ]

    def notes(self) -> list[str]:
        return [
            "If templates are missing locally, run `nuclei -update-templates` once before your first live scan.",
        ]

    def supported_modes(self) -> list[str]:
        return ["quick", "full"]

    def mode_descriptions(self) -> dict[str, str]:
        return {
            "quick": "Focused SSL and HTTP hygiene templates for fast repeatable checks.",
            "full": "Expanded SSL certificate coverage plus the quick template set.",
        }

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        if mode == "full":
            return self.config.scanner_tools.nuclei_full_timeout_seconds
        return self.config.scanner_tools.nuclei_timeout_seconds

    def run(self, asset: dict[str, Any], mode: str = "quick") -> ScanResult:
        executable = self._resolved_executable()
        if not executable:
            raise ScannerSkippedError(
                "Nuclei binary is not installed or not available at the configured path.",
                code="binary_missing",
                category="prerequisite",
                phase="preflight",
                details={"path_hint": self.config.scanner_tools.nuclei_path},
            )

        self._ensure_templates_available(executable)

        discovered_urls = asset.get("discovered_urls") or []

        with TemporaryDirectory(prefix="sitewatch-nuclei-") as tmpdir:
            output_path = Path(tmpdir) / "nuclei.jsonl"
            url_list_path = None
            if discovered_urls:
                url_list_path = Path(tmpdir) / "targets.txt"
                url_list_path.write_text("\n".join(discovered_urls), encoding="utf-8")
            args = self._build_args(executable, asset["base_url"], output_path, mode, url_list_path=url_list_path)
            try:
                execution = self.runner.run(
                    args,
                    timeout_seconds=self.max_runtime_seconds(mode),
                    env=self._runtime_env(),
                )
            except SubprocessExecutionError as exc:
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
            combined_output = f"{execution.stdout}\n{execution.stderr}".lower()
            if "no templates provided for scan" in combined_output:
                message = "Nuclei templates are not installed locally. Run `nuclei -update-templates` once."
            else:
                message = (
                    execution.stderr.strip()
                    or execution.stdout.strip()
                    or f"Nuclei exited with code {execution.returncode}."
                )
            raise ScannerExecutionError(
                message,
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        artifacts=artifacts,
                        errors=[
                            ScanError(
                                code="non_zero_exit",
                                message=message,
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
            findings = parse_nuclei_jsonl(raw_output)
        except Exception as exc:
            raise ScannerExecutionError(
                f"Failed to parse Nuclei output: {exc}",
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        artifacts=artifacts,
                        errors=[
                            ScanError(
                                code="parse_failure",
                                message=f"Failed to parse Nuclei output: {exc}",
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

    def _templates_root(self) -> Path:
        return self.config.base_dir / ".sitewatch-runtime" / "nuclei" / "home" / "nuclei-templates"

    @staticmethod
    def _templates_root_has_yaml(root: Path) -> bool:
        if not root.exists():
            return False
        try:
            for entry in root.rglob("*.yaml"):
                if entry.is_file():
                    return True
        except OSError:
            return False
        return False

    def _ensure_templates_available(self, executable: str) -> None:
        """Ensure the nuclei template bundle is present locally. If missing,
        run `nuclei -update-templates` once per process. Raises
        `ScannerSkippedError` if templates remain unavailable so the scan is
        recorded as `skipped` (not `failed`) with a clear, structured reason.
        """
        templates_root = self._templates_root()
        cache_key = str(templates_root)

        with self._bootstrap_lock:
            cached = self._bootstrap_state.get(cache_key)
            if cached is not None:
                ok, reason = cached
                if ok:
                    return
                raise ScannerSkippedError(
                    reason,
                    code="templates_unavailable",
                    category="prerequisite",
                    phase="preflight",
                    details={"templates_root": cache_key},
                )

            if self._templates_root_has_yaml(templates_root):
                self._bootstrap_state[cache_key] = (True, "")
                return

            templates_root.parent.mkdir(parents=True, exist_ok=True)
            try:
                execution = self.runner.run(
                    [
                        executable,
                        "-update-templates",
                        "-duc",
                        "-silent",
                    ],
                    timeout_seconds=_TEMPLATE_BOOTSTRAP_TIMEOUT_SECONDS,
                    env=self._runtime_env(),
                )
            except SubprocessExecutionError as exc:
                reason = (
                    "Nuclei template bootstrap timed out after "
                    f"{_TEMPLATE_BOOTSTRAP_TIMEOUT_SECONDS}s. "
                    "Run `nuclei -update-templates` manually on the host."
                )
                self._bootstrap_state[cache_key] = (False, reason)
                raise ScannerSkippedError(
                    reason,
                    code="templates_unavailable",
                    category="prerequisite",
                    phase="preflight",
                    details={
                        "templates_root": cache_key,
                        "stderr_tail": (exc.stderr or "")[-200:],
                    },
                ) from exc
            except RuntimeError as exc:
                reason = f"Nuclei template bootstrap could not start: {exc}"
                self._bootstrap_state[cache_key] = (False, reason)
                raise ScannerSkippedError(
                    reason,
                    code="templates_unavailable",
                    category="prerequisite",
                    phase="preflight",
                    details={"templates_root": cache_key},
                ) from exc

            if not self._templates_root_has_yaml(templates_root):
                stderr_tail = (execution.stderr or "")[-200:]
                stdout_tail = (execution.stdout or "")[-200:]
                reason = (
                    "Nuclei template bootstrap completed but no templates were found at "
                    f"{templates_root}. Run `nuclei -update-templates` manually. "
                    f"stderr={stderr_tail} stdout={stdout_tail}"
                )
                self._bootstrap_state[cache_key] = (False, reason)
                raise ScannerSkippedError(
                    reason,
                    code="templates_unavailable",
                    category="prerequisite",
                    phase="preflight",
                    details={
                        "templates_root": cache_key,
                        "returncode": execution.returncode,
                    },
                )

            self._bootstrap_state[cache_key] = (True, "")

    def _resolved_executable(self) -> str | None:
        return resolve_configured_tool(self.config.scanner_tools.nuclei_path, self.config.base_dir)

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
                label="nuclei-jsonl",
                content_type="application/x-ndjson",
                body=raw_output,
                metadata={"args": list(args), "returncode": returncode},
            ),
            ScanArtifact(
                scanner=self.scanner_id,
                artifact_type="stdout",
                label="nuclei-stdout",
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
                    label="nuclei-stderr",
                    content_type="text/plain",
                    body=stderr,
                    metadata={"duration_ms": duration_ms, "returncode": returncode},
                )
            )
        return artifacts

    def _build_args(
        self,
        executable: str,
        target_url: str,
        output_path: Path,
        mode: str,
        *,
        url_list_path: Path | None = None,
    ) -> list[str]:
        args = [
            executable,
        ]
        if url_list_path and url_list_path.exists():
            args.extend(["-l", str(url_list_path)])
        else:
            args.extend(["-u", str(target_url)])
        # `-timeout` in nuclei is the PER-REQUEST timeout (default 10s), not
        # the overall scan budget. Previously we were passing the entire scan
        # budget (300-480s), which let a single slow template hang the whole
        # scan and trigger our outer SafeSubprocessRunner timeout. Use a
        # fixed sensible per-request value; the overall scan runtime is
        # bounded by the runner's `timeout_seconds` (max_runtime_seconds(mode)).
        per_request_timeout = 10
        args.extend([
            "-jle",
            str(output_path),
            "-duc",
            "-or",
            "-ot",
            "-rl",
            str(self.config.scanner_tools.nuclei_rate_limit),
            "-c",
            str(self.config.scanner_tools.nuclei_concurrency),
            "-bs",
            str(self.config.scanner_tools.nuclei_bulk_size),
            "-timeout",
            str(per_request_timeout),
            "-retries",
            "0",
            "-nc",
            "-no-interactsh",
        ])
        for template in self._templates_for_mode(mode):
            args.extend(["-t", self._resolve_template_path(template)])
        return args

    def _templates_for_mode(self, mode: str) -> list[str]:
        templates = list(self.config.scanner_tools.nuclei_templates)
        if mode == "full":
            for template in self.config.scanner_tools.nuclei_full_templates:
                if template not in templates:
                    templates.append(template)
        return templates

    def _runtime_env(self) -> dict[str, str]:
        runtime_root = self.config.base_dir / ".sitewatch-runtime" / "nuclei"
        home_dir = runtime_root / "home"
        config_dir = runtime_root / "config"
        cache_dir = runtime_root / "cache"
        for path in (home_dir, config_dir, cache_dir):
            path.mkdir(parents=True, exist_ok=True)
        return {
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(config_dir),
            "XDG_CACHE_HOME": str(cache_dir),
        }

    def _resolve_template_path(self, template: str) -> str:
        candidate = Path(template).expanduser()
        if candidate.is_absolute():
            return str(candidate)

        template_root = self.config.base_dir / ".sitewatch-runtime" / "nuclei" / "home" / "nuclei-templates"
        resolved = (template_root / candidate).resolve()
        if resolved.exists():
            return str(resolved)
        return template


def parse_nuclei_jsonl(raw_output: str) -> list[UnifiedFinding]:
    findings: list[UnifiedFinding] = []
    seen: set[str] = set()

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        payload = json.loads(line)
        info = payload.get("info") or {}
        classification = info.get("classification") or {}
        severity = _normalize_severity(info.get("severity") or payload.get("severity"))
        matched_url = (
            payload.get("matched-at")
            or payload.get("matched")
            or payload.get("host")
            or payload.get("url")
            or ""
        )
        rule_id = str(payload.get("template-id") or payload.get("templateID") or "nuclei.finding")
        title = str(info.get("name") or rule_id)
        description = str(info.get("description") or "Nuclei reported a template match.")
        extracted = payload.get("extracted-results") or payload.get("extractedResults") or []
        matcher_name = str(payload.get("matcher-name") or payload.get("matcherName") or "")
        evidence_parts = []
        if matcher_name:
            evidence_parts.append(f"matcher={matcher_name}")
        if extracted:
            evidence_parts.append(
                "results=" + ", ".join(str(item) for item in extracted[:5])
            )
        if payload.get("curl-command"):
            evidence_parts.append(str(payload["curl-command"]))
        evidence = " | ".join(part for part in evidence_parts)
        references = info.get("reference") or []
        recommendation = "Review the matched Nuclei template and remediate the exposed condition."
        if references:
            recommendation = f"{recommendation} Reference: {references[0]}"

        finding = UnifiedFinding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            url=str(matched_url),
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            source="nuclei",
            scanner="nuclei",
            category=str(payload.get("type") or "template-match"),
            metadata={
                "template_url": payload.get("template-url"),
                "matcher_name": matcher_name,
                "references": references,
                "classification": classification,
                "tags": info.get("tags") or [],
                "fingerprint_context": {
                    "matcher": matcher_name,
                    "location": payload.get("matched-at") or payload.get("host") or payload.get("url") or "",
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


def _normalize_severity(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    if normalized in {"critical", "high", "medium", "low", "info"}:
        return normalized
    return "info"
