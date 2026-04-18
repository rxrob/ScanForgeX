from __future__ import annotations

import json
import logging
import threading
import time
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


_TEMPLATE_BOOTSTRAP_TIMEOUT_SECONDS = 120
_MIN_BATCH_BUDGET_SECONDS = 8

_logger = logging.getLogger("sitewatch.scanners.nuclei")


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
        templates = self._templates_for_mode(mode)
        if not templates:
            return normalize_scan_result(
                ScanResult(
                    scanner=self.scanner_id,
                    mode=mode,
                    findings=[],
                    artifacts=[],
                    errors=[
                        ScanError(
                            code="no_templates_configured",
                            message="No Nuclei templates remained after applying the exclusion filter.",
                            category="scanner",
                            phase="preflight",
                        )
                    ],
                ),
                scanner=self.scanner_id,
                mode=mode,
            )

        batch_size = max(1, self.config.scanner_tools.nuclei_batch_size)
        batches = [templates[i:i + batch_size] for i in range(0, len(templates), batch_size)]
        total_budget = self.max_runtime_seconds(mode)
        per_batch_cap = max(_MIN_BATCH_BUDGET_SECONDS, total_budget // max(1, len(batches)))

        combined_jsonl: list[str] = []
        combined_stdout: list[str] = []
        combined_stderr: list[str] = []
        combined_args: list[str] = []
        last_returncode: int | None = None
        partial_errors: list[ScanError] = []
        first_args: list[str] = []
        started = time.monotonic()
        completed_batches = 0
        skipped_batches = 0

        with TemporaryDirectory(prefix="sitewatch-nuclei-") as tmpdir:
            url_list_path: Path | None = None
            if discovered_urls:
                url_list_path = Path(tmpdir) / "targets.txt"
                url_list_path.write_text("\n".join(discovered_urls), encoding="utf-8")

            for batch_index, batch in enumerate(batches):
                elapsed = time.monotonic() - started
                remaining = total_budget - elapsed
                if remaining < _MIN_BATCH_BUDGET_SECONDS:
                    skipped_batches = len(batches) - batch_index
                    partial_errors.append(
                        ScanError(
                            code="batch_budget_exhausted",
                            message=(
                                f"Stopped after {batch_index}/{len(batches)} batches — "
                                f"only {remaining:.1f}s remained of {total_budget}s scan budget."
                            ),
                            category="scanner",
                            phase="execution",
                            details={
                                "completed_batches": batch_index,
                                "total_batches": len(batches),
                                "skipped_batches": skipped_batches,
                            },
                        )
                    )
                    _logger.info(
                        "nuclei batch budget exhausted: %d/%d batches done, %d skipped",
                        batch_index, len(batches), skipped_batches,
                    )
                    break

                batch_budget = max(_MIN_BATCH_BUDGET_SECONDS, min(per_batch_cap, int(remaining)))
                batch_output_path = Path(tmpdir) / f"nuclei-batch-{batch_index}.jsonl"
                args = self._build_args(
                    executable,
                    asset["base_url"],
                    batch_output_path,
                    templates=batch,
                    url_list_path=url_list_path,
                )
                if not first_args:
                    first_args = list(args)

                try:
                    execution = self.runner.run(
                        args,
                        timeout_seconds=batch_budget,
                        env=self._runtime_env(),
                    )
                    last_returncode = execution.returncode
                    combined_args.extend(args)
                    combined_stdout.append(f"--- batch {batch_index + 1}/{len(batches)} ({len(batch)} templates, {batch_budget}s budget) ---\n{execution.stdout}")
                    if execution.stderr.strip():
                        combined_stderr.append(f"--- batch {batch_index + 1}/{len(batches)} ---\n{execution.stderr}")
                    if batch_output_path.exists():
                        combined_jsonl.append(batch_output_path.read_text(encoding="utf-8"))
                    if execution.returncode != 0:
                        combined_text = f"{execution.stdout}\n{execution.stderr}".lower()
                        if "no templates provided for scan" in combined_text:
                            partial_errors.append(
                                ScanError(
                                    code="non_zero_exit",
                                    message=f"Batch {batch_index + 1}: templates not loaded.",
                                    category="scanner",
                                    phase="execution",
                                    details={"returncode": execution.returncode, "batch_index": batch_index},
                                )
                            )
                        else:
                            partial_errors.append(
                                ScanError(
                                    code="non_zero_exit",
                                    message=f"Batch {batch_index + 1} exited with code {execution.returncode}.",
                                    category="scanner",
                                    phase="execution",
                                    details={"returncode": execution.returncode, "batch_index": batch_index},
                                )
                            )
                    completed_batches += 1
                except SubprocessExecutionError as exc:
                    if exc.cancelled:
                        # Operator cancelled — abort the whole scan immediately,
                        # don't keep firing more batches.
                        raise ScannerCancelledError("nuclei scan cancelled by operator") from exc
                    if batch_output_path.exists():
                        # Salvage any findings emitted before the timeout.
                        combined_jsonl.append(batch_output_path.read_text(encoding="utf-8"))
                    combined_args.extend(exc.command or args)
                    if exc.stdout:
                        combined_stdout.append(f"--- batch {batch_index + 1}/{len(batches)} (TIMED OUT) ---\n{exc.stdout}")
                    if exc.stderr:
                        combined_stderr.append(f"--- batch {batch_index + 1}/{len(batches)} ---\n{exc.stderr}")
                    last_returncode = exc.returncode
                    partial_errors.append(
                        ScanError(
                            code="tool_timeout" if exc.timed_out else "tool_execution_failed",
                            message=f"Batch {batch_index + 1}: {exc}",
                            category="scanner",
                            phase="execution",
                            retryable=bool(exc.timed_out),
                            details={
                                "returncode": exc.returncode,
                                "duration_ms": exc.duration_ms,
                                "batch_index": batch_index,
                                "batch_templates": list(batch),
                            },
                        )
                    )
                    _logger.warning(
                        "nuclei batch %d/%d failed (%s) — continuing with remaining batches",
                        batch_index + 1, len(batches),
                        "timeout" if exc.timed_out else "error",
                    )
                    # Don't abort the scan — keep going with the next batch.
                    continue

        raw_output = "\n".join(combined_jsonl)
        artifacts = self._build_artifacts(
            raw_output,
            combined_args or first_args,
            "\n".join(combined_stdout),
            "\n".join(combined_stderr),
            last_returncode,
            int((time.monotonic() - started) * 1000),
        )

        # Hard failure only when nothing succeeded AND nothing was salvaged.
        if completed_batches == 0 and not raw_output.strip():
            message = "All Nuclei batches failed before producing any output."
            if partial_errors:
                message = partial_errors[0].message
            raise ScannerExecutionError(
                message,
                normalize_scan_result(
                    ScanResult(
                        scanner=self.scanner_id,
                        mode=mode,
                        artifacts=artifacts,
                        errors=partial_errors or [
                            ScanError(
                                code="non_zero_exit",
                                message=message,
                                category="scanner",
                                phase="execution",
                            )
                        ],
                    ),
                    scanner=self.scanner_id,
                    mode=mode,
                ),
                code=partial_errors[0].code if partial_errors else "non_zero_exit",
                category="scanner",
                phase="execution",
                retryable=any(e.retryable for e in partial_errors),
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

        _logger.info(
            "nuclei scan complete: mode=%s templates=%d batches=%d/%d findings=%d duration=%.1fs",
            mode, len(templates), completed_batches, len(batches), len(findings),
            time.monotonic() - started,
        )
        return normalize_scan_result(
            ScanResult(
                scanner=self.scanner_id,
                mode=mode,
                findings=findings,
                artifacts=artifacts,
                errors=partial_errors,
            ),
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
        *,
        templates: list[str],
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
        # the overall scan budget. The overall scan runtime is bounded by
        # the runner's `timeout_seconds` (per-batch budget, derived from the
        # total scan budget).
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
        for template in templates:
            args.extend(["-t", self._resolve_template_path(template)])
        return args

    def _templates_for_mode(self, mode: str) -> list[str]:
        templates: list[str] = []
        for source in (
            self.config.scanner_tools.nuclei_templates,
            self.config.scanner_tools.nuclei_full_templates if mode == "full" else (),
        ):
            for template in source:
                if template not in templates:
                    templates.append(template)
        return self._apply_exclusions(templates)

    def _apply_exclusions(self, templates: list[str]) -> list[str]:
        patterns = [p for p in (self.config.scanner_tools.nuclei_excluded_template_patterns or []) if p]
        if not patterns:
            return templates
        kept: list[str] = []
        dropped: list[str] = []
        for template in templates:
            normalized = template.replace("\\", "/")
            if any(p in normalized for p in patterns):
                dropped.append(template)
                continue
            kept.append(template)
        if dropped:
            _logger.info("nuclei excluded %d templates by pattern: %s", len(dropped), ", ".join(dropped))
        return kept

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
