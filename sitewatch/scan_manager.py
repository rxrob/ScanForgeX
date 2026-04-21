from __future__ import annotations

import logging
import queue
import contextvars
import threading
import time
from datetime import datetime, timedelta, timezone
from dataclasses import asdict, is_dataclass
from typing import Any

from urllib.parse import urlparse

from sitewatch.api_contract import structured_error
from sitewatch.assets import host_within_scope, normalize_hostname
from sitewatch.config import AppConfig
from sitewatch.db import Database
from sitewatch.scanners.models import (
    ScanArtifact,
    ScanError,
    ScanResult,
    ScannerCancelledError,
    ScannerExecutionError,
    ScannerSkippedError,
    UnifiedFinding,
    error_artifact,
    normalize_scan_result,
)
from sitewatch.scanners.registry import ScannerRegistry
from sitewatch.scanners.subprocess_runner import (
    cancel_subprocesses_for_scan,
    reset_current_scan_id,
    set_current_scan_id,
)


class ScanManager:
    _EXECUTION_JOIN_GRACE_SECONDS = 0.5

    def __init__(
        self,
        config: AppConfig,
        database: Database,
        scanner_registry: ScannerRegistry | None = None,
        *,
        start_inline_workers: bool = True,
    ) -> None:
        self.config = config
        self.database = database
        self.scanner_registry = scanner_registry or ScannerRegistry(config)
        self.logger = logging.getLogger("sitewatch.scan_manager")
        from sitewatch.logging_setup import log_error, log_warn, log_info
        self._log_error = log_error
        self._log_warn = log_warn
        self._log_info = log_info
        # Legacy in-process queue, used only when no JobQueue is wired in.
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._stop_event = threading.Event()
        self._submission_lock = threading.Lock()
        # Active scan registry: scan_id -> {"cancel_event": threading.Event}.
        # Used by request_cancel() to (a) flip an in-process flag the runner
        # polls, and (b) kill any subprocesses the scan has spawned.
        self._active_scans: dict[int, dict[str, Any]] = {}
        self._active_lock = threading.Lock()
        # Wire the shared registry runner with a cancellation check that
        # consults the per-scan cancel event of whichever scan is currently
        # bound to this execution context.
        try:
            shared_runner = self.scanner_registry.runner  # type: ignore[attr-defined]
            if shared_runner is not None and hasattr(shared_runner, "set_cancel_check"):
                shared_runner.set_cancel_check(self._current_scan_cancelled)
        except Exception:
            pass
        # JobQueue is injected post-construction by app bootstrap so scans
        # can be persisted in the `jobs` table and survive restarts.
        self.job_queue = None  # type: ignore[assignment]
        self._inline_workers_started = bool(start_inline_workers)
        self._workers = []
        if start_inline_workers:
            self._workers = [
                threading.Thread(
                    target=self._worker_loop,
                    name=f"sitewatch-scan-worker-{index + 1}",
                    daemon=True,
                )
                for index in range(max(1, self.config.queue.max_concurrent_scans))
            ]
            for worker in self._workers:
                worker.start()
        self._watchdog_thread = threading.Thread(
            target=self._watchdog_loop,
            name="sitewatch-scan-watchdog",
            daemon=True,
        )
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop,
            name="sitewatch-scheduler",
            daemon=True,
        )
        self._watchdog_thread.start()
        self._scheduler_thread.start()
        self.log_scanner_statuses()

    def set_job_queue(self, job_queue: Any) -> None:
        """Wire the persistent JobQueue. Once set, scan submissions are
        enqueued into the `jobs` table instead of the legacy in-memory queue."""
        self.job_queue = job_queue

    def list_scanners(self) -> list[dict[str, Any]]:
        return [asdict(item) for item in self.scanner_registry.list_infos()]

    def nuclei_template_diagnostics(self) -> dict[str, Any]:
        """Snapshot of Nuclei template state for the admin diagnostics panel."""
        nuclei_scanner = self.scanner_registry.get("nuclei")
        templates_root = (self.config.base_dir / "tools" / "nuclei-templates")
        try:
            template_count = sum(1 for _ in templates_root.rglob("*.yaml")) if templates_root.exists() else 0
        except Exception:
            template_count = 0
        configured = list(self.config.scanner_tools.nuclei_templates)
        configured_full = list(self.config.scanner_tools.nuclei_full_templates)
        excluded = list(self.config.scanner_tools.nuclei_excluded_template_patterns or [])
        last_bootstrap = None
        try:
            stamp = templates_root / ".sitewatch-bootstrap-stamp"
            if stamp.exists():
                last_bootstrap = {
                    "at": datetime.fromtimestamp(stamp.stat().st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
                    "result": stamp.read_text(encoding="utf-8").strip()[:200] or "ok",
                }
        except Exception:
            last_bootstrap = None
        return {
            "templates_root": str(templates_root),
            "templates_loaded": template_count,
            "configured_quick_categories": configured,
            "configured_full_categories": configured_full,
            "excluded_patterns": excluded,
            "batch_size": self.config.scanner_tools.nuclei_batch_size,
            "last_bootstrap": last_bootstrap,
            "available": bool(nuclei_scanner and nuclei_scanner.info().available),
        }

    def get_scanner(self, scanner_id: str) -> dict[str, Any] | None:
        scanner = self.scanner_registry.get(scanner_id)
        return asdict(scanner.info()) if scanner else None

    def normalize_mode(self, scanner_id: str, requested_mode: str | None) -> str:
        scanner = self.scanner_registry.get(scanner_id)
        if scanner is None:
            return "quick"
        mode = str(requested_mode or scanner.default_mode()).strip().lower() or scanner.default_mode()
        return mode

    @staticmethod
    def policy_name_for_scan(scanner_id: str, mode: str) -> str:
        if scanner_id == "builtin-passive":
            return "passive"
        if mode == "full":
            return "full"
        return "quick"

    def scan_policy(self, scanner_id: str, mode: str) -> dict[str, Any]:
        policy_name = self.policy_name_for_scan(scanner_id, mode)
        policy = self.config.scan_policies.get(policy_name)
        return {
            "name": policy_name,
            "require_verified": policy.require_verified,
            "max_runtime_seconds": policy.max_runtime_seconds,
        }

    def validate_asset_scope(self, asset: dict[str, Any], scanner_id: str, mode: str) -> str | None:
        root_hostname = str(asset.get("root_hostname") or asset.get("host") or "")
        stored_host = str(asset.get("host") or "")
        allow_subdomains = bool(asset.get("allow_subdomains"))
        target_host = stored_host
        try:
            parsed_host = urlparse(str(asset.get("base_url") or "")).hostname
            if parsed_host:
                target_host = normalize_hostname(parsed_host)
        except ValueError:
            return "This asset has an invalid target URL and must be updated before scanning."

        if stored_host and target_host and stored_host != target_host:
            return "This asset has a mismatched stored hostname and target URL."
        if not host_within_scope(target_host, root_hostname, allow_subdomains=allow_subdomains):
            if allow_subdomains:
                return "This asset target falls outside its registered hostname scope."
            if host_within_scope(target_host, root_hostname, allow_subdomains=True):
                return "This authorized asset is limited to its exact verified hostname."
            return "This asset target falls outside its registered hostname scope."

        policy = self.scan_policy(scanner_id, mode)
        if policy["require_verified"] and str(asset.get("verification_status") or "unverified") != "verified":
            return (
                f"{policy['name'].title()} scans require a verified asset. "
                "Complete DNS, file, or meta-tag verification first."
            )
        return None

    def normalize_request_context(self, request_context: dict[str, Any] | None = None) -> dict[str, str]:
        context = dict(request_context or {})
        user_id = str(context.get("user_id") or "local-operator").strip() or "local-operator"
        return {
            "user_id": user_id[:120],
            "requester_ip": str(context.get("requester_ip") or "").strip()[:120],
            "requester_user_agent": str(context.get("requester_user_agent") or "").strip()[:512],
            "scan_reason": str(context.get("scan_reason") or "Requested from the SiteWatch interface.").strip()[:1000],
        }

    def validate_submission(
        self,
        asset: dict[str, Any],
        scanner_id: str,
        mode: str,
        *,
        request_context: dict[str, Any] | None = None,
    ) -> str | None:
        issue = self.validate_submission_issue(
            asset,
            scanner_id,
            mode,
            request_context=request_context,
        )
        return issue["message"] if issue else None

    def validate_submission_issue(
        self,
        asset: dict[str, Any],
        scanner_id: str,
        mode: str,
        *,
        request_context: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        scanner = self.scanner_registry.get(scanner_id)
        if scanner is None:
            return structured_error(
                "unknown_scanner",
                f"Unknown scanner '{scanner_id}'.",
                category="validation",
                phase="submission",
            )
        if mode not in scanner.supported_modes():
            supported = ", ".join(scanner.supported_modes())
            return structured_error(
                "unsupported_mode",
                f"Scanner '{scanner_id}' only supports: {supported}.",
                category="validation",
                phase="submission",
            )
        asset_scope_error = self.validate_asset_scope(asset, scanner_id, mode)
        if asset_scope_error:
            return structured_error(
                "asset_scope_rejected",
                asset_scope_error,
                category="gating",
                phase="submission",
                details={"asset_id": asset.get("id"), "scanner": scanner_id, "mode": mode},
            )
        if self.database.has_active_scan(int(asset["id"]), scanner_id, mode):
            return structured_error(
                "duplicate_active_scan",
                "A matching authorized scan is already queued or running for this asset.",
                category="conflict",
                phase="submission",
                retryable=True,
                details={"asset_id": asset.get("id"), "scanner": scanner_id, "mode": mode},
            )
        if self.database.count_active_scans() >= (
            self.config.queue.max_concurrent_scans + self.config.queue.max_queued_scans
        ):
            return structured_error(
                "queue_full",
                "The authorized scan queue is full right now. Wait for active jobs to finish.",
                category="rate_limit",
                phase="submission",
                retryable=True,
            )

        now = datetime.now(timezone.utc)
        normalized_context = self.normalize_request_context(request_context)
        recent_requests = self.database.list_recent_scan_requests(
            int(asset["id"]),
            (now - timedelta(seconds=self.config.queue.per_asset_window_seconds)).isoformat(),
        )
        if len(recent_requests) >= self.config.queue.per_asset_max_submissions:
            return structured_error(
                "asset_window_limit",
                (
                    "Too many recent authorized scan requests for this asset. "
                    "Let the queue drain before starting more."
                ),
                category="rate_limit",
                phase="submission",
                retryable=True,
                details={"asset_id": asset.get("id")},
            )
        if recent_requests:
            latest_requested_at = recent_requests[0].get("requested_at")
            latest_requested = datetime.fromisoformat(str(latest_requested_at)) if latest_requested_at else None
            if latest_requested is not None:
                elapsed = (now - latest_requested).total_seconds()
                if elapsed < self.config.queue.per_asset_cooldown_seconds:
                    wait_seconds = int(self.config.queue.per_asset_cooldown_seconds - elapsed + 0.999)
                    return structured_error(
                        "asset_cooldown",
                        f"Wait about {wait_seconds} seconds before queuing another authorized scan for this asset.",
                        category="rate_limit",
                        phase="submission",
                        retryable=True,
                        details={"asset_id": asset.get("id"), "wait_seconds": wait_seconds},
                    )
        recent_user_requests = self.database.list_recent_user_scan_requests(
            normalized_context["user_id"],
            (now - timedelta(seconds=self.config.queue.per_user_window_seconds)).isoformat(),
        )
        if len(recent_user_requests) >= self.config.queue.per_user_max_submissions:
            return structured_error(
                "user_window_limit",
                (
                    f"User '{normalized_context['user_id']}' reached the authorized scan request limit "
                    f"for the last {self.config.queue.per_user_window_seconds} seconds."
                ),
                category="rate_limit",
                phase="submission",
                retryable=True,
                details={"user_id": normalized_context["user_id"]},
            )
        return None

    def runtime_limit_seconds(self, scanner_id: str, mode: str) -> int:
        scanner = self.scanner_registry.get(scanner_id)
        if scanner is None:
            return 300
        scanner_limit = int(scanner.max_runtime_seconds(mode))
        policy_limit = int(self.scan_policy(scanner_id, mode)["max_runtime_seconds"])
        return min(scanner_limit, policy_limit)

    def submit_scan(
        self,
        asset: dict[str, Any],
        scanner_id: str,
        mode: str,
        *,
        request_context: dict[str, Any] | None = None,
        scan_group_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        with self._submission_lock:
            normalized_context = self.normalize_request_context(request_context)
            validation_error = self.validate_submission_issue(
                asset,
                scanner_id,
                mode,
                request_context=normalized_context,
            )
            if validation_error:
                return None, validation_error

            max_runtime_seconds = self.runtime_limit_seconds(scanner_id, mode)
            scan = self.database.create_scan(
                int(asset["id"]),
                scanner=scanner_id,
                target=str(asset.get("base_url") or ""),
                mode=mode,
                user_id=normalized_context["user_id"],
                requester_ip=normalized_context["requester_ip"],
                requester_user_agent=normalized_context["requester_user_agent"],
                scan_reason=normalized_context["scan_reason"],
                auth_profile_id=int(asset["auth_profile_id"]) if asset.get("auth_profile_id") else None,
                max_runtime_seconds=max_runtime_seconds,
                scan_group_id=scan_group_id,
            )
            self.enqueue_scan(scan["id"], asset, scanner_id, mode, max_runtime_seconds)
            return scan, None

    def enqueue_scan(
        self,
        scan_id: int,
        asset: dict[str, Any],
        scanner_id: str,
        mode: str,
        max_runtime_seconds: int,
    ) -> None:
        self.logger.info(
            "queued scan id=%s scanner=%s mode=%s asset_id=%s target=%s runtime_limit=%ss",
            scan_id,
            scanner_id,
            mode,
            asset.get("id"),
            asset.get("base_url"),
            max_runtime_seconds,
        )
        payload = {
            "scan_id": scan_id,
            "asset": asset,
            "scanner_id": scanner_id,
            "mode": mode,
            "max_runtime_seconds": max_runtime_seconds,
        }
        if self.job_queue is not None:
            self.job_queue.enqueue(
                "scan",
                payload,
                dedupe_key=f"scan:{scan_id}",
                related_entity_type="scan",
                related_entity_id=str(scan_id),
            )
        else:
            self._queue.put(payload)

    def import_findings(
        self,
        scan_id: int,
        asset_id: int,
        findings: list[UnifiedFinding | dict[str, Any]],
        *,
        artifacts: list[ScanArtifact | dict[str, Any]] | None = None,
    ) -> None:
        self.database.mark_scan_started(scan_id)
        try:
            self.database.add_findings(scan_id, asset_id, self._normalize_items(findings))
            self.database.add_scan_artifacts(scan_id, self._normalize_items(artifacts or []))
            self.database.mark_scan_completed(scan_id)
            try:
                self.database.generate_scan_alerts(scan_id)
            except Exception:
                self.logger.warning("alert generation failed for imported scan id=%s", scan_id, exc_info=True)
            try:
                self.database.run_fix_verification(scan_id)
            except Exception:
                self.logger.warning("fix verification failed for imported scan id=%s", scan_id, exc_info=True)
        except Exception as exc:  # pragma: no cover - defensive guard
            self.database.mark_scan_failed(scan_id, str(exc))
            raise

    def wait_for_idle(self, timeout_seconds: float = 5) -> bool:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.01)
        return self._queue.unfinished_tasks == 0

    def shutdown(self) -> None:
        self._stop_event.set()
        for _ in self._workers:
            self._queue.put({"shutdown": True})
        for worker in self._workers:
            worker.join(timeout=2)
        self._watchdog_thread.join(timeout=2)
        self._scheduler_thread.join(timeout=2)

    def log_scanner_statuses(self) -> None:
        for info in self.list_scanners():
            self.logger.info(
                "scanner status id=%s available=%s path_hint=%s installed_path=%s",
                info["id"],
                info["available"],
                info.get("path_hint", ""),
                info.get("installed_path", ""),
            )

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            job = self._queue.get()
            if job.get("shutdown"):
                self._queue.task_done()
                return
            try:
                self.execute_scan_payload(job)
            finally:
                self._queue.task_done()

    # ---- Cancellation API ------------------------------------------------

    def _current_scan_cancelled(self) -> bool:
        """Cancel-check installed on the shared subprocess runner. Returns
        True when the scan currently bound to this execution context has
        been cancelled. Subprocesses spawned during scanner execution use
        this to drop out within ~1s of a cancel request."""
        from sitewatch.scanners.subprocess_runner import _current_scan_id
        scan_id = _current_scan_id.get()
        if scan_id is None:
            return False
        with self._active_lock:
            entry = self._active_scans.get(int(scan_id))
        if entry is None:
            # Not registered locally — fall back to the persistent flag so
            # we still honour cancels that arrived before registration.
            try:
                return self.database.is_scan_cancellation_requested(int(scan_id))
            except Exception:
                return False
        return bool(entry["cancel_event"].is_set())

    def request_cancel(self, scan_id: int, *, reason: str = "Cancelled by operator") -> dict[str, Any]:
        """Initiate cancellation of a non-terminal scan.

        Steps:
        1. Persist the cancellation_requested flag (durable, survives restart).
        2. If the scan is currently running in this process, set its in-process
           cancel event AND killpg every subprocess registered against it.
        3. The scan's worker thread will catch the resulting SubprocessExecution
           error (or check the flag at a safe point) and translate it to
           ScannerCancelledError, which the handler turns into a clean
           `cancelled` terminal state.

        Returns a small status dict for the caller to surface to the API.
        """
        scan_id = int(scan_id)
        flag_set = self.database.request_scan_cancellation(scan_id)
        with self._active_lock:
            entry = self._active_scans.get(scan_id)
        in_process = entry is not None
        if entry is not None:
            entry["cancel_event"].set()
        killed = cancel_subprocesses_for_scan(scan_id)
        if not flag_set and not in_process:
            # Scan was already terminal; nothing to do.
            current = self.database.get_scan_status(scan_id) or "unknown"
            self._log_info(self.logger, "SCAN_CANCEL", "scan already terminal",
                           scan_id=scan_id, status=current)
            return {"cancelled": False, "in_process": False, "killed": 0,
                    "status": current, "reason": "already_terminal"}
        self._log_info(self.logger, "SCAN_CANCEL", "scan cancellation requested",
                       scan_id=scan_id, in_process=in_process, killed=killed)
        # If the scan is queued (not yet picked up), nothing is running to kill;
        # the worker will see the flag immediately on entry and write `cancelled`.
        # If nothing is currently bound in-process, write the terminal state now
        # for queued/orphaned scans so the UI updates immediately.
        if not in_process:
            self.database.mark_scan_cancelled(scan_id, reason)
        return {"cancelled": True, "in_process": in_process, "killed": killed,
                "status": "cancelling" if in_process else "cancelled"}

    def _register_active_scan(self, scan_id: int) -> threading.Event:
        cancel_event = threading.Event()
        # If the cancel flag was set BEFORE we registered, prime the event
        # so the very first check inside the handler trips.
        try:
            if self.database.is_scan_cancellation_requested(scan_id):
                cancel_event.set()
        except Exception:
            pass
        with self._active_lock:
            self._active_scans[int(scan_id)] = {"cancel_event": cancel_event}
        return cancel_event

    def _deregister_active_scan(self, scan_id: int) -> None:
        with self._active_lock:
            self._active_scans.pop(int(scan_id), None)

    def _check_cancelled(self, scan_id: int, cancel_event: threading.Event) -> None:
        """Call at safe points inside execute_scan_payload. Raises
        ScannerCancelledError if cancellation was requested."""
        if cancel_event.is_set() or self.database.is_scan_cancellation_requested(scan_id):
            raise ScannerCancelledError("Scan cancelled by operator")

    # ---- Main scan execution --------------------------------------------

    def execute_scan_payload(self, job: dict[str, Any]) -> None:
        """Outer wrapper that guarantees a terminal status for every scan.

        Invariants enforced here:
        * The active-scan registry is always cleared (so cancel can't leak).
        * The current_scan_id contextvar is always reset (so subprocess
          registration leaks can't happen across scans).
        * If the inner handler exits without writing a terminal status — for
          any reason, including a thread kill — we force `failed` so the row
          never stays `running` indefinitely.
        """
        scan_id = int(job["scan_id"])
        cancel_event = self._register_active_scan(scan_id)
        token = set_current_scan_id(scan_id)
        try:
            self._execute_scan_payload_inner(job, cancel_event)
        finally:
            reset_current_scan_id(token)
            self._deregister_active_scan(scan_id)
            # Defensive terminal-state guard. If the handler somehow exited
            # without writing a terminal status (raised before the try block,
            # or a bug introduced in a future refactor), force it now so the
            # row never lingers in 'running' or 'requested'.
            try:
                final_status = self.database.get_scan_status(scan_id)
                if final_status in self.database.NON_TERMINAL_SCAN_STATUSES:
                    self._log_error(
                        self.logger, "SCAN_ERROR",
                        "handler exited without terminal status; forcing failed",
                        scan_id=scan_id, last_status=final_status,
                        code="missing_terminal_status",
                    )
                    self.database.mark_scan_failed(
                        scan_id,
                        "[missing_terminal_status] worker exited without writing a terminal scan status",
                    )
            except Exception:
                self.logger.warning(
                    "terminal-state guard failed for scan_id=%s", scan_id, exc_info=True,
                )

    def _execute_scan_payload_inner(self, job: dict[str, Any], cancel_event: threading.Event) -> None:
        """Run a scan job described by `job` synchronously on the calling
        thread. Used by both the legacy in-process worker loop and the
        persistent JobQueue handler. Validation/gating failures are recorded
        on the scan row but are NOT re-raised, since they are already
        terminal for the scan and should not trigger generic-job retries."""
        if False:
            # placeholder to align with original indentation
            pass
        if True:
            scan_id = int(job["scan_id"])
            asset = self.database.get_asset(int(job["asset"]["id"])) or job["asset"]
            scanner_id = str(job["scanner_id"])
            mode = str(job.get("mode") or "quick")
            max_runtime_seconds = int(job.get("max_runtime_seconds") or 300)
            scanner = self.scanner_registry.get(scanner_id)
            if scanner is None:
                self._log_error(self.logger, "SCAN_ERROR", "unregistered scanner",
                                scan_id=scan_id, scanner=scanner_id, code="unregistered_scanner")
                self._fail_scan_with_error(
                    scan_id,
                    scanner_id=scanner_id,
                    mode=mode,
                    error=ScanError(
                        code="unknown_scanner",
                        message=f"Scanner '{scanner_id}' is not registered.",
                        category="validation",
                        phase="execution",
                    ),
                )
                return
            if mode not in scanner.supported_modes():
                self._log_error(self.logger, "SCAN_ERROR", "unsupported mode",
                                scan_id=scan_id, scanner=scanner_id, mode=mode,
                                code="unsupported_mode")
                self._fail_scan_with_error(
                    scan_id,
                    scanner_id=scanner_id,
                    mode=mode,
                    error=ScanError(
                        code="unsupported_mode",
                        message=f"Scanner '{scanner_id}' does not support mode '{mode}'.",
                        category="validation",
                        phase="execution",
                    ),
                )
                return
            if not self.config.is_host_allowed(asset.get("host")):
                self._log_error(self.logger, "SCAN_ERROR", "host not allowlisted",
                                scan_id=scan_id, scanner=scanner_id, mode=mode,
                                host=asset.get("host"), code="host_not_allowlisted")
                self._fail_scan_with_error(
                    scan_id,
                    scanner_id=scanner_id,
                    mode=mode,
                    error=ScanError(
                        code="host_not_allowlisted",
                        message=f"{asset.get('host')} is no longer in the allowlist.",
                        category="gating",
                        phase="execution",
                    ),
                )
                return
            asset_scope_error = self.validate_asset_scope(asset, scanner_id, mode)
            if asset_scope_error:
                self._log_error(self.logger, "SCAN_ERROR", "asset policy violation",
                                scan_id=scan_id, scanner=scanner_id, mode=mode,
                                code="asset_policy", error=asset_scope_error)
                self._fail_scan_with_error(
                    scan_id,
                    scanner_id=scanner_id,
                    mode=mode,
                    error=ScanError(
                        code="asset_scope_rejected",
                        message=asset_scope_error,
                        category="gating",
                        phase="execution",
                    ),
                )
                return

            if scanner_id == "nuclei":
                asset = self._enrich_asset_with_endpoints(asset)

            # Cancel-check: if the operator cancelled before we picked the
            # job up, write `cancelled` immediately and skip execution.
            if cancel_event.is_set() or self.database.is_scan_cancellation_requested(scan_id):
                self.database.mark_scan_cancelled(scan_id, "Cancelled by operator before start")
                self._log_info(self.logger, "SCAN_CANCEL", "scan cancelled before start",
                               scan_id=scan_id, scanner=scanner_id, mode=mode)
                return

            self.database.mark_scan_started(scan_id)
            self.logger.info(
                "scan started id=%s scanner=%s mode=%s asset_id=%s target=%s endpoints=%d",
                scan_id,
                scanner_id,
                mode,
                asset.get("id"),
                asset.get("base_url"),
                len(asset.get("discovered_urls", [])),
            )
            try:
                result = self._execute_scan_job(scanner, asset, mode, max_runtime_seconds)
                # Cancellation precedence: if the operator cancelled while
                # the scanner was wrapping up, the scan must land in
                # `cancelled`, not `complete` / `partial_complete`. This closes
                # the narrow race between subprocess completion and terminal
                # write.
                if cancel_event.is_set() or self.database.is_scan_cancellation_requested(scan_id):
                    cancel_result = self._result_from_error(
                        scanner_id, mode,
                        ScannerCancelledError("Cancelled by operator after scan finished but before write."),
                        existing_result=result,
                    )
                    try:
                        self._persist_result(scan_id, int(asset["id"]), cancel_result)
                    except Exception:
                        self.logger.warning(
                            "persist on late cancel failed scan_id=%s", scan_id, exc_info=True,
                        )
                    self._log_info(self.logger, "SCAN_CANCEL",
                                   "scan cancelled after execution finished",
                                   scan_id=scan_id, scanner=scanner_id, mode=mode)
                    self.database.mark_scan_cancelled(scan_id, "Cancelled by operator")
                    return
                self._persist_result(scan_id, int(asset["id"]), result)
                partial_errors = list(getattr(result, "errors", None) or [])
                if partial_errors:
                    summary = self._summarize_partial_errors(partial_errors)
                    self.database.mark_scan_partial_complete(
                        scan_id,
                        error_count=len(partial_errors),
                        error_summary=summary,
                    )
                else:
                    self.database.mark_scan_completed(scan_id)
                try:
                    alert_ids = self.database.generate_scan_alerts(scan_id)
                    if alert_ids:
                        self.logger.info("scan alerts generated id=%s alerts=%s", scan_id, alert_ids)
                except Exception as alert_exc:
                    self.logger.warning("alert generation failed id=%s error=%s", scan_id, alert_exc)
                try:
                    verify = self.database.run_fix_verification(scan_id)
                    if verify.get("verified") or verify.get("regressed"):
                        self.logger.info(
                            "fix verification id=%s verified=%s regressed=%s",
                            scan_id, verify["verified"], verify["regressed"],
                        )
                except Exception as verify_exc:
                    self.logger.warning("fix verification failed id=%s error=%s", scan_id, verify_exc)
                self.logger.info(
                    "scan completed id=%s scanner=%s mode=%s findings=%s artifacts=%s",
                    scan_id,
                    scanner_id,
                    mode,
                    len(result.findings),
                    len(result.artifacts),
                )
            except ScannerCancelledError as exc:
                # Persist whatever was salvaged (often nothing) and write the
                # clean `cancelled` terminal state. No failure alert.
                cancel_result = self._result_from_error(
                    scanner_id, mode, exc, existing_result=getattr(exc, "result", None),
                )
                try:
                    self._persist_result(scan_id, int(asset["id"]), cancel_result)
                except Exception:
                    self.logger.warning(
                        "persist on cancel failed scan_id=%s", scan_id, exc_info=True,
                    )
                self._log_info(self.logger, "SCAN_CANCEL", "scan cancelled mid-execution",
                               scan_id=scan_id, scanner=scanner_id, mode=mode,
                               code=exc.code)
                self.database.mark_scan_cancelled(scan_id, f"[{exc.code}] {exc}")
            except ScannerSkippedError as exc:
                skip_result = self._result_from_error(
                    scanner_id,
                    mode,
                    exc,
                    existing_result=exc.result,
                )
                self._persist_result(scan_id, int(asset["id"]), skip_result)
                self.logger.warning(
                    "scan skipped id=%s scanner=%s mode=%s code=%s reason=%s",
                    scan_id,
                    scanner_id,
                    mode,
                    exc.code,
                    exc,
                )
                self.database.mark_scan_skipped(scan_id, f"[{exc.code}] {exc}")
            except ScannerExecutionError as exc:
                # If cancellation was requested, an execution error here is
                # almost certainly a side-effect of us killing the subprocess.
                # Treat it as a clean cancel rather than a real failure.
                if cancel_event.is_set() or self.database.is_scan_cancellation_requested(scan_id):
                    self._log_info(self.logger, "SCAN_CANCEL",
                                   "scanner execution error during cancel; treating as cancelled",
                                   scan_id=scan_id, scanner=scanner_id, mode=mode,
                                   code=exc.code)
                    self.database.mark_scan_cancelled(scan_id, f"[scan_cancelled] {exc}")
                else:
                    failure_result = self._result_from_error(
                        scanner_id,
                        mode,
                        exc,
                        existing_result=exc.result,
                    )
                    self._persist_result(scan_id, int(asset["id"]), failure_result)
                    self._log_error(self.logger, "SCAN_ERROR", "scanner execution error",
                                    scan_id=scan_id, scanner=scanner_id, mode=mode,
                                    code=exc.code, error=str(exc))
                    self.database.mark_scan_failed(scan_id, f"[{exc.code}] {exc}")
                    try:
                        self.database.create_scan_failure_alert(scan_id, int(asset["id"]), asset.get("name", ""), str(exc))
                    except Exception:
                        self.logger.warning("scan failure alert creation failed", exc_info=True)
            except Exception as exc:
                if cancel_event.is_set() or self.database.is_scan_cancellation_requested(scan_id):
                    self._log_info(self.logger, "SCAN_CANCEL",
                                   "unhandled exception during cancel; treating as cancelled",
                                   scan_id=scan_id, scanner=scanner_id, mode=mode,
                                   error=str(exc))
                    self.database.mark_scan_cancelled(scan_id, f"[scan_cancelled] {exc}")
                else:
                    failure_result = self._result_from_error(
                        scanner_id,
                        mode,
                        exc,
                    )
                    self._persist_result(scan_id, int(asset["id"]), failure_result)
                    self._log_error(self.logger, "SCAN_ERROR", "unhandled scanner exception",
                                    scan_id=scan_id, scanner=scanner_id, mode=mode,
                                    code="scanner_unhandled_exception", error=str(exc),
                                    exc_info=True)
                    self.database.mark_scan_failed(scan_id, f"[scanner_unhandled_exception] {exc}")
                    try:
                        self.database.create_scan_failure_alert(scan_id, int(asset["id"]), asset.get("name", ""), str(exc))
                    except Exception:
                        self.logger.warning("scan failure alert creation failed", exc_info=True)

    def _persist_result(self, scan_id: int, asset_id: int, result: ScanResult) -> None:
        normalized = normalize_scan_result(
            result,
            scanner=result.scanner or "",
            mode=result.mode or "quick",
        )
        self.database.add_pages(scan_id, self._normalize_items(normalized.pages))
        self.database.add_findings(scan_id, asset_id, self._normalize_items(normalized.findings))
        self.database.add_scan_artifacts(scan_id, self._normalize_items(normalized.artifacts))

    def _enrich_asset_with_endpoints(self, asset: dict[str, Any]) -> dict[str, Any]:
        enriched = dict(asset)
        try:
            asset_id = int(asset["id"])
            root_host = normalize_hostname(asset.get("host", ""))
            if not root_host:
                enriched["discovered_urls"] = [str(asset.get("base_url", ""))]
                return enriched

            scans = self.database.list_scans(asset_id)
            completed_passive = [
                s for s in scans
                if s.get("status") == "completed"
                and s.get("scanner") == "builtin-passive"
            ]
            discovered: set[str] = set()
            dropped = 0
            for scan_row in completed_passive[:3]:
                scan_detail = self.database.get_scan_detail(int(scan_row["id"]))
                if not scan_detail:
                    continue
                for page in scan_detail.get("pages", []):
                    url = page.get("url", "").strip()
                    if not url:
                        continue
                    try:
                        parsed = urlparse(url)
                        if parsed.scheme not in ("http", "https"):
                            dropped += 1
                            continue
                        url_host = normalize_hostname(parsed.hostname or "")
                        if not url_host:
                            dropped += 1
                            continue
                        if not host_within_scope(url_host, root_host, allow_subdomains=True):
                            dropped += 1
                            continue
                        if not self.config.is_host_allowed(url_host):
                            dropped += 1
                            continue
                        discovered.add(url)
                    except Exception:
                        dropped += 1

            base = str(asset.get("base_url", "")).strip()
            if base:
                discovered.add(base)
            enriched["discovered_urls"] = sorted(discovered)
            if dropped:
                self.logger.info(
                    "nuclei endpoint enrichment asset_id=%s dropped=%d (out-of-scope)",
                    asset_id, dropped,
                )
            self.logger.info(
                "nuclei endpoint enrichment asset_id=%s discovered=%d",
                asset_id,
                len(enriched["discovered_urls"]),
            )
        except Exception as exc:
            self.logger.warning("endpoint enrichment failed asset_id=%s: %s", asset.get("id"), exc)
            enriched["discovered_urls"] = [str(asset.get("base_url", ""))]
        return enriched

    @staticmethod
    def _normalize_items(items: list[Any]) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for item in items:
            normalized.append(asdict(item) if is_dataclass(item) else dict(item))
        return normalized

    def _execute_scan_job(
        self,
        scanner: Any,
        asset: dict[str, Any],
        mode: str,
        max_runtime_seconds: int,
    ) -> ScanResult:
        result_holder: dict[str, ScanResult] = {}
        error_holder: dict[str, BaseException] = {}

        # Look up the asset owner's per-tenant scan-bypass secret and
        # forward it as an HTTP header on every outbound scan request.
        # Customers paste the same secret into a single Cloudflare/WAF
        # rule on their side that says "skip security checks for
        # requests carrying this header" — the universal fix for
        # WAF/bot-rule false positives blocking legitimate scans.
        extra_headers: dict[str, str] = {}
        try:
            owner_id = asset.get("owner_user_id") if isinstance(asset, dict) else None
            secret = self.database.get_scan_bypass_secret(owner_id) if owner_id else None
            if secret:
                extra_headers["X-SiteWatch-Auth"] = secret
        except Exception:
            extra_headers = {}

        def _run() -> None:
            try:
                # Pass through extra_headers when the scanner accepts them
                # (the built-in passive scanner does); fall back to the
                # legacy two-arg signature for older third-party scanners
                # that haven't been updated.
                try:
                    result_holder["result"] = scanner.run(
                        asset, mode=mode, extra_headers=extra_headers,
                    )
                except TypeError:
                    result_holder["result"] = scanner.run(asset, mode=mode)
            except BaseException as exc:  # pragma: no cover - defensive worker capture
                error_holder["error"] = exc

        # Snapshot the caller's context (including the _current_scan_id contextvar
        # set by execute_scan_payload) so the worker thread inherits it. Without
        # this, the subprocess registry can't bind PIDs to a scan and cancel
        # requests can't kill in-flight tools.
        ctx = contextvars.copy_context()
        worker = threading.Thread(
            target=ctx.run,
            args=(_run,),
            name=f"sitewatch-task-{scanner.scanner_id}-{asset.get('id')}",
            daemon=True,
        )
        worker.start()
        worker.join(timeout=max_runtime_seconds + self._EXECUTION_JOIN_GRACE_SECONDS)
        if worker.is_alive():
            raise ScannerExecutionError(
                f"Scan exceeded its {max_runtime_seconds} second runtime limit.",
                ScanResult(
                    scanner=scanner.scanner_id,
                    mode=mode,
                    errors=[
                        ScanError(
                            code="runtime_limit_exceeded",
                            message=f"Scan exceeded its {max_runtime_seconds} second runtime limit.",
                            category="runtime",
                            phase="execution",
                        )
                    ],
                ),
                code="runtime_limit_exceeded",
                category="runtime",
                phase="execution",
            )
        if "error" in error_holder:
            error = error_holder["error"]
            if isinstance(error, BaseException):
                raise error
        return result_holder["result"]

    def _result_from_error(
        self,
        scanner_id: str,
        mode: str,
        exc: BaseException,
        *,
        existing_result: ScanResult | None = None,
    ) -> ScanResult:
        if isinstance(exc, ScannerExecutionError):
            scan_error = ScanError(
                code=exc.code,
                message=str(exc),
                category=exc.category,
                phase=exc.phase,
                retryable=exc.retryable,
                details=exc.details,
            )
        elif isinstance(exc, ScannerSkippedError):
            scan_error = ScanError(
                code=exc.code,
                message=str(exc),
                category=exc.category,
                phase=exc.phase,
                retryable=False,
                details=exc.details,
            )
        else:
            scan_error = ScanError(
                code="scanner_unhandled_exception",
                message=str(exc),
                category="scanner",
                phase="execution",
            )
        result = existing_result or ScanResult(scanner=scanner_id, mode=mode)
        normalized = normalize_scan_result(result, scanner=scanner_id, mode=mode)
        normalized.errors.append(scan_error)
        return normalize_scan_result(normalized, scanner=scanner_id, mode=mode)

    @staticmethod
    def _summarize_partial_errors(errors: list[ScanError]) -> str:
        """Build a short human-readable one-liner across partial errors."""
        if not errors:
            return ""
        codes: list[str] = []
        seen: set[str] = set()
        for err in errors:
            code = getattr(err, "code", None) or "error"
            if code not in seen:
                codes.append(code)
                seen.add(code)
            if len(codes) >= 4:
                break
        first_msg = (errors[0].message or "").strip().split("\n")[0]
        if len(first_msg) > 160:
            first_msg = first_msg[:157] + "…"
        return f"{len(errors)} partial issue(s): {', '.join(codes)} — {first_msg}"

    def _fail_scan_with_error(self, scan_id: int, *, scanner_id: str, mode: str, error: ScanError) -> None:
        self.database.add_scan_artifacts(
            scan_id,
            [error_artifact(scanner_id, error)],
        )
        self.database.mark_scan_failed(scan_id, f"[{error.code}] {error.message}")

    _SCHEDULER_INTERVAL_SECONDS = 30

    def _scheduler_loop(self) -> None:
        self.logger.info("scheduler started — checking due schedules every %ds", self._SCHEDULER_INTERVAL_SECONDS)
        while not self._stop_event.wait(self._SCHEDULER_INTERVAL_SECONDS):
            try:
                due = self.database.due_schedules()
                if due:
                    self.logger.info("scheduler found %d due schedule(s)", len(due))
                    for sched in due:
                        self._execute_schedule(sched)
            except Exception:
                self.logger.warning("scheduler tick failed", exc_info=True)
            try:
                from sitewatch.notifier import retry_failed_deliveries
                retried = retry_failed_deliveries(self.database)
                if retried:
                    self.logger.info("retried %d failed notification deliveries", retried)
            except Exception:
                self.logger.warning("notification retry tick failed", exc_info=True)
            try:
                self._maybe_capture_trust_snapshots()
            except Exception:
                self.logger.warning("trust snapshot capture failed", exc_info=True)

    # Step 10 — daily trust snapshots feed the trend lines and the weekly
    # summary. We capture once every 24h per asset (and once for the
    # workspace) directly inside the scheduler tick so there's no extra
    # background thread.
    _TRUST_CAPTURE_INTERVAL_SECONDS = 24 * 3600

    def _maybe_capture_trust_snapshots(self) -> None:
        from datetime import datetime, timedelta, timezone
        from sitewatch import trust as _trust
        now = datetime.now(timezone.utc)
        last = getattr(self, "_last_trust_capture_at", None)
        # On the first tick after a process restart `_last_trust_capture_at`
        # is None — without this rehydrate, every restart would force an
        # immediate capture even if one was taken minutes ago. Read the most
        # recent workspace snapshot's captured_at and use it as the baseline.
        if last is None:
            try:
                latest = self.database.get_trust_snapshot_before(
                    None, _trust._iso(now + timedelta(minutes=1)),
                )
                parsed = _trust._parse_iso((latest or {}).get("captured_at"))
                if parsed is not None:
                    last = parsed
                    self._last_trust_capture_at = parsed
            except Exception:
                self.logger.debug("could not rehydrate _last_trust_capture_at", exc_info=True)
        if last is not None and (now - last).total_seconds() < self._TRUST_CAPTURE_INTERVAL_SECONDS:
            return
        try:
            _trust.capture_snapshot(self.database, None)
            for a in (self.database.list_assets() or []):
                try:
                    _trust.capture_snapshot(self.database, int(a["id"]))
                except Exception:
                    self.logger.debug("trust snapshot failed for asset_id=%s", a.get("id"), exc_info=True)
        finally:
            self._last_trust_capture_at = now

    def _execute_schedule(self, sched: dict[str, Any]) -> None:
        sched_id = int(sched["id"])
        asset_id = int(sched["asset_id"])
        scanner_id = str(sched.get("scanner", "builtin-passive"))
        mode = str(sched.get("mode", "quick"))
        asset_name = sched.get("asset_name", "")

        if self.database.has_active_scan(asset_id, scanner_id):
            self.logger.info(
                "scheduler skipped schedule_id=%s asset=%s — scan already active",
                sched_id, asset_name,
            )
            return

        if not self.config.is_host_allowed(sched.get("asset_host")):
            self.logger.warning(
                "scheduler skipped schedule_id=%s — host not allowlisted",
                sched_id,
            )
            return

        asset = self.database.get_asset(asset_id)
        if not asset:
            self.logger.warning("scheduler skipped schedule_id=%s — asset not found", sched_id)
            self.database.mark_schedule_executed(sched_id, 0)
            return

        scanner = self.scanner_registry.get(scanner_id)
        if scanner is None or not scanner.available:
            self.logger.warning(
                "scheduler skipped schedule_id=%s — scanner %s unavailable",
                sched_id, scanner_id,
            )
            self.database.mark_schedule_executed(sched_id, 0)
            return

        max_runtime_seconds = self.runtime_limit_seconds(scanner_id, mode)
        scan = self.database.create_scan(
            asset_id,
            scanner=scanner_id,
            target=str(asset.get("base_url") or ""),
            mode=mode,
            user_id="scheduler",
            requester_ip="127.0.0.1",
            requester_user_agent="sitewatch-scheduler",
            scan_reason=f"scheduled (schedule #{sched_id}, {sched.get('frequency', 'weekly')})",
            max_runtime_seconds=max_runtime_seconds,
        )
        scan_id = int(scan["id"])
        self.database.mark_schedule_executed(sched_id, scan_id)
        self.enqueue_scan(scan_id, asset, scanner_id, mode, max_runtime_seconds)
        self.logger.info(
            "scheduler queued scan_id=%s schedule_id=%s scanner=%s mode=%s asset=%s",
            scan_id, sched_id, scanner_id, mode, asset_name,
        )

    def _watchdog_loop(self) -> None:
        interval = max(1, self.config.queue.watchdog_interval_seconds)
        while not self._stop_event.wait(interval):
            # When the persistent JobQueue is authoritative, scan lifecycle is
            # driven by job state — running this watchdog would race the queue
            # and mark scans failed while their jobs are still legitimately
            # queued or running.
            if self.job_queue is not None:
                continue
            expired = self.database.expire_stale_scans(
                queued_ttl_seconds=self.config.queue.queued_scan_ttl_seconds,
                running_grace_seconds=self.config.queue.running_scan_grace_seconds,
            )
            if expired:
                self.logger.warning("watchdog failed %s stale scan(s)", expired)
