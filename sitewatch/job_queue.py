"""Background job queue for SiteWatch.

A SQLite-backed durable job queue with an in-process thread pool. Designed
to fit the existing stdlib-only architecture and to be later swappable for
a Redis/RQ backend without rewriting handlers.

Design overview:
- The `jobs` table (see `sitewatch/db.py`) holds all job state.
- `JobQueue` runs N worker threads that poll the database for due
  jobs (`status='queued' AND run_after <= now`) and atomically claim
  them via `BEGIN IMMEDIATE; SELECT; UPDATE; COMMIT;` so two workers
  can never run the same job (SQLite serializes writers).
- A separate watchdog thread reaps `running` jobs whose worker has
  died (no heartbeat past the grace window) back to `queued`.
- A separate retention thread sweeps old terminal jobs.
- Handlers are registered by job type; each handler is a function
  `handler(job: dict, db: Database) -> None`. Raising any exception
  causes the job to be retried with exponential backoff until
  `attempt_count >= max_attempts`, then it is marked `failed`.

Future Redis swap: replace `claim_next_job`/`enqueue_job` with RQ
calls; handlers stay identical.
"""
from __future__ import annotations

import logging
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sitewatch.db import Database


JobHandler = Callable[[dict[str, Any], Database], None]


class JobQueue:
    """In-process worker pool for the SQLite-backed `jobs` table."""

    POLL_INTERVAL_SECONDS = 1.0
    WATCHDOG_INTERVAL_SECONDS = 60.0
    RETENTION_INTERVAL_SECONDS = 6 * 60 * 60  # 6 hours
    BACKOFF_BASE_SECONDS = 30
    BACKOFF_MAX_SECONDS = 15 * 60  # 15 minutes
    HEARTBEAT_INTERVAL_SECONDS = 30
    # Reap a job whose lock is older than this. Must be > a couple of heartbeat
    # intervals so a slow handler doesn't get reaped by accident; the heartbeat
    # thread refreshes locked_at every HEARTBEAT_INTERVAL_SECONDS.
    STUCK_RUNNING_GRACE_SECONDS = 5 * 60

    def __init__(self, database: Database, *, num_workers: int = 4) -> None:
        self.database = database
        self.logger = logging.getLogger("sitewatch.jobs")
        self._handlers: dict[str, JobHandler] = {}
        self._stop_event = threading.Event()
        self._wakeup = threading.Event()
        self._num_workers = max(1, int(num_workers))
        self._workers: list[threading.Thread] = []
        self._watchdog: threading.Thread | None = None
        self._retention: threading.Thread | None = None

    # ----- Registration -----

    def register(self, job_type: str, handler: JobHandler) -> None:
        if not callable(handler):
            raise ValueError(f"Handler for {job_type!r} is not callable")
        self._handlers[job_type] = handler
        self.logger.info("registered job handler type=%s", job_type)

    # ----- Public enqueue helpers (thin wrappers around DB) -----

    def enqueue(
        self,
        job_type: str,
        payload: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        job = self.database.enqueue_job(job_type, payload, **kwargs)
        if job:
            self.logger.info(
                "enqueued job id=%s type=%s priority=%s dedupe=%s",
                job["id"], job["type"], job["priority"], job.get("dedupe_key") or "",
            )
            self._wakeup.set()
        return job

    # ----- Lifecycle -----

    def start(self) -> None:
        for i in range(self._num_workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"sitewatch-jobs-worker-{i + 1}",
                daemon=True,
            )
            t.start()
            self._workers.append(t)
        self._watchdog = threading.Thread(
            target=self._watchdog_loop, name="sitewatch-jobs-watchdog", daemon=True,
        )
        self._watchdog.start()
        self._retention = threading.Thread(
            target=self._retention_loop, name="sitewatch-jobs-retention", daemon=True,
        )
        self._retention.start()
        self.logger.info(
            "job queue started workers=%d types=%s",
            self._num_workers, sorted(self._handlers.keys()),
        )

    def stop(self) -> None:
        self._stop_event.set()
        self._wakeup.set()

    # ----- Worker loop -----

    def _worker_loop(self) -> None:
        worker_id = threading.current_thread().name
        types = list(self._handlers.keys())
        while not self._stop_event.is_set():
            try:
                job = self.database.claim_next_job(worker_id, job_types=types)
            except Exception:
                self.logger.exception("[JOB_ERROR] claim_next_job raised; backing off")
                self._stop_event.wait(self.POLL_INTERVAL_SECONDS)
                continue
            if not job:
                # Idle: wait for a wakeup or short poll.
                self._wakeup.wait(self.POLL_INTERVAL_SECONDS)
                self._wakeup.clear()
                continue
            self._run_job(job)

    def _run_job(self, job: dict[str, Any]) -> None:
        job_id = int(job["id"])
        job_type = str(job["type"])
        handler = self._handlers.get(job_type)
        if handler is None:
            err = f"no handler registered for job type {job_type!r}"
            self.logger.error("[JOB_ERROR] job id=%s %s", job_id, err)
            self.database.fail_job(job_id, err, retry_at=None)
            return
        self.logger.info(
            "job id=%s type=%s attempt=%s/%s starting",
            job_id, job_type, job["attempt_count"], job["max_attempts"],
        )
        started = time.time()
        worker_id = threading.current_thread().name
        hb_stop = threading.Event()

        def _heartbeat() -> None:
            while not hb_stop.wait(self.HEARTBEAT_INTERVAL_SECONDS):
                try:
                    alive = self.database.heartbeat_job(job_id, worker_id)
                    if not alive:
                        # The job was reaped or otherwise taken from us — stop.
                        self.logger.warning(
                            "[JOB_WARN] job id=%s heartbeat lost (reaped or terminal)", job_id,
                        )
                        return
                except Exception:
                    self.logger.exception("[JOB_ERROR] heartbeat failed for job id=%s", job_id)

        hb_thread = threading.Thread(
            target=_heartbeat, name=f"sitewatch-jobs-hb-{job_id}", daemon=True,
        )
        hb_thread.start()
        try:
            try:
                handler(job, self.database)
            finally:
                hb_stop.set()
                hb_thread.join(timeout=1)
        except Exception as exc:  # noqa: BLE001 — we want any handler error to be a retryable failure
            duration = time.time() - started
            tb = traceback.format_exc()
            self.logger.warning(
                "[JOB_FAILED] job id=%s type=%s FAILED after %.2fs attempt=%s/%s: %s",
                job_id, job_type, duration, job["attempt_count"], job["max_attempts"], exc,
            )
            self.logger.debug("job id=%s traceback:\n%s", job_id, tb)
            retry_at = self._next_retry(job["attempt_count"])
            error_msg = f"{type(exc).__name__}: {exc}"
            # If we've already used our last attempt, do not schedule a retry.
            if int(job["attempt_count"]) >= int(job["max_attempts"]):
                updated = self.database.fail_job(
                    job_id, error_msg, retry_at=None, worker_id=worker_id,
                )
            else:
                updated = self.database.fail_job(
                    job_id, error_msg, retry_at=retry_at, worker_id=worker_id,
                )
                # Wake other workers so they consider this job at retry time
                self._wakeup.set()
            if updated is None:
                self.logger.warning(
                    "[JOB_WARN] job id=%s ownership lost — skipping failure write", job_id,
                )
            return
        duration = time.time() - started
        ok = self.database.complete_job(job_id, worker_id=worker_id)
        if ok:
            self.logger.info(
                "job id=%s type=%s OK in %.2fs attempt=%s",
                job_id, job_type, duration, job["attempt_count"],
            )
        else:
            self.logger.warning(
                "[JOB_WARN] job id=%s type=%s finished but ownership lost — completion skipped",
                job_id, job_type,
            )

    def _next_retry(self, attempt_count: int) -> str:
        delay = min(
            self.BACKOFF_BASE_SECONDS * (2 ** max(0, int(attempt_count) - 1)),
            self.BACKOFF_MAX_SECONDS,
        )
        return (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()

    # ----- Watchdog -----

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(self.WATCHDOG_INTERVAL_SECONDS):
            try:
                reaped = self.database.reap_stuck_jobs(
                    running_grace_seconds=self.STUCK_RUNNING_GRACE_SECONDS,
                )
                if reaped:
                    self.logger.warning("[JOB_REAPED] watchdog reaped %d stuck job(s)", reaped)
                    self._wakeup.set()
            except Exception:
                self.logger.exception("[JOB_ERROR] watchdog tick failed")

    # ----- Retention -----

    def _retention_loop(self) -> None:
        while not self._stop_event.wait(self.RETENTION_INTERVAL_SECONDS):
            try:
                deleted = self.database.cleanup_old_jobs()
                if deleted:
                    self.logger.info("retention deleted %d old job row(s)", deleted)
            except Exception:
                self.logger.exception("[JOB_ERROR] retention tick failed")
