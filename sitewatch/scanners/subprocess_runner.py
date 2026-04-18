from __future__ import annotations

import contextvars
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class ToolExecution:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int


class SubprocessExecutionError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        command: list[str],
        stdout: str,
        stderr: str,
        duration_ms: int,
        returncode: int | None,
        timed_out: bool = False,
        cancelled: bool = False,
    ) -> None:
        super().__init__(message)
        self.command = list(command)
        self.stdout = stdout
        self.stderr = stderr
        self.duration_ms = duration_ms
        self.returncode = returncode
        self.timed_out = timed_out
        self.cancelled = cancelled


# ---- Per-scan subprocess registry -------------------------------------------
#
# The ScanManager sets `_current_scan_id` for the duration of a scan execution.
# `SafeSubprocessRunner.run` registers each spawned Popen against that scan id,
# so cancellation can iterate and kill every child process tree associated with
# the scan, regardless of which scanner module spawned it.

_current_scan_id: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "sitewatch_current_scan_id", default=None,
)
_registry_lock = threading.Lock()
_active_processes: dict[int, list[subprocess.Popen]] = {}


def set_current_scan_id(scan_id: int | None) -> contextvars.Token:
    """Bind the active scan id to the current execution context. Returns a
    token to pass to `reset_current_scan_id` for cleanup."""
    return _current_scan_id.set(int(scan_id) if scan_id is not None else None)


def reset_current_scan_id(token: contextvars.Token) -> None:
    _current_scan_id.reset(token)


def _register_process(scan_id: int, process: subprocess.Popen) -> None:
    with _registry_lock:
        _active_processes.setdefault(scan_id, []).append(process)


def _deregister_process(scan_id: int, process: subprocess.Popen) -> None:
    with _registry_lock:
        bucket = _active_processes.get(scan_id)
        if not bucket:
            return
        try:
            bucket.remove(process)
        except ValueError:
            pass
        if not bucket:
            _active_processes.pop(scan_id, None)


def cancel_subprocesses_for_scan(scan_id: int) -> int:
    """Kill every subprocess group currently registered for this scan_id.
    Returns the number of process groups signalled. Safe to call from any
    thread."""
    with _registry_lock:
        procs = list(_active_processes.get(int(scan_id), ()))
    killed = 0
    for proc in procs:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            killed += 1
        except ProcessLookupError:
            continue
        except PermissionError:
            try:
                proc.kill()
                killed += 1
            except Exception:
                continue
        except Exception:
            continue
    return killed


class SafeSubprocessRunner:
    # When a scan is cancelled mid-subprocess we want to react within ~1s
    # rather than waiting for the full scanner timeout. The runner polls the
    # cancellation flag on this cadence (callable injected by ScanManager) and
    # also treats SIGKILL of the registered process as a cancellation signal.
    _CANCEL_POLL_SECONDS = 1.0

    def __init__(self, cancel_check: callable | None = None) -> None:
        # Optional callable returning True when the current scan was cancelled.
        # ScanManager wires this up on the shared registry-level runner. Per-
        # scanner runners that don't have it set still get cancellation via the
        # process registry kill path.
        self._cancel_check = cancel_check

    def set_cancel_check(self, cancel_check: callable | None) -> None:
        self._cancel_check = cancel_check

    def run(
        self,
        args: list[str],
        *,
        timeout_seconds: int,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> ToolExecution:
        validated_args = self._validate_args(args)

        run_env = os.environ.copy()
        if env:
            run_env.update({str(key): str(value) for key, value in env.items()})

        scan_id = _current_scan_id.get()
        started = time.monotonic()
        process: subprocess.Popen[str] | None = None
        try:
            process = subprocess.Popen(
                validated_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=str(cwd) if cwd else None,
                env=run_env,
                shell=False,
                start_new_session=True,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"{validated_args[0]} is not installed or not available on PATH.") from exc

        if scan_id is not None:
            _register_process(scan_id, process)
        try:
            stdout, stderr = self._wait(process, validated_args, timeout_seconds, started)
        finally:
            if scan_id is not None:
                _deregister_process(scan_id, process)

        duration_ms = int((time.monotonic() - started) * 1000)
        return ToolExecution(
            args=list(validated_args),
            returncode=process.returncode if process is not None else 1,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
        )

    def _wait(
        self,
        process: subprocess.Popen[str],
        validated_args: list[str],
        timeout_seconds: int,
        started: float,
    ) -> tuple[str, str]:
        """Wait for the subprocess with cooperative cancel polling. Replaces
        a single `communicate(timeout=N)` so a cancel request lands quickly."""
        deadline = started + max(1, int(timeout_seconds))
        while True:
            now = time.monotonic()
            remaining = deadline - now
            chunk = self._CANCEL_POLL_SECONDS
            if remaining <= 0:
                # Timeout — kill and raise.
                self._kill_process(process)
                stdout, stderr = process.communicate()
                duration_ms = int((time.monotonic() - started) * 1000)
                raise SubprocessExecutionError(
                    f"{validated_args[0]} timed out after {timeout_seconds} seconds. "
                    f"stdout={stdout[-200:]} stderr={stderr[-200:]}",
                    command=validated_args,
                    stdout=stdout,
                    stderr=stderr,
                    duration_ms=duration_ms,
                    returncode=process.returncode,
                    timed_out=True,
                )
            try:
                stdout, stderr = process.communicate(timeout=min(chunk, remaining))
                return stdout, stderr
            except subprocess.TimeoutExpired:
                # Check cancellation before continuing to wait.
                if self._cancel_check is not None:
                    try:
                        cancelled = bool(self._cancel_check())
                    except Exception:
                        cancelled = False
                    if cancelled:
                        self._kill_process(process)
                        try:
                            stdout, stderr = process.communicate(timeout=2)
                        except subprocess.TimeoutExpired:
                            stdout, stderr = "", ""
                        duration_ms = int((time.monotonic() - started) * 1000)
                        raise SubprocessExecutionError(
                            f"{validated_args[0]} cancelled by operator.",
                            command=validated_args,
                            stdout=stdout,
                            stderr=stderr,
                            duration_ms=duration_ms,
                            returncode=process.returncode,
                            cancelled=True,
                        )
                # Otherwise loop and keep waiting.

    @staticmethod
    def _validate_args(args: list[str]) -> list[str]:
        if not args or not all(isinstance(arg, str) and arg for arg in args):
            raise ValueError("Subprocess arguments must be a non-empty list of strings.")
        for arg in args:
            if "\x00" in arg or "\n" in arg or "\r" in arg:
                raise ValueError("Subprocess arguments contain unsupported control characters.")
        return list(args)

    @staticmethod
    def _kill_process(process: subprocess.Popen[str]) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except PermissionError:
            process.kill()
