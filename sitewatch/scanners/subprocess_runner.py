from __future__ import annotations

import os
import signal
import subprocess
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
    ) -> None:
        super().__init__(message)
        self.command = list(command)
        self.stdout = stdout
        self.stderr = stderr
        self.duration_ms = duration_ms
        self.returncode = returncode
        self.timed_out = timed_out


class SafeSubprocessRunner:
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
            stdout, stderr = process.communicate(timeout=timeout_seconds)
        except FileNotFoundError as exc:
            raise RuntimeError(f"{validated_args[0]} is not installed or not available on PATH.") from exc
        except subprocess.TimeoutExpired as exc:
            if process is not None:
                self._kill_process(process)
                stdout, stderr = process.communicate()
            else:
                stdout = ""
                stderr = ""
            duration_ms = int((time.monotonic() - started) * 1000)
            raise SubprocessExecutionError(
                f"{validated_args[0]} timed out after {timeout_seconds} seconds. "
                f"stdout={stdout[-200:]} stderr={stderr[-200:]}",
                command=validated_args,
                stdout=stdout,
                stderr=stderr,
                duration_ms=duration_ms,
                returncode=process.returncode if process is not None else None,
                timed_out=True,
            ) from exc

        duration_ms = int((time.monotonic() - started) * 1000)
        return ToolExecution(
            args=list(validated_args),
            returncode=process.returncode if process is not None else 1,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
        )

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
