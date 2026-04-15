from __future__ import annotations

import argparse
import json
import os
import random
import signal
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sitewatch.config import load_config
from sitewatch.db import Database, parse_utc


API_BASE = "http://127.0.0.1:8080"
RESTART_ERROR = "Scan interrupted because SiteWatch restarted."


@dataclass(slots=True)
class JobSpec:
    asset_id: int
    scanner: str
    mode: str
    behavior: str
    label: str


def api_request(method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 15.0) -> tuple[int, dict[str, Any], float]:
    body = None
    headers: dict[str, str] = {}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(f"{API_BASE}{path}", data=body, headers=headers, method=method)
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw), time.monotonic() - started
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        parsed = json.loads(raw) if raw else {}
        return exc.code, parsed, time.monotonic() - started


def connect_db(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path, timeout=30, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    return connection


def count_scan_states(connection: sqlite3.Connection) -> dict[str, int]:
    row = connection.execute(
        """
        SELECT
            SUM(CASE WHEN status = 'queued' THEN 1 ELSE 0 END) AS queued_count,
            SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running_count,
            SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed_count,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_count
        FROM scans
        """
    ).fetchone()
    return {
        "queued": int(row["queued_count"] or 0),
        "running": int(row["running_count"] or 0),
        "completed": int(row["completed_count"] or 0),
        "failed": int(row["failed_count"] or 0),
    }


def fetch_scan_rows(connection: sqlite3.Connection, scan_ids: list[int]) -> list[sqlite3.Row]:
    if not scan_ids:
        return []
    placeholders = ", ".join("?" for _ in scan_ids)
    return connection.execute(
        f"""
        SELECT id, asset_id, scanner, mode, status, requested_at, started_at, completed_at, error
        FROM scans
        WHERE id IN ({placeholders})
        ORDER BY id ASC
        """,
        scan_ids,
    ).fetchall()


def ensure_asset(database: Database, name: str, base_url: str, authorization_note: str) -> dict[str, Any]:
    existing = database.get_asset_by_base_url(base_url)
    if existing is not None:
        return existing
    parsed = urlparse(base_url)
    return database.create_asset(
        name=name,
        base_url=base_url,
        host=parsed.hostname or "",
        authorization_note=authorization_note,
    )


def create_job_pools(database: Database) -> dict[str, deque[JobSpec]]:
    pools: dict[str, deque[JobSpec]] = {
        "passive_success": deque(),
        "passive_failure": deque(),
        "nuclei_quick": deque(),
        "nuclei_full": deque(),
        "testssl_quick": deque(),
    }

    for index in range(1, 101):
        asset = ensure_asset(
            database,
            f"Sustain Passive Success {index:03d}",
            f"http://127.0.0.1:8080/?sustain-passive={index:03d}",
            "authorized sustained load validation target",
        )
        pools["passive_success"].append(
            JobSpec(
                asset_id=int(asset["id"]),
                scanner="builtin-passive",
                mode="quick",
                behavior="success",
                label=f"passive-success-{index:03d}",
            )
        )

    for index in range(1, 81):
        asset = ensure_asset(
            database,
            f"Sustain Passive Failure {index:03d}",
            f"http://127.0.0.1:1/?sustain-failure={index:03d}",
            "authorized sustained load failure target",
        )
        pools["passive_failure"].append(
            JobSpec(
                asset_id=int(asset["id"]),
                scanner="builtin-passive",
                mode="quick",
                behavior="failure",
                label=f"passive-failure-{index:03d}",
            )
        )

    for index in range(1, 101):
        asset = ensure_asset(
            database,
            f"Sustain Nuclei Quick {index:03d}",
            f"https://example.com/?sustain-nq={index:03d}",
            "authorized sustained load nuclei quick target",
        )
        pools["nuclei_quick"].append(
            JobSpec(
                asset_id=int(asset["id"]),
                scanner="nuclei",
                mode="quick",
                behavior="success",
                label=f"nuclei-quick-{index:03d}",
            )
        )

    for index in range(1, 61):
        asset = ensure_asset(
            database,
            f"Sustain Nuclei Full {index:03d}",
            f"https://example.com/?sustain-nf={index:03d}",
            "authorized sustained load nuclei full target",
        )
        pools["nuclei_full"].append(
            JobSpec(
                asset_id=int(asset["id"]),
                scanner="nuclei",
                mode="full",
                behavior="success",
                label=f"nuclei-full-{index:03d}",
            )
        )

    for index in range(1, 41):
        asset = ensure_asset(
            database,
            f"Sustain Testssl Quick {index:03d}",
            f"https://example.com/?sustain-tq={index:03d}",
            "authorized sustained load testssl quick target",
        )
        pools["testssl_quick"].append(
            JobSpec(
                asset_id=int(asset["id"]),
                scanner="testssl",
                mode="quick",
                behavior="success",
                label=f"testssl-quick-{index:03d}",
            )
        )

    return pools


def start_server(server_log_path: Path) -> subprocess.Popen[str]:
    log_file = server_log_path.open("a", encoding="utf-8")
    return subprocess.Popen(
        [sys.executable, "app.py"],
        cwd=str(ROOT),
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )


def stop_server(process: subprocess.Popen[str] | None, timeout_seconds: float = 10.0) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        process.terminate()
    try:
        process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        process.wait(timeout=timeout_seconds)


def wait_for_server_ready(timeout_seconds: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            status, _, _ = api_request("GET", "/api/scanners", timeout=5)
        except OSError:
            time.sleep(0.25)
            continue
        if status == 200:
            return
        time.sleep(0.25)
    raise RuntimeError("Timed out waiting for SiteWatch to accept API requests.")


def timestamp_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def rotate_job(pool: deque[JobSpec]) -> JobSpec:
    job = pool[0]
    pool.rotate(-1)
    return job


def next_regular_job(pools: dict[str, deque[JobSpec]], cycle: deque[str]) -> JobSpec:
    pool_name = cycle[0]
    cycle.rotate(-1)
    return rotate_job(pools[pool_name])


def summarize_results(
    connection: sqlite3.Connection,
    scan_ids: list[int],
    sample_rows: list[dict[str, Any]],
    submission_rows: list[dict[str, Any]],
    restart_events: list[dict[str, Any]],
    duration_seconds: int,
    capacity: int,
    max_running: int,
) -> dict[str, Any]:
    rows = fetch_scan_rows(connection, scan_ids)
    waits: list[float] = []
    runtimes: list[float] = []
    completed = 0
    failed = 0
    recovered = 0
    scanner_failures = 0
    final_active = 0

    for row in rows:
        requested_at = parse_utc(row["requested_at"])
        started_at = parse_utc(row["started_at"])
        completed_at = parse_utc(row["completed_at"])
        if requested_at is not None and started_at is not None:
            waits.append((started_at - requested_at).total_seconds())
        if started_at is not None and completed_at is not None:
            runtimes.append((completed_at - started_at).total_seconds())
        if row["status"] == "completed":
            completed += 1
        elif row["status"] == "failed":
            failed += 1
            if row["error"] == RESTART_ERROR:
                recovered += 1
            else:
                scanner_failures += 1
        elif row["status"] in {"queued", "running"}:
            final_active += 1

    queued_samples = [row["queued"] for row in sample_rows]
    running_samples = [row["running"] for row in sample_rows]
    active_samples = [row["active"] for row in sample_rows]
    over_running_limit = sum(1 for count in running_samples if count > max_running)
    over_capacity = sum(1 for count in active_samples if count > capacity)

    submission_status_counts: dict[str, int] = {}
    for row in submission_rows:
        key = str(row["status"])
        submission_status_counts[key] = submission_status_counts.get(key, 0) + 1

    return {
        "duration_seconds": duration_seconds,
        "submitted_scans": len(scan_ids),
        "submission_status_counts": submission_status_counts,
        "completed_scans": completed,
        "failed_scans": failed,
        "recovered_scans": recovered,
        "scanner_failures": scanner_failures,
        "final_active_scans": final_active,
        "restart_events": restart_events,
        "avg_wait_seconds": round(statistics.mean(waits), 3) if waits else None,
        "p95_wait_seconds": round(statistics.quantiles(waits, n=20)[18], 3) if len(waits) >= 20 else None,
        "avg_runtime_seconds": round(statistics.mean(runtimes), 3) if runtimes else None,
        "max_queue_depth": max(queued_samples) if queued_samples else 0,
        "avg_queue_depth": round(statistics.mean(queued_samples), 3) if queued_samples else 0,
        "max_running": max(running_samples) if running_samples else 0,
        "avg_running": round(statistics.mean(running_samples), 3) if running_samples else 0,
        "max_active": max(active_samples) if active_samples else 0,
        "avg_active": round(statistics.mean(active_samples), 3) if active_samples else 0,
        "samples_over_running_limit": over_running_limit,
        "samples_over_capacity": over_capacity,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a sustained SiteWatch load test with periodic restarts and failure injection.")
    parser.add_argument("--duration-minutes", type=int, default=30)
    parser.add_argument("--restart-interval-seconds", type=int, default=600)
    parser.add_argument("--sample-interval-seconds", type=float, default=5.0)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()

    random.seed(args.seed)
    config = load_config(ROOT)
    database = Database(config.database_path)
    pools = create_job_pools(database)

    cycle = deque(
        [
            "nuclei_quick",
            "passive_success",
            "nuclei_full",
            "passive_success",
            "testssl_quick",
            "passive_success",
            "nuclei_quick",
            "passive_success",
        ]
    )

    results_dir = ROOT / "load_test_results" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results_dir.mkdir(parents=True, exist_ok=True)
    server_log_path = results_dir / "server-output.log"
    samples_path = results_dir / "samples.jsonl"
    submissions_path = results_dir / "submissions.jsonl"

    capacity = config.queue.max_concurrent_scans + config.queue.max_queued_scans
    start_time = time.monotonic()
    end_time = start_time + (args.duration_minutes * 60)
    next_restart_at = start_time + args.restart_interval_seconds
    next_sample_at = start_time
    next_status_log_at = start_time
    next_failure_due_at = start_time + random.uniform(25.0, 40.0)
    pending_failures = 0
    restart_events: list[dict[str, Any]] = []
    sample_rows: list[dict[str, Any]] = []
    submission_rows: list[dict[str, Any]] = []
    created_scan_ids: list[int] = []
    process: subprocess.Popen[str] | None = None
    keep_server_running = False
    summary: dict[str, Any] | None = None

    try:
        process = start_server(server_log_path)
        wait_for_server_ready()

        connection = connect_db(config.database_path)
        try:
            while time.monotonic() < end_time:
                now = time.monotonic()

                if process is None or process.poll() is not None:
                    restart_events.append(
                        {
                            "event": "unexpected-exit",
                            "at": timestamp_now(),
                            "returncode": process.poll() if process is not None else None,
                        }
                    )
                    process = start_server(server_log_path)
                    wait_for_server_ready()
                    next_restart_at = now + args.restart_interval_seconds

                if now >= next_restart_at:
                    stop_server(process)
                    restart_events.append({"event": "restart", "at": timestamp_now()})
                    process = start_server(server_log_path)
                    wait_for_server_ready()
                    next_restart_at = now + args.restart_interval_seconds

                while now >= next_failure_due_at:
                    pending_failures += 1
                    next_failure_due_at += random.uniform(35.0, 55.0)

                state = count_scan_states(connection)
                active = state["queued"] + state["running"]

                while active < capacity and time.monotonic() < end_time:
                    if pending_failures > 0:
                        job = rotate_job(pools["passive_failure"])
                        pending_failures -= 1
                    else:
                        job = next_regular_job(pools, cycle)

                    try:
                        status, body, latency = api_request(
                            "POST",
                            "/api/scans",
                            {"asset_id": job.asset_id, "scanner": job.scanner, "mode": job.mode},
                            timeout=20,
                        )
                    except OSError as exc:
                        restart_events.append(
                            {"event": "submit-connection-error", "at": timestamp_now(), "error": str(exc)}
                        )
                        process = start_server(server_log_path)
                        wait_for_server_ready()
                        break
                    row = {
                        "at": timestamp_now(),
                        "asset_id": job.asset_id,
                        "scanner": job.scanner,
                        "mode": job.mode,
                        "behavior": job.behavior,
                        "label": job.label,
                        "status": status,
                        "latency_ms": int(latency * 1000),
                        "error": body.get("error"),
                        "scan_id": body.get("id"),
                    }
                    submission_rows.append(row)
                    with submissions_path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(row) + "\n")
                    if status == 201 and body.get("id") is not None:
                        created_scan_ids.append(int(body["id"]))
                    state = count_scan_states(connection)
                    active = state["queued"] + state["running"]
                    if status != 201:
                        break

                if now >= next_sample_at:
                    state = count_scan_states(connection)
                    row = {
                        "at": timestamp_now(),
                        "queued": state["queued"],
                        "running": state["running"],
                        "completed": state["completed"],
                        "failed": state["failed"],
                        "active": state["queued"] + state["running"],
                        "pending_failures": pending_failures,
                    }
                    sample_rows.append(row)
                    with samples_path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(row) + "\n")
                    next_sample_at = now + args.sample_interval_seconds

                if now >= next_status_log_at:
                    latest = sample_rows[-1] if sample_rows else {"queued": 0, "running": 0, "active": 0}
                    print(
                        f"[{datetime.now().strftime('%H:%M:%S')}] active={latest['active']} "
                        f"(running={latest['running']} queued={latest['queued']}) "
                        f"submissions={len(created_scan_ids)} pending_failures={pending_failures}",
                        flush=True,
                    )
                    next_status_log_at = now + 30.0

                time.sleep(0.5)
        finally:
            connection.close()

        stop_server(process)
        process = start_server(server_log_path)
        wait_for_server_ready()
        connection = connect_db(config.database_path)
        try:
            summary = summarize_results(
                connection,
                created_scan_ids,
                sample_rows,
                submission_rows,
                restart_events,
                args.duration_minutes * 60,
                capacity,
                config.queue.max_concurrent_scans,
            )
        finally:
            connection.close()
        keep_server_running = True
    finally:
        if not keep_server_running:
            stop_server(process)

    report = {
        "started_at": sample_rows[0]["at"] if sample_rows else timestamp_now(),
        "ended_at": timestamp_now(),
        "config": {
            "duration_minutes": args.duration_minutes,
            "restart_interval_seconds": args.restart_interval_seconds,
            "sample_interval_seconds": args.sample_interval_seconds,
            "capacity": capacity,
            "max_concurrent_scans": config.queue.max_concurrent_scans,
            "max_queued_scans": config.queue.max_queued_scans,
        },
        "summary": summary or {},
        "results_dir": str(results_dir),
    }
    report_path = results_dir / "summary.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
