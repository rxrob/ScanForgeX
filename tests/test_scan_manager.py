from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from sitewatch.api_contract import with_contract_version
from sitewatch.config import load_config
from sitewatch.db import Database
from sitewatch.scan_manager import ScanManager
from sitewatch.scanners.base import Scanner, ScannerInfo
from sitewatch.scanners.models import (
    CONTRACT_VERSION,
    LEGACY_SCAN_CONTRACT_VERSION,
    ScanArtifact,
    ScanResult,
    ScannerExecutionError,
    UnifiedFinding,
)
from sitewatch.server import AppState, SiteWatchHandler
from sitewatch.verification import AssetVerificationService


def create_verified_asset(
    database: Database,
    *,
    name: str,
    base_url: str,
    host: str,
    root_hostname: str | None = None,
    allow_subdomains: bool = False,
):
    return database.create_asset(
        name=name,
        base_url=base_url,
        host=host,
        root_hostname=root_hostname or host,
        allow_subdomains=allow_subdomains,
        authorization_note="authorized",
        verification_token="test-token",
        verification_status="verified",
        verification_method="unit-test",
        verification_checked_at="2026-04-15T00:00:00+00:00",
        verified_at="2026-04-15T00:00:00+00:00",
    )


class FakeRegistryScanner(Scanner):
    scanner_id = "fake"
    display_name = "Fake"
    description = "Fake scanner for queue tests."
    safe_by_default = True

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "fake"

    def resolved_path(self) -> str:
        return "fake"

    def supported_modes(self) -> list[str]:
        return ["quick", "full"]

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return 1 if mode == "full" else 3

    def run(self, asset, mode: str = "quick"):
        count = getattr(self, "run_count", 0)
        self.run_count = count + 1
        findings = [
            UnifiedFinding(
                rule_id="fake.issue",
                title="Fake issue",
                severity="medium",
                url=str(asset["base_url"]),
                description="Queued scan executed.",
                evidence="fake-evidence",
                recommendation="Fix the fake issue.",
                source="fake",
                scanner=self.scanner_id,
                category="test",
            )
        ]
        if self.run_count > 1:
            findings.append(
                UnifiedFinding(
                    rule_id="fake.new-issue",
                    title="Fake new issue",
                    severity="high",
                    url=str(asset["base_url"]),
                    description="A new finding appeared.",
                    evidence="new-evidence",
                    recommendation="Fix the new issue.",
                    source="fake",
                    scanner=self.scanner_id,
                    category="test",
                )
            )
        return ScanResult(
            scanner=self.scanner_id,
            mode=mode,
            findings=findings,
            artifacts=[
                ScanArtifact(
                    scanner=self.scanner_id,
                    artifact_type="stdout",
                    label="fake-stdout",
                    content_type="text/plain",
                    body="fake output",
                )
            ],
        )


class FailingRegistryScanner(Scanner):
    scanner_id = "failing"
    display_name = "Failing"
    description = "Failing scanner for queue tests."
    safe_by_default = True

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "failing"

    def resolved_path(self) -> str:
        return "failing"

    def run(self, asset, mode: str = "quick"):
        raise ScannerExecutionError(
            "scanner execution failed",
            ScanResult(
                scanner=self.scanner_id,
                mode=mode,
                artifacts=[
                    ScanArtifact(
                        scanner=self.scanner_id,
                        artifact_type="stderr",
                        label="failing-stderr",
                        content_type="text/plain",
                        body=f"failed against {asset['base_url']}",
                    )
                ],
            ),
        )


class FakeRegistry:
    def __init__(self) -> None:
        self.scanner = FakeRegistryScanner()
        self.failing_scanner = FailingRegistryScanner()

    def get(self, scanner_id: str):
        if scanner_id == "fake":
            return self.scanner
        if scanner_id == "failing":
            return self.failing_scanner
        return None

    def list_infos(self):
        return [
            ScannerInfo(
                id="fake",
                name="Fake",
                description="Fake scanner for queue tests.",
                safe_by_default=True,
                available=True,
                path_hint="fake",
            ),
            ScannerInfo(
                id="failing",
                name="Failing",
                description="Failing scanner for queue tests.",
                safe_by_default=True,
                available=True,
                path_hint="failing",
            ),
        ]


class SlowRegistryScanner(Scanner):
    scanner_id = "slow"
    display_name = "Slow"
    description = "Slow scanner for timeout tests."
    safe_by_default = True

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "slow"

    def resolved_path(self) -> str:
        return "slow"

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return 1

    def run(self, asset, mode: str = "quick"):
        time.sleep(2)
        return ScanResult(scanner=self.scanner_id, mode=mode)


class HoldRegistryScanner(Scanner):
    scanner_id = "hold"
    display_name = "Hold"
    description = "Slow-but-successful scanner for concurrency admission tests."
    safe_by_default = True

    def is_available(self) -> bool:
        return True

    def path_hint(self) -> str:
        return "hold"

    def resolved_path(self) -> str:
        return "hold"

    def max_runtime_seconds(self, mode: str = "quick") -> int:
        return 30

    def run(self, asset, mode: str = "quick"):
        time.sleep(1.5)
        return ScanResult(scanner=self.scanner_id, mode=mode)


class SlowRegistry(FakeRegistry):
    def __init__(self) -> None:
        super().__init__()
        self.slow_scanner = SlowRegistryScanner()

    def get(self, scanner_id: str):
        if scanner_id == "slow":
            return self.slow_scanner
        return super().get(scanner_id)

    def list_infos(self):
        infos = super().list_infos()
        infos.append(
            ScannerInfo(
                id="slow",
                name="Slow",
                description="Slow scanner for timeout tests.",
                safe_by_default=True,
                available=True,
                path_hint="slow",
            )
        )
        return infos


class HoldRegistry(FakeRegistry):
    def __init__(self) -> None:
        super().__init__()
        self.hold_scanner = HoldRegistryScanner()

    def get(self, scanner_id: str):
        if scanner_id == "hold":
            return self.hold_scanner
        return super().get(scanner_id)

    def list_infos(self):
        infos = super().list_infos()
        infos.append(
            ScannerInfo(
                id="hold",
                name="Hold",
                description="Slow-but-successful scanner for concurrency admission tests.",
                safe_by_default=True,
                available=True,
                path_hint="hold",
            )
        )
        return infos


class ScanManagerTests(unittest.TestCase):
    def assert_normalized_report_schema(self, report: dict[str, object]) -> None:
        self.assertEqual(
            set(report.keys()),
            {
                "contract_version",
                "metadata",
                "summary",
                "findings",
                "informational_results",
                "tool_outputs",
                "tool_errors",
                "raw_artifacts",
                "remediation",
                "comparison",
                "events",
                # `top_actions` was added to the normalized report so the
                # UI can render the highest-priority remediation steps
                # without a separate API call. It is part of the
                # contract; lock it here.
                "top_actions",
            },
        )
        self.assertEqual(report["contract_version"], CONTRACT_VERSION)
        metadata = report["metadata"]
        self.assertEqual(metadata["contract_version"], CONTRACT_VERSION)
        self.assertIn("recorded_contract_version", metadata)
        self.assertIn("comparison_status", metadata)
        for bucket in ("findings", "informational_results"):
            for finding in report[bucket]:
                self.assertEqual(
                    set(
                        key
                        for key in (
                            "title",
                            "severity",
                            "confidence",
                            "evidence",
                            "remediation",
                            "source_scanner",
                            "fingerprint",
                            "observation_state",
                        )
                        if key in finding
                    ),
                    {
                        "title",
                        "severity",
                        "confidence",
                        "evidence",
                        "remediation",
                        "source_scanner",
                        "fingerprint",
                        "observation_state",
                    },
                )
        comparison = report["comparison"]
        self.assertIn(comparison["status"], {"comparable", "baseline_required", "legacy_scan"})
        self.assertIn("reason", comparison)
        self.assertIn("current_recorded_contract_version", comparison)

    def test_scan_manager_persists_findings_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)

            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                manager.enqueue_scan(scan["id"], asset, "fake", "quick", 3)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                second_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
                manager.enqueue_scan(second_scan["id"], asset, "fake", "quick", 3)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(second_scan["id"])
            finally:
                manager.shutdown()

        self.assertIsNotNone(detail)
        self.assertEqual(detail["status"], "completed")
        self.assertEqual(len(detail["findings"]), 2)
        self.assertEqual(detail["findings"][0]["scanner"], "fake")
        self.assertEqual(len(detail["artifacts"]), 1)
        self.assertEqual(detail["artifacts"][0]["label"], "fake-stdout")
        self.assertEqual(detail["comparison"]["new_count"], 1)

    def test_running_scan_detail_does_not_show_premature_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )

            completed_scan = database.create_scan(
                asset["id"],
                scanner="fake",
                mode="quick",
                max_runtime_seconds=3,
            )
            database.mark_scan_started(completed_scan["id"])
            database.add_findings(
                completed_scan["id"],
                asset["id"],
                [
                    UnifiedFinding(
                        rule_id="fake.issue",
                        title="Fake issue",
                        severity="medium",
                        url=str(asset["base_url"]),
                        description="Queued scan executed.",
                        evidence="fake-evidence",
                        recommendation="Fix the fake issue.",
                        source="fake",
                        scanner="fake",
                        category="test",
                    )
                ],
            )
            database.mark_scan_completed(completed_scan["id"])

            running_scan = database.create_scan(
                asset["id"],
                scanner="fake",
                mode="quick",
                max_runtime_seconds=3,
            )
            database.mark_scan_started(running_scan["id"])
            detail = database.get_scan_detail(running_scan["id"])

        self.assertIsNotNone(detail)
        self.assertEqual(detail["status"], "running")
        self.assertEqual(detail["comparison"]["previous_scan"]["id"], completed_scan["id"])
        self.assertEqual(detail["comparison"]["new_count"], 0)
        self.assertEqual(detail["comparison"]["resolved_count"], 0)
        self.assertEqual(detail["comparison"]["not_rechecked_count"], 1)

    def test_failed_scanner_persists_artifacts_and_marks_scan_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            scan = database.create_scan(asset["id"], scanner="failing", mode="quick", max_runtime_seconds=3)

            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                manager.enqueue_scan(scan["id"], asset, "failing", "quick", 3)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(scan["id"])
            finally:
                manager.shutdown()

        self.assertIsNotNone(detail)
        self.assertEqual(detail["status"], "failed")
        # The error field now carries the structured contract format
        # `[<code>] <message>` (e.g. "[scanner_execution_failed] scanner
        # execution failed") so an operator can grep on a stable code.
        # Assert containment of the human message rather than exact
        # equality so the test survives the structured-prefix wrapper.
        self.assertIn("scanner execution failed", detail["error"])
        self.assertEqual(len(detail["artifacts"]), 2)
        self.assertEqual(detail["artifacts"][0]["label"], "failing-stderr")
        self.assertEqual(detail["artifacts"][1]["artifact_type"], "error-details")
        self.assertEqual(len(detail["findings"]), 0)

    def test_scan_comparison_stays_within_same_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )

            quick_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
            database.mark_scan_started(quick_scan["id"])
            database.add_findings(
                quick_scan["id"],
                asset["id"],
                [
                    UnifiedFinding(
                        rule_id="fake.quick",
                        title="Quick issue",
                        severity="medium",
                        url=str(asset["base_url"]),
                        description="Quick finding",
                        evidence="quick",
                        recommendation="Fix quick finding.",
                        source="fake",
                        scanner="fake",
                        category="test",
                    )
                ],
            )
            database.mark_scan_completed(quick_scan["id"])

            full_scan = database.create_scan(asset["id"], scanner="fake", mode="full", max_runtime_seconds=3)
            database.mark_scan_started(full_scan["id"])
            database.add_findings(
                full_scan["id"],
                asset["id"],
                [
                    UnifiedFinding(
                        rule_id="fake.full",
                        title="Full issue",
                        severity="high",
                        url=str(asset["base_url"]),
                        description="Full finding",
                        evidence="full",
                        recommendation="Fix full finding.",
                        source="fake",
                        scanner="fake",
                        category="test",
                    )
                ],
            )
            database.mark_scan_completed(full_scan["id"])

            detail = database.get_scan_detail(full_scan["id"])

        self.assertIsNotNone(detail)
        self.assertIsNone(detail["comparison"]["previous_scan"])
        self.assertEqual(detail["comparison"]["new_count"], 0)
        self.assertEqual(detail["comparison"]["resolved_count"], 0)

    def test_validate_submission_blocks_duplicate_active_scan_and_respects_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":30,"per_asset_window_seconds":600,"per_asset_max_submissions":4,"max_concurrent_scans":1,"max_queued_scans":4,"queued_scan_ttl_seconds":900,"running_scan_grace_seconds":20,"watchdog_interval_seconds":10}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                first_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
                manager.enqueue_scan(first_scan["id"], asset, "fake", "quick", 3)
                self.assertEqual(
                    manager.validate_submission(asset, "fake", "quick"),
                    "A matching authorized scan is already queued or running for this asset.",
                )
            finally:
                manager.shutdown()

    def test_validate_submission_enforces_asset_cooldown_and_window_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":30,"per_asset_window_seconds":600,"per_asset_max_submissions":2}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                recent_scan = database.create_scan(
                    asset["id"],
                    scanner="fake",
                    target=asset["base_url"],
                    mode="quick",
                    user_id="analyst",
                    max_runtime_seconds=3,
                )
                database.mark_scan_completed(recent_scan["id"])
                cooldown_error = manager.validate_submission(
                    asset,
                    "fake",
                    "quick",
                    request_context={"user_id": "analyst"},
                )
                self.assertEqual(
                    cooldown_error,
                    "Wait about 30 seconds before queuing another authorized scan for this asset.",
                )
                within_window = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
                with database._lock, database._connect() as connection:
                    connection.execute(
                        "UPDATE scans SET requested_at = ? WHERE id = ?",
                        (within_window, recent_scan["id"]),
                    )
                    connection.commit()
                second_scan = database.create_scan(
                    asset["id"],
                    scanner="fake",
                    target=asset["base_url"],
                    mode="quick",
                    user_id="analyst",
                    max_runtime_seconds=3,
                )
                database.mark_scan_completed(int(second_scan["id"]))
                with database._lock, database._connect() as connection:
                    connection.execute(
                        "UPDATE scans SET requested_at = ? WHERE id = ?",
                        (within_window, int(second_scan["id"])),
                    )
                    connection.commit()
                window_error = manager.validate_submission(
                    asset,
                    "fake",
                    "quick",
                    request_context={"user_id": "analyst"},
                )
                self.assertEqual(
                    window_error,
                    "Too many recent authorized scan requests for this asset. Let the queue drain before starting more.",
                )
            finally:
                manager.shutdown()

    def test_watchdog_can_fail_stale_running_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=1)
            database.mark_scan_started(scan["id"])

            expired = database.expire_stale_scans(
                queued_ttl_seconds=900,
                running_grace_seconds=0,
                now=datetime.now(timezone.utc) + timedelta(seconds=5),
            )
            detail = database.get_scan_detail(scan["id"])

        self.assertEqual(expired, 1)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["status"], "failed")
        self.assertIn("watchdog", detail["error"])

    def test_runtime_limit_marks_scan_failed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            scan = database.create_scan(asset["id"], scanner="slow", mode="quick", max_runtime_seconds=1)

            manager = ScanManager(config, database, scanner_registry=SlowRegistry())
            try:
                manager.enqueue_scan(scan["id"], asset, "slow", "quick", 1)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(scan["id"])
            finally:
                manager.shutdown()

        self.assertIsNotNone(detail)
        self.assertEqual(detail["status"], "failed")
        self.assertIn("runtime limit", detail["error"])

    def test_submit_scan_serializes_queue_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"max_concurrent_scans":1,"max_queued_scans":4,"per_asset_cooldown_seconds":0,"per_asset_window_seconds":600,"per_asset_max_submissions":100,"queued_scan_ttl_seconds":900,"running_scan_grace_seconds":20,"watchdog_interval_seconds":10}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            assets = [
                create_verified_asset(
                    database,
                    name=f"Example {index}",
                    base_url=f"https://app.example.com/?asset={index}",
                    host="app.example.com",
                )
                for index in range(10)
            ]
            manager = ScanManager(config, database, scanner_registry=HoldRegistry())
            try:
                import concurrent.futures

                def submit(asset):
                    return manager.submit_scan(asset, "hold", "quick")

                with concurrent.futures.ThreadPoolExecutor(max_workers=len(assets)) as executor:
                    results = list(executor.map(submit, assets))

                accepted = [scan for scan, error in results if scan is not None and error is None]
                rejected = [error for scan, error in results if scan is None]
                self.assertEqual(len(accepted), 5)
                self.assertEqual(
                    [item["message"] for item in rejected],
                    ["The authorized scan queue is full right now. Wait for active jobs to finish."] * 5,
                )
                self.assertEqual({item["code"] for item in rejected}, {"queue_full"})
            finally:
                manager.shutdown()

    def test_submit_scan_serializes_duplicate_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"max_concurrent_scans":1,"max_queued_scans":4,"per_asset_cooldown_seconds":0,"per_asset_window_seconds":600,"per_asset_max_submissions":100,"queued_scan_ttl_seconds":900,"running_scan_grace_seconds":20,"watchdog_interval_seconds":10}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=HoldRegistry())
            try:
                import concurrent.futures

                def submit():
                    return manager.submit_scan(asset, "hold", "quick")

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                    results = list(executor.map(lambda _: submit(), range(8)))

                accepted = [scan for scan, error in results if scan is not None and error is None]
                rejected = [error for scan, error in results if scan is None]
                self.assertEqual(len(accepted), 1)
                self.assertEqual(
                    [item["message"] for item in rejected],
                    ["A matching authorized scan is already queued or running for this asset."] * 7,
                )
                self.assertEqual({item["code"] for item in rejected}, {"duplicate_active_scan"})
            finally:
                manager.shutdown()

    def test_validate_submission_blocks_quick_for_unverified_asset_but_allows_passive(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = database.create_asset(
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
                root_hostname="app.example.com",
                authorization_note="authorized",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                self.assertEqual(
                    manager.validate_submission(asset, "fake", "quick"),
                    "Quick scans require a verified asset. Complete DNS, file, or meta-tag verification first.",
                )
                self.assertIsNone(manager.validate_asset_scope(asset, "builtin-passive", "quick"))
            finally:
                manager.shutdown()

    def test_validate_submission_blocks_asset_outside_registered_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://outside.example.net",
                host="outside.example.net",
                root_hostname="example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                self.assertEqual(
                    manager.validate_submission(asset, "fake", "quick"),
                    "This asset target falls outside its registered hostname scope.",
                )
            finally:
                manager.shutdown()

    def test_validate_submission_allows_verified_subdomain_only_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            strict_asset = create_verified_asset(
                database,
                name="Strict",
                base_url="https://app.example.com",
                host="app.example.com",
                root_hostname="example.com",
                allow_subdomains=False,
            )
            scoped_asset = create_verified_asset(
                database,
                name="Scoped",
                base_url="https://sub.app.example.com",
                host="sub.app.example.com",
                root_hostname="app.example.com",
                allow_subdomains=True,
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                self.assertEqual(
                    manager.validate_submission(strict_asset, "fake", "quick"),
                    "This authorized asset is limited to its exact verified hostname.",
                )
                self.assertIsNone(manager.validate_submission(scoped_asset, "fake", "quick"))
            finally:
                manager.shutdown()

    def test_validate_submission_enforces_per_user_window_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_user_window_seconds":600,"per_user_max_submissions":2}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            assets = [
                create_verified_asset(
                    database,
                    name=f"Example {index}",
                    base_url=f"https://app{index}.example.com",
                    host=f"app{index}.example.com",
                )
                for index in range(3)
            ]
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                first_scan, first_error = manager.submit_scan(
                    assets[0],
                    "fake",
                    "quick",
                    request_context={"user_id": "analyst"},
                )
                second_scan, second_error = manager.submit_scan(
                    assets[1],
                    "fake",
                    "quick",
                    request_context={"user_id": "analyst"},
                )
                third_scan, third_error = manager.submit_scan(
                    assets[2],
                    "fake",
                    "quick",
                    request_context={"user_id": "analyst"},
                )
                self.assertIsNotNone(first_scan)
                self.assertIsNone(first_error)
                self.assertIsNotNone(second_scan)
                self.assertIsNone(second_error)
                self.assertIsNone(third_scan)
                self.assertEqual(
                    third_error["message"],
                    "User 'analyst' reached the authorized scan request limit for the last 600 seconds.",
                )
                self.assertEqual(third_error["code"], "user_window_limit")
            finally:
                manager.shutdown()

    def test_scan_detail_includes_audit_log_and_normalized_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                scan, error = manager.submit_scan(
                    asset,
                    "fake",
                    "quick",
                    request_context={
                        "user_id": "analyst",
                        "requester_ip": "127.0.0.1",
                        "requester_user_agent": "UnitTest/1.0",
                        "scan_reason": "Validate release hardening.",
                    },
                )
                self.assertIsNotNone(scan)
                self.assertIsNone(error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(int(scan["id"]))
            finally:
                manager.shutdown()

        self.assertIsNotNone(detail)
        self.assertEqual(detail["user_id"], "analyst")
        self.assertEqual(detail["requester_ip"], "127.0.0.1")
        self.assertEqual(detail["requester_user_agent"], "UnitTest/1.0")
        self.assertEqual(detail["scan_reason"], "Validate release hardening.")
        self.assertGreaterEqual(len(detail["events"]), 3)
        self.assertEqual(detail["events"][0]["event_type"], "queued")
        report = detail["report"]
        self.assertEqual(
            set(report.keys()),
            {
                "contract_version",
                "metadata",
                "summary",
                "findings",
                "informational_results",
                "tool_outputs",
                "tool_errors",
                "raw_artifacts",
                "remediation",
                "comparison",
                "events",
                # See assert_normalized_report_schema — `top_actions`
                # is part of the normalized report contract.
                "top_actions",
            },
        )
        self.assertEqual(report["metadata"]["requester"]["user_id"], "analyst")
        self.assertEqual(report["metadata"]["scan_reason"], "Validate release hardening.")
        self.assertEqual(report["summary"]["confirmed_count"], 1)
        self.assertEqual(report["summary"]["raw_artifact_count"], 0)
        self.assertTrue(report["remediation"]["text"])
        self.assertEqual(report["events"][0]["event_type"], "queued")

    def test_failed_scan_exposes_structured_tool_error_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            scan = database.create_scan(asset["id"], scanner="failing", mode="quick", max_runtime_seconds=3)

            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                manager.enqueue_scan(scan["id"], asset, "failing", "quick", 3)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(scan["id"])
            finally:
                manager.shutdown()

        self.assertEqual(detail["status"], "failed")
        self.assertTrue(any(artifact["artifact_type"] == "error-details" for artifact in detail["artifacts"]))
        self.assertIn("scanner_execution_failed", {item["code"] for item in detail["report"]["tool_errors"]})
        self.assertIn("execution", {item["phase"] for item in detail["report"]["tool_errors"]})

    def test_auth_profile_attaches_to_scan_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(
            os.environ,
            {"SITEWATCH_AUTH_SECRET_KEY": "unit-test-auth-secret"},
            clear=False,
        ):
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            profile = database.create_auth_profile(
                "Release Session",
                "custom_headers",
                {"headers": {"X-Session-ID": "abc123"}},
            )
            database.assign_auth_profile_to_asset(int(asset["id"]), int(profile["id"]))
            asset = database.get_asset(int(asset["id"])) or asset
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                scan, error = manager.submit_scan(asset, "fake", "quick", request_context={"user_id": "analyst"})
                self.assertIsNone(error)
                self.assertIsNotNone(scan)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(int(scan["id"]))
            finally:
                manager.shutdown()

        self.assertEqual(detail["auth_profile_id"], profile["id"])
        self.assertEqual(detail["report"]["metadata"]["auth_profile"]["name"], "Release Session")
        self.assertEqual(detail["report"]["metadata"]["auth_profile"]["profile_type"], "custom_headers")
        self.assertEqual(detail["report"]["metadata"]["asset"]["auth_profile"]["name"], "Release Session")
        self.assertTrue(detail["report"]["metadata"]["auth_profile"]["storage"]["encrypted_at_rest"])

    def test_fingerprint_stays_stable_and_recurring_across_rescans(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                first_scan, first_error = manager.submit_scan(asset, "fake", "quick")
                self.assertIsNone(first_error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                second_scan, second_error = manager.submit_scan(
                    asset,
                    "fake",
                    "quick",
                    request_context={"user_id": "followup"},
                )
                self.assertIsNone(second_error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                first_detail = database.get_scan_detail(int(first_scan["id"]))
                second_detail = database.get_scan_detail(int(second_scan["id"]))
            finally:
                manager.shutdown()

        first_issue = next(item for item in first_detail["report"]["findings"] if item["rule_id"] == "fake.issue")
        second_issue = next(item for item in second_detail["report"]["findings"] if item["rule_id"] == "fake.issue")
        self.assertEqual(first_issue["fingerprint"], second_issue["fingerprint"])
        self.assertEqual(second_issue["observation_state"], "recurring")
        self.assertEqual(second_issue["first_seen"], first_issue["last_seen"])
        self.assertEqual(second_detail["comparison"]["recurring_count"], 1)
        self.assertEqual(second_detail["comparison"]["new_count"], 1)

    def test_scan_report_export_matches_scan_detail_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            static_dir = root / "static"
            static_dir.mkdir(parents=True, exist_ok=True)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                scan, error = manager.submit_scan(asset, "fake", "quick")
                self.assertIsNone(error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(int(scan["id"]))
                state = AppState(
                    config=config,
                    database=database,
                    scan_manager=manager,
                    verifier=AssetVerificationService(config),
                    static_dir=static_dir,
                )
                handler = SiteWatchHandler.__new__(SiteWatchHandler)
                handler.server = SimpleNamespace(state=state)
                payload = handler._scan_detail_payload(detail)
                export_payload = handler._scan_report_export(detail)
            finally:
                manager.shutdown()

        self.assertEqual(payload["report"], export_payload)
        self.assertIn("scan_policy", export_payload["metadata"])
        self.assertIn("contract_version", export_payload)

    def test_asset_payload_contract_includes_scope_verification_and_auth_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(
            os.environ,
            {"SITEWATCH_AUTH_SECRET_KEY": "unit-test-auth-secret"},
            clear=False,
        ):
            root = Path(tmpdir)
            static_dir = root / "static"
            static_dir.mkdir(parents=True, exist_ok=True)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
                root_hostname="example.com",
                allow_subdomains=True,
            )
            profile = database.create_auth_profile(
                "API Bearer",
                "bearer_token",
                {"token": "secret-token", "header_name": "Authorization", "scheme": "Bearer"},
            )
            database.assign_auth_profile_to_asset(int(asset["id"]), int(profile["id"]))
            detail = database.get_asset_detail(int(asset["id"]))
            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                state = AppState(
                    config=config,
                    database=database,
                    scan_manager=manager,
                    verifier=AssetVerificationService(config),
                    static_dir=static_dir,
                )
                handler = SiteWatchHandler.__new__(SiteWatchHandler)
                handler.server = SimpleNamespace(state=state)
                payload = handler._asset_payload(detail)
            finally:
                manager.shutdown()

        self.assertEqual(
            set(payload.keys()),
            {
                "asset",
                "auth_profile",
                "scope",
                "verification",
                "scan_policies",
                "allowed_scan_modes",
                "recent_scans",
                "comparison",
            },
        )
        self.assertEqual(payload["scope"]["root_hostname"], "example.com")
        self.assertTrue(payload["scope"]["allow_subdomains"])
        self.assertEqual(payload["verification"]["status"], "verified")
        self.assertEqual(payload["auth_profile"]["profile_type"], "bearer_token")
        self.assertTrue(payload["auth_profile"]["storage"]["encrypted_at_rest"])
        self.assertIn(payload["comparison"]["status"], {"baseline_required", "legacy_scan", "comparable"})

    def test_legacy_scans_require_a_post_migration_baseline_before_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )

            def complete_scan(scan_id: int, *, title: str) -> None:
                database.mark_scan_started(scan_id)
                database.add_findings(
                    scan_id,
                    asset["id"],
                    [
                        UnifiedFinding(
                            rule_id="fake.issue",
                            title=title,
                            severity="medium",
                            url=str(asset["base_url"]),
                            description="Queued scan executed.",
                            evidence="fake-evidence",
                            recommendation="Fix the fake issue.",
                            source="fake",
                            scanner="fake",
                            category="test",
                        )
                    ],
                )
                database.mark_scan_completed(scan_id)

            legacy_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
            complete_scan(int(legacy_scan["id"]), title="Legacy issue")
            with database._lock, database._connect() as connection:
                connection.execute(
                    "UPDATE scans SET contract_version = '' WHERE id = ?",
                    (int(legacy_scan["id"]),),
                )
                connection.commit()

            legacy_detail = database.get_scan_detail(int(legacy_scan["id"]))
            first_current_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
            complete_scan(int(first_current_scan["id"]), title="Legacy issue")
            first_current_detail = database.get_scan_detail(int(first_current_scan["id"]))
            second_current_scan = database.create_scan(asset["id"], scanner="fake", mode="quick", max_runtime_seconds=3)
            complete_scan(int(second_current_scan["id"]), title="Legacy issue")
            second_current_detail = database.get_scan_detail(int(second_current_scan["id"]))
            asset_detail = database.get_asset_detail(int(asset["id"]))

        self.assertEqual(legacy_detail["comparison"]["status"], "legacy_scan")
        self.assertEqual(legacy_detail["recorded_contract_version"], LEGACY_SCAN_CONTRACT_VERSION)
        self.assertEqual(first_current_detail["comparison"]["status"], "baseline_required")
        self.assertEqual(first_current_detail["comparison"]["previous_scan"]["id"], legacy_scan["id"])
        self.assertEqual(first_current_detail["comparison"]["new_count"], 0)
        self.assertEqual(first_current_detail["comparison"]["resolved_count"], 0)
        self.assertEqual(first_current_detail["comparison"]["recurring_count"], 0)
        self.assertEqual(second_current_detail["comparison"]["status"], "comparable")
        self.assertEqual(second_current_detail["comparison"]["previous_scan"]["id"], first_current_scan["id"])
        self.assertEqual(second_current_detail["comparison"]["recurring_count"], 1)
        self.assertEqual(second_current_detail["comparison"]["new_count"], 0)
        self.assertEqual(asset_detail["comparison"]["status"], "comparable")

    def test_auth_profile_secrets_are_encrypted_at_rest_and_redacted_from_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(
            os.environ,
            {"SITEWATCH_AUTH_SECRET_KEY": "unit-test-auth-secret"},
            clear=False,
        ):
            root = Path(tmpdir)
            static_dir = root / "static"
            static_dir.mkdir(parents=True, exist_ok=True)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            profile = database.create_auth_profile(
                "Bearer Session",
                "bearer_token",
                {"token": "super-secret-token", "header_name": "Authorization", "scheme": "Bearer"},
            )
            database.assign_auth_profile_to_asset(int(asset["id"]), int(profile["id"]))
            asset = database.get_asset(int(asset["id"])) or asset
            public_profile = database.get_auth_profile(int(profile["id"]))
            internal_profile = database.get_auth_profile(int(profile["id"]), include_secrets=True)
            with database._connect() as connection:
                stored_row = connection.execute(
                    "SELECT settings_json, settings_encrypted FROM auth_profiles WHERE id = ?",
                    (int(profile["id"]),),
                ).fetchone()

            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                scan, error = manager.submit_scan(asset, "fake", "quick")
                self.assertIsNone(error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                detail = database.get_scan_detail(int(scan["id"]))
                state = AppState(
                    config=config,
                    database=database,
                    scan_manager=manager,
                    verifier=AssetVerificationService(config),
                    static_dir=static_dir,
                )
                handler = SiteWatchHandler.__new__(SiteWatchHandler)
                handler.server = SimpleNamespace(state=state)
                export_payload = handler._scan_report_export(detail)
                asset_payload = handler._asset_payload(database.get_asset_detail(int(asset["id"])))
            finally:
                manager.shutdown()

        self.assertEqual(int(stored_row["settings_encrypted"]), 1)
        self.assertNotIn("super-secret-token", str(stored_row["settings_json"]))
        self.assertEqual(internal_profile["settings"]["token"], "super-secret-token")
        self.assertTrue(public_profile["storage"]["encrypted_at_rest"])
        self.assertTrue(public_profile["storage"]["ready"])
        for payload in (
            public_profile,
            detail,
            detail["report"],
            export_payload,
            asset_payload,
        ):
            serialized = json.dumps(payload, sort_keys=True)
            self.assertNotIn("super-secret-token", serialized)
            self.assertNotIn("ciphertext", serialized)

    def test_scan_detail_and_export_contracts_stay_stable_for_passive_full_and_failed_scans(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            static_dir = root / "static"
            static_dir.mkdir(parents=True, exist_ok=True)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"],"queue":{"per_asset_cooldown_seconds":0}}',
                encoding="utf-8",
            )
            config = load_config(root)
            database = Database(root / "sitewatch.db")
            asset = create_verified_asset(
                database,
                name="Example",
                base_url="https://app.example.com",
                host="app.example.com",
            )
            passive_scan = database.create_scan(
                asset["id"],
                scanner="builtin-passive",
                mode="quick",
                max_runtime_seconds=3,
            )
            database.mark_scan_started(int(passive_scan["id"]))
            database.add_findings(
                int(passive_scan["id"]),
                asset["id"],
                [
                    UnifiedFinding(
                        rule_id="passive.header",
                        title="Missing header",
                        severity="low",
                        url=str(asset["base_url"]),
                        description="Header missing.",
                        evidence="x-frame-options missing",
                        recommendation="Add the header.",
                        source="builtin-passive",
                        scanner="builtin-passive",
                        category="headers",
                    )
                ],
            )
            database.mark_scan_completed(int(passive_scan["id"]))

            manager = ScanManager(config, database, scanner_registry=FakeRegistry())
            try:
                full_scan, full_error = manager.submit_scan(asset, "fake", "full")
                self.assertIsNone(full_error)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))
                failed_scan = database.create_scan(asset["id"], scanner="failing", mode="quick", max_runtime_seconds=3)
                manager.enqueue_scan(int(failed_scan["id"]), asset, "failing", "quick", 3)
                self.assertTrue(manager.wait_for_idle(timeout_seconds=3))

                state = AppState(
                    config=config,
                    database=database,
                    scan_manager=manager,
                    verifier=AssetVerificationService(config),
                    static_dir=static_dir,
                )
                handler = SiteWatchHandler.__new__(SiteWatchHandler)
                handler.server = SimpleNamespace(state=state)

                details = [
                    database.get_scan_detail(int(passive_scan["id"])),
                    database.get_scan_detail(int(full_scan["id"])),
                    database.get_scan_detail(int(failed_scan["id"])),
                ]
                detail_payloads = [with_contract_version(handler._scan_detail_payload(item)) for item in details]
                export_payloads = [with_contract_version(handler._scan_report_export(item)) for item in details]
            finally:
                manager.shutdown()

        for detail_payload, export_payload in zip(detail_payloads, export_payloads, strict=True):
            self.assertEqual(detail_payload["contract_version"], CONTRACT_VERSION)
            self.assertEqual(export_payload["contract_version"], CONTRACT_VERSION)
            self.assertEqual(detail_payload["report"], export_payload)
            self.assert_normalized_report_schema(export_payload)


if __name__ == "__main__":
    unittest.main()
