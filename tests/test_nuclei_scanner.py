from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.scanners.models import ScannerExecutionError
from sitewatch.scanners.nuclei import NucleiScanner
from sitewatch.scanners.subprocess_runner import SubprocessExecutionError, ToolExecution


def _seed_nuclei_templates_fixture(root: Path) -> Path:
    """Pre-populate the nuclei templates root the scanner expects so
    `_ensure_templates_available` short-circuits on the cached
    `_templates_root_has_yaml(...)` check and never invokes
    `nuclei -update-templates` against the FakeRunner. The scanner
    treats *any* `*.yaml` under
    `<base_dir>/.sitewatch-runtime/nuclei/home/nuclei-templates/` as a
    valid bootstrap, so a single placeholder file is enough.
    """
    templates_root = root / ".sitewatch-runtime" / "nuclei" / "home" / "nuclei-templates"
    templates_root.mkdir(parents=True, exist_ok=True)
    (templates_root / "fixture.yaml").write_text(
        "id: sitewatch-test-fixture\ninfo:\n  name: fixture\n  severity: info\n",
        encoding="utf-8",
    )
    return templates_root


class FakeNucleiRunner:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def run(self, args, *, timeout_seconds, cwd=None, env=None):  # type: ignore[override]
        self.calls.append(
            {
                "args": list(args),
                "timeout_seconds": timeout_seconds,
                "cwd": cwd,
                "env": dict(env or {}),
            }
        )
        # The scanner now performs a separate `-update-templates`
        # bootstrap call before the real scan. The templates fixture
        # makes that path a no-op for the happy case, but if any test
        # somehow reaches here without the fixture we still want a
        # graceful return rather than a ValueError on `args.index`.
        if "-update-templates" in args:
            return ToolExecution(
                args=list(args), returncode=0, stdout="", stderr="", duration_ms=1,
            )
        output_path = Path(args[args.index("-jle") + 1])
        output_path.write_text(
            """
{"template-id":"CVE-2024-0001","template-url":"https://example.com/template","info":{"name":"Demo CVE","severity":"critical","description":"Demonstration issue","reference":["https://example.com/advisory"],"classification":{"cve-id":["CVE-2024-0001"]},"tags":["cve","demo"]},"matched-at":"https://app.example.com/login","matcher-name":"word","extracted-results":["admin portal"],"type":"http","curl-command":"curl -i https://app.example.com/login"}
            """.strip(),
            encoding="utf-8",
        )
        return ToolExecution(
            args=list(args),
            returncode=0,
            stdout="nuclei finished",
            stderr="",
            duration_ms=18,
        )


class NucleiScannerTests(unittest.TestCase):
    def test_nuclei_scanner_normalizes_findings_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_nuclei_templates_fixture(root)
            fake_nuclei = root / "fake-nuclei"
            fake_nuclei.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_nuclei.chmod(0o755)
            (root / "config.json").write_text(
                f"""
                {{
                  "allowlist_hosts": ["example.com"],
                  "scanner_tools": {{
                    "nuclei_path": "{fake_nuclei}",
                    "testssl_path": "tools/testssl.sh/testssl.sh",
                    "nuclei_timeout_seconds": 120,
                    "testssl_timeout_seconds": 90,
                    "nuclei_rate_limit": 7,
                    "nuclei_concurrency": 3,
                    "nuclei_bulk_size": 1
                  }}
                }}
                """,
                encoding="utf-8",
            )
            config = load_config(root)

            runner = FakeNucleiRunner()
            scanner = NucleiScanner(config, runner=runner)
            result = scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

            self.assertEqual(result.scanner, "nuclei")
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].severity, "critical")
            self.assertEqual(result.findings[0].scanner, "nuclei")
            self.assertEqual(result.findings[0].confidence, "high")
            self.assertTrue(result.findings[0].fingerprint)
            self.assertTrue(result.findings[0].remediation)
            self.assertEqual(result.findings[0].metadata["template_url"], "https://example.com/template")
            self.assertEqual(len(result.artifacts), 2)

            # The scanner now batches templates (`nuclei_bulk_size=1`
            # above × N built-in templates → N scan calls). Inspect the
            # first real scan call — the `-update-templates` bootstrap
            # is short-circuited by the templates fixture.
            scan_calls = [c for c in runner.calls if "-update-templates" not in c["args"]]
            self.assertGreaterEqual(len(scan_calls), 1)
            args = scan_calls[0]["args"]
            self.assertIn("-u", args)
            self.assertIn("-jle", args)
            self.assertIn("-duc", args)
            self.assertIn("-or", args)
            self.assertIn("-ot", args)
            # The scanner now batches templates and derives a per-batch
            # budget = max(_MIN_BATCH_BUDGET_SECONDS=8,
            #              total_budget // num_batches), capped by the
            # remaining wall-clock budget. Assert the bound rather than
            # the old exact-equality so the test survives template-count
            # / batch-size tuning.
            self.assertGreaterEqual(scan_calls[0]["timeout_seconds"], 8)
            self.assertLessEqual(scan_calls[0]["timeout_seconds"], 120)

    def test_nuclei_scanner_preserves_artifacts_on_parse_error(self) -> None:
        class MalformedRunner(FakeNucleiRunner):
            def run(self, args, *, timeout_seconds, cwd=None, env=None):  # type: ignore[override]
                self.calls.append(
                    {
                        "args": list(args),
                        "timeout_seconds": timeout_seconds,
                        "cwd": cwd,
                        "env": dict(env or {}),
                    }
                )
                output_path = Path(args[args.index("-jle") + 1])
                output_path.write_text("{not-json}\n", encoding="utf-8")
                return ToolExecution(
                    args=list(args),
                    returncode=0,
                    stdout="nuclei finished",
                    stderr="",
                    duration_ms=12,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_nuclei_templates_fixture(root)
            fake_nuclei = root / "fake-nuclei"
            fake_nuclei.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_nuclei.chmod(0o755)
            (root / "config.json").write_text(
                f'{{"allowlist_hosts":["example.com"],"scanner_tools":{{"nuclei_path":"{fake_nuclei}"}}}}',
                encoding="utf-8",
            )
            config = load_config(root)
            scanner = NucleiScanner(config, runner=MalformedRunner())

            with self.assertRaises(ScannerExecutionError) as ctx:
                scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

        self.assertIn("Failed to parse Nuclei output", str(ctx.exception))
        self.assertIsNotNone(ctx.exception.result)
        self.assertEqual(ctx.exception.result.errors[0].code, "parse_failure")
        self.assertEqual(len(ctx.exception.result.artifacts), 3)
        self.assertEqual(ctx.exception.result.artifacts[0].label, "nuclei-jsonl")

    def test_nuclei_scanner_preserves_artifacts_on_timeout(self) -> None:
        class TimeoutRunner(FakeNucleiRunner):
            def run(self, args, *, timeout_seconds, cwd=None, env=None):  # type: ignore[override]
                self.calls.append(
                    {
                        "args": list(args),
                        "timeout_seconds": timeout_seconds,
                        "cwd": cwd,
                        "env": dict(env or {}),
                    }
                )
                output_path = Path(args[args.index("-jle") + 1])
                output_path.write_text('{"template-id":"partial"}\n', encoding="utf-8")
                raise SubprocessExecutionError(
                    "nuclei timed out after 5 seconds.",
                    command=list(args),
                    stdout="partial stdout",
                    stderr="partial stderr",
                    duration_ms=5000,
                    returncode=-9,
                    timed_out=True,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _seed_nuclei_templates_fixture(root)
            fake_nuclei = root / "fake-nuclei"
            fake_nuclei.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_nuclei.chmod(0o755)
            (root / "config.json").write_text(
                f'{{"allowlist_hosts":["example.com"],"scanner_tools":{{"nuclei_path":"{fake_nuclei}"}}}}',
                encoding="utf-8",
            )
            config = load_config(root)
            scanner = NucleiScanner(config, runner=TimeoutRunner())

            # The scanner now batches templates and treats per-batch
            # timeouts as recoverable: any JSONL salvaged from a timed-
            # out batch is still parsed, the timeout is recorded as a
            # tool_error, and the run returns a ScanResult instead of
            # raising. ScannerExecutionError is reserved for the case
            # where every batch failed AND nothing was salvaged.
            result = scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

        # The salvaged partial output contained one JSONL line with
        # template-id="partial". The scanner must parse that into a
        # finding with the same rule_id so the operator can see what
        # was already detected before the timeout fired, instead of
        # losing the partial signal.
        self.assertGreaterEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "partial")
        # Every batch timeout must be recorded as a structured tool
        # error so the scan is reported as partial_complete (not
        # silently "ok") in the UI.
        self.assertTrue(result.errors, "expected at least one tool_timeout error to be recorded")
        self.assertEqual(result.errors[0].code, "tool_timeout")
        # Artifacts include the salvaged JSONL plus stdout/stderr from
        # the timed-out batches; the exact set depends on batch count
        # so just assert the salvaged JSONL artifact is present.
        artifact_labels = [a.label for a in result.artifacts]
        self.assertIn("nuclei-jsonl", artifact_labels)


if __name__ == "__main__":
    unittest.main()
