from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.scanners.models import ScannerExecutionError
from sitewatch.scanners.nuclei import NucleiScanner
from sitewatch.scanners.subprocess_runner import SubprocessExecutionError, ToolExecution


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

            args = runner.calls[0]["args"]
            self.assertIn("-u", args)
            self.assertIn("-jle", args)
            self.assertIn("-duc", args)
            self.assertIn("-or", args)
            self.assertIn("-ot", args)
            self.assertEqual(runner.calls[0]["timeout_seconds"], 120)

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
            fake_nuclei = root / "fake-nuclei"
            fake_nuclei.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_nuclei.chmod(0o755)
            (root / "config.json").write_text(
                f'{{"allowlist_hosts":["example.com"],"scanner_tools":{{"nuclei_path":"{fake_nuclei}"}}}}',
                encoding="utf-8",
            )
            config = load_config(root)
            scanner = NucleiScanner(config, runner=TimeoutRunner())

            with self.assertRaises(ScannerExecutionError) as ctx:
                scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

        self.assertIn("timed out", str(ctx.exception))
        self.assertIsNotNone(ctx.exception.result)
        self.assertEqual(ctx.exception.result.errors[0].code, "tool_timeout")
        self.assertEqual(
            [artifact.label for artifact in ctx.exception.result.artifacts],
            ["nuclei-jsonl", "nuclei-stdout", "nuclei-stderr", "tool_timeout"],
        )


if __name__ == "__main__":
    unittest.main()
