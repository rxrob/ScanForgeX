from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.scanners.models import ScannerExecutionError
from sitewatch.scanners.subprocess_runner import ToolExecution
from sitewatch.scanners.testssl import TestsslScanner


class FakeTestsslRunner:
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
        output_path = Path(args[args.index("--jsonfile") + 1])
        output_path.write_text(
            """
            [
              {"service":"https://app.example.com","ip":"203.0.113.9"},
              {"id":"engine_problem","severity":"WARN","finding":"Local OpenSSL engine warning"},
              {"id":"heartbleed","severity":"CRITICAL","finding":"Server appears vulnerable to Heartbleed","cve":"CVE-2014-0160","cwe":"CWE-126"},
              {"id":"tlsv1","severity":"LOW","finding":"TLS 1.0 is still enabled"},
              {"id":"cipher_order","severity":"OK","finding":"Cipher order is enforced"}
            ]
            """.strip(),
            encoding="utf-8",
        )
        return ToolExecution(
            args=list(args),
            returncode=0,
            stdout="testssl finished",
            stderr="",
            duration_ms=24,
        )


class TestsslScannerTests(unittest.TestCase):
    def test_testssl_scanner_normalizes_findings_and_sets_safe_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_testssl = root / "tools" / "testssl.sh" / "testssl.sh"
            fake_testssl.parent.mkdir(parents=True, exist_ok=True)
            fake_testssl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_testssl.chmod(0o755)
            (root / "config.json").write_text(
                f'{{"allowlist_hosts":["example.com"],"scanner_tools":{{"testssl_path":"{fake_testssl}","nuclei_timeout_seconds":300,"testssl_timeout_seconds":60}}}}',
                encoding="utf-8",
            )
            config = load_config(root)

            runner = FakeTestsslRunner()
            scanner = TestsslScanner(config, runner=runner)
            result = scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

            self.assertEqual(result.scanner, "testssl")
            self.assertEqual(len(result.findings), 2)
            self.assertEqual(result.findings[0].scanner, "testssl")
            self.assertTrue(result.findings[0].fingerprint)
            self.assertIn(result.findings[0].confidence, {"high", "medium"})
            self.assertIn(result.findings[0].severity, {"critical", "low"})
            self.assertTrue(result.findings[0].remediation)
            self.assertEqual(len(result.artifacts), 2)

            args = runner.calls[0]["args"]
            self.assertEqual(args[0], str(fake_testssl))
            self.assertIn("--quiet", args)
            self.assertIn("--color", args)
            self.assertIn("--jsonfile", args)
            self.assertIn("--ip", args)
            self.assertIn("--protocols", args)
            self.assertIn("--ids-friendly", args)
            self.assertEqual(runner.calls[0]["env"]["OFFENSIVE"], "false")

    def test_testssl_scanner_preserves_artifacts_on_parse_error(self) -> None:
        class MalformedRunner(FakeTestsslRunner):
            def run(self, args, *, timeout_seconds, cwd=None, env=None):  # type: ignore[override]
                self.calls.append(
                    {
                        "args": list(args),
                        "timeout_seconds": timeout_seconds,
                        "cwd": cwd,
                        "env": dict(env or {}),
                    }
                )
                output_path = Path(args[args.index("--jsonfile") + 1])
                output_path.write_text("{not-json}\n", encoding="utf-8")
                return ToolExecution(
                    args=list(args),
                    returncode=0,
                    stdout="testssl finished",
                    stderr="",
                    duration_ms=9,
                )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_testssl = root / "tools" / "testssl.sh" / "testssl.sh"
            fake_testssl.parent.mkdir(parents=True, exist_ok=True)
            fake_testssl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_testssl.chmod(0o755)
            (root / "config.json").write_text(
                f'{{"allowlist_hosts":["example.com"],"scanner_tools":{{"testssl_path":"{fake_testssl}"}}}}',
                encoding="utf-8",
            )
            config = load_config(root)
            scanner = TestsslScanner(config, runner=MalformedRunner())

            with self.assertRaises(ScannerExecutionError) as ctx:
                scanner.run({"base_url": "https://app.example.com", "host": "app.example.com"})

        self.assertIn("Failed to parse testssl.sh output", str(ctx.exception))
        self.assertIsNotNone(ctx.exception.result)
        self.assertEqual(ctx.exception.result.errors[0].code, "parse_failure")
        self.assertEqual(len(ctx.exception.result.artifacts), 3)
        self.assertEqual(ctx.exception.result.artifacts[0].label, "testssl-json")


if __name__ == "__main__":
    unittest.main()
