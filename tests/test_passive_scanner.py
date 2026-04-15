from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.scanners.passive import PassiveScanner


class FakePassiveScanner(PassiveScanner):
    def __init__(self, config, responses):
        super().__init__(config)
        self.responses = responses

    def _fetch(self, url: str):  # type: ignore[override]
        normalized = self._normalize_url(url)
        if normalized not in self.responses:
            raise RuntimeError(f"Unexpected URL requested during test: {normalized}")
        return self.responses[normalized]


class PassiveScannerTests(unittest.TestCase):
    def test_scanner_flags_common_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["127.0.0.1"],"scan":{"max_pages":4,"timeout_seconds":5,"user_agent":"TestAgent"}}',
                encoding="utf-8",
            )
            config = load_config(root)

        base_url = "http://127.0.0.1/"
        responses = {
            "http://127.0.0.1/": {
                "url": "http://127.0.0.1/",
                "status_code": 200,
                "content_type": "text/html",
                "headers": {
                    "Server": "DemoServer/1.0",
                    "Set-Cookie": "sessionid=abc123",
                },
                "body": """
                    <html>
                      <head><title>Index of /</title></head>
                      <body>
                        <a href="/login">login</a>
                      </body>
                    </html>
                """,
                "links": {"/login"},
                "resources": set(),
                "forms": [],
                "title": "Index of /",
            },
            "http://127.0.0.1/login": {
                "url": "http://127.0.0.1/login",
                "status_code": 200,
                "content_type": "text/html",
                "headers": {},
                "body": """
                    <html>
                      <head><title>Login</title></head>
                      <body>
                        <form method="get" action="http://127.0.0.1/submit">
                          <input type="password" name="password" />
                        </form>
                      </body>
                    </html>
                """,
                "links": set(),
                "resources": set(),
                "forms": [
                    {
                        "method": "get",
                        "action": "http://127.0.0.1/submit",
                        "inputs": [{"type": "password", "name": "password"}],
                        "has_password": True,
                    }
                ],
                "title": "Login",
            },
            "http://127.0.0.1/.well-known/security.txt": {
                "url": "http://127.0.0.1/.well-known/security.txt",
                "status_code": 404,
                "content_type": "text/plain",
                "headers": {},
                "body": "Not found",
                "links": set(),
                "resources": set(),
                "forms": [],
                "title": "",
            },
        }

        scanner = FakePassiveScanner(config, responses)
        result = scanner.scan(base_url)

        rule_ids = {finding.rule_id for finding in result.findings}
        self.assertIn("transport.insecure_http", rule_ids)
        self.assertIn("content.directory_listing", rule_ids)
        self.assertIn("form.password_over_http", rule_ids)
        self.assertIn("form.password_get_method", rule_ids)
        self.assertIn("metadata.missing_security_txt", rule_ids)
        self.assertGreaterEqual(len(result.pages), 2)
        for finding in result.findings:
            self.assertTrue(finding.fingerprint)
            self.assertTrue(finding.remediation)
            self.assertIn(finding.confidence, {"medium", "high"})


if __name__ == "__main__":
    unittest.main()
