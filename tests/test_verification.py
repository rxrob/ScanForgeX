from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config
from sitewatch.verification import AUTO_METHOD, AssetVerificationService, FILE_METHOD


class AssetVerificationServiceTests(unittest.TestCase):
    def test_build_instructions_includes_all_methods(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = load_config(root)
            service = AssetVerificationService(config)
            asset = {
                "host": "app.example.com",
                "root_hostname": "example.com",
                "verification_token": "token-123",
                "verification_status": "unverified",
            }

            instructions = service.build_instructions(asset)

        self.assertEqual(instructions["token"], "token-123")
        self.assertEqual(
            instructions["methods"]["dns_txt"]["record_name"],
            "_sitewatch-challenge.example.com",
        )
        self.assertEqual(
            instructions["methods"]["file"]["url"],
            "https://example.com/.well-known/sitewatch-verification.txt",
        )
        self.assertIn("sitewatch-verification", instructions["methods"]["meta_tag"]["tag"])

    def test_verify_auto_succeeds_with_file_method(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config = load_config(root)
            service = AssetVerificationService(
                config,
                fetch_text=lambda url: "token-123" if ".well-known/" in url else "<html></html>",
                resolve_txt=lambda record_name: [],
            )
            asset = {
                "host": "app.example.com",
                "root_hostname": "example.com",
                "verification_token": "token-123",
                "verification_status": "unverified",
            }

            result = service.verify(asset, method=AUTO_METHOD)

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["method"], FILE_METHOD)


if __name__ == "__main__":
    unittest.main()
