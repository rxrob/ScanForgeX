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


class DnsResolverFailureMessagingTests(unittest.TestCase):
    """The DNS TXT check must surface clean, user-readable messages and the
    queried record name when the resolver fails."""

    def _service_with_resolver(self, resolver):
        with tempfile.TemporaryDirectory() as tmpdir:
            config = load_config(Path(tmpdir))
        return AssetVerificationService(
            config,
            fetch_text=lambda url: "",
            resolve_txt=resolver,
        )

    def _asset(self):
        return {
            "host": "app.example.com",
            "root_hostname": "example.com",
            "verification_token": "token-abc",
            "verification_status": "unverified",
        }

    def test_nxdomain_message_includes_record_name(self) -> None:
        def resolver(name):
            raise RuntimeError(f"no DNS record found at {name} (NXDOMAIN)")
        service = self._service_with_resolver(resolver)
        check = service._check_dns_txt(self._asset())
        self.assertFalse(check["success"])
        self.assertIn("_sitewatch-challenge.example.com", check["message"])
        self.assertIn("NXDOMAIN", check["message"])
        self.assertEqual(check["details"]["record_name"], "_sitewatch-challenge.example.com")

    def test_timeout_message_is_user_readable(self) -> None:
        def resolver(name):
            raise RuntimeError(f"DNS lookup timed out for {name}")
        service = self._service_with_resolver(resolver)
        check = service._check_dns_txt(self._asset())
        self.assertFalse(check["success"])
        self.assertIn("timed out", check["message"])
        self.assertIn("_sitewatch-challenge.example.com", check["message"])

    def test_unexpected_error_does_not_leak_traceback(self) -> None:
        def resolver(name):
            raise RuntimeError("upstream resolver returned malformed response")
        service = self._service_with_resolver(resolver)
        check = service._check_dns_txt(self._asset())
        self.assertFalse(check["success"])
        # Message should be a single short line, not a stack trace.
        self.assertNotIn("Traceback", check["message"])
        self.assertLess(len(check["message"]), 280)

    def test_default_resolver_uses_dnspython_when_available(self) -> None:
        # When dnspython is installed (which it is in our env), the resolver
        # path should not error out with the "install dig/nslookup" message.
        try:
            import dns  # noqa: F401
        except ImportError:
            self.skipTest("dnspython not installed")
        # Use a guaranteed-NXDOMAIN name to exercise the dnspython path.
        with self.assertRaises(RuntimeError) as ctx:
            AssetVerificationService._default_resolve_txt(
                "_sitewatch-noexist-1234567890.example.invalid"
            )
        msg = str(ctx.exception)
        self.assertNotIn("dig", msg.lower())
        self.assertNotIn("nslookup", msg.lower())


if __name__ == "__main__":
    unittest.main()
