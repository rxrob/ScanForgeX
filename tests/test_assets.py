from __future__ import annotations

import unittest

from sitewatch.assets import (
    default_base_url_for_host,
    host_within_scope,
    normalize_hostname,
    verification_status_label,
)


class AssetHelpersTests(unittest.TestCase):
    def test_normalize_hostname_from_url(self) -> None:
        self.assertEqual(
            normalize_hostname("HTTPS://App.Example.com/login"),
            "app.example.com",
        )

    def test_default_base_url_prefers_https_for_public_hosts(self) -> None:
        self.assertEqual(default_base_url_for_host("example.com"), "https://example.com")
        self.assertEqual(default_base_url_for_host("localhost"), "http://localhost")

    def test_host_within_scope_handles_subdomains(self) -> None:
        self.assertTrue(host_within_scope("app.example.com", "example.com", allow_subdomains=True))
        self.assertTrue(host_within_scope("example.com", "example.com"))
        self.assertFalse(host_within_scope("app.example.com", "example.com", allow_subdomains=False))
        self.assertFalse(host_within_scope("example.net", "example.com"))
        self.assertFalse(host_within_scope("evil-example.com", "example.com", allow_subdomains=True))

    def test_verification_status_label(self) -> None:
        self.assertEqual(verification_status_label("verified"), "Verified")
        self.assertEqual(verification_status_label("failed"), "Verification failed")
        self.assertEqual(verification_status_label("other"), "Unverified")


if __name__ == "__main__":
    unittest.main()
