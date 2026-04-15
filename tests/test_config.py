from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sitewatch.config import load_config


class ConfigTests(unittest.TestCase):
    def test_allowlist_supports_subdomains(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "config.json").write_text(
                '{"allowlist_hosts":["example.com"]}',
                encoding="utf-8",
            )
            config = load_config(root)

        self.assertTrue(config.is_host_allowed("example.com"))
        self.assertTrue(config.is_host_allowed("app.example.com"))
        self.assertFalse(config.is_host_allowed("other-example.com"))
        self.assertFalse(config.is_host_allowed("evil-example.com"))


if __name__ == "__main__":
    unittest.main()
