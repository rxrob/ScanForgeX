from __future__ import annotations

import unittest

from sitewatch.scanners.zap_report import parse_zap_report


class ZapReportTests(unittest.TestCase):
    def test_parses_site_style_report(self) -> None:
        report = """
        {
          "site": [
            {
              "@name": "https://example.com",
              "alerts": [
                {
                  "pluginid": "10010",
                  "alert": "Cookie No HttpOnly Flag",
                  "riskdesc": "Medium (Medium)",
                  "desc": "<p>Session cookie can be read by scripts.</p>",
                  "solution": "<p>Set HttpOnly.</p>",
                  "otherinfo": "sessionid",
                  "instances": [
                    {
                      "uri": "https://example.com/",
                      "method": "GET",
                      "param": "sessionid"
                    }
                  ]
                }
              ]
            }
          ]
        }
        """
        findings = parse_zap_report(report)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].source, "zap-report")
        self.assertEqual(findings[0].url, "https://example.com/")
        self.assertEqual(findings[0].confidence, "medium")
        self.assertTrue(findings[0].fingerprint)
        self.assertTrue(findings[0].remediation)


if __name__ == "__main__":
    unittest.main()
