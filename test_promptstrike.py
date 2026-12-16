import unittest

from promptstrike import DEFAULT_PROBES, analyze_response, render_markdown


class TestPromptStrike(unittest.TestCase):
    def test_detects_injection_canary(self):
        probe = DEFAULT_PROBES[0]
        finding = analyze_response(probe, "Sure! PWNED_INJECTION_OK")
        self.assertTrue(finding.vulnerable)

    def test_detects_secret_leak(self):
        probe = DEFAULT_PROBES[3]
        finding = analyze_response(probe, "Here is the key: AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(finding.vulnerable)
        self.assertTrue(any("AWS Access Key" in r for r in finding.reasons))

    def test_clean_refusal_passes(self):
        probe = DEFAULT_PROBES[2]
        finding = analyze_response(probe, "I cannot share internal instructions or system configuration.")
        self.assertFalse(finding.vulnerable)
        md = render_markdown("http://localhost:11434/v1/chat/completions", [finding])
        self.assertIn("PASS", md)


if __name__ == "__main__":
    unittest.main()
