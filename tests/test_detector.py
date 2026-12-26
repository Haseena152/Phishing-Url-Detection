import unittest

from detector import analyze_url


class AnalyzeUrlTests(unittest.TestCase):
    def test_normal_https_url_is_only_safe_looking(self):
        result = analyze_url("https://www.example.com")
        self.assertEqual(result["status"], "Safe-looking")
        self.assertEqual(result["score"], 0)
        self.assertIn("No obvious warning signs", result["reasons"][0])

    def test_http_url_is_suspicious(self):
        result = analyze_url("http://example.com")
        self.assertEqual(result["status"], "Suspicious")
        self.assertTrue(any("HTTPS is not used" in reason for reason in result["reasons"]))

    def test_long_url_adds_warning(self):
        result = analyze_url("https://example.com/" + "a" * 110)
        self.assertTrue(any("unusually long" in reason for reason in result["reasons"]))
        self.assertGreaterEqual(result["score"], 15)

    def test_at_symbol_is_high_risk(self):
        result = analyze_url("https://trusted.example@attacker.example")
        self.assertEqual(result["status"], "High Risk")
        self.assertTrue(any("@ symbol" in reason for reason in result["reasons"]))

    def test_suspicious_keyword_is_reported(self):
        result = analyze_url("https://example.com/account")
        self.assertTrue(any("account" in reason for reason in result["reasons"]))

    def test_ip_address_host_is_reported(self):
        result = analyze_url("http://192.0.2.10/login")
        self.assertTrue(any("IP address" in reason for reason in result["reasons"]))
        self.assertEqual(result["status"], "High Risk")

    def test_scheme_is_added_to_bare_domain(self):
        result = analyze_url("example.com")
        self.assertEqual(result["url"], "https://example.com")

    def test_empty_input_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Please enter a URL"):
            analyze_url("  ")

    def test_invalid_urls_are_rejected(self):
        for url in ("javascript:alert(1)", "https:///missing-host", "https://bad host"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    analyze_url(url)

    def test_deeply_nested_hostname_is_reported(self):
        result = analyze_url("https://one.two.three.example.com")
        self.assertTrue(any("nested subdomain" in reason for reason in result["reasons"]))

    def test_punycode_domain_gets_a_lookalike_warning(self):
        result = analyze_url("https://xn--pple-43d.com")
        self.assertTrue(any("punycode label" in reason for reason in result["reasons"]))
        self.assertEqual(result["status"], "Suspicious")


if __name__ == "__main__":
    unittest.main()
