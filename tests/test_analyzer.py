import unittest

from community_link_guard import analyze_message, analyze_url, extract_urls, registrable_domain
from community_link_guard.analyzer import levenshtein, skeleton
from community_link_guard.cli import main


def codes(verdict):
    return {f.code for f in verdict.findings}


class TrustedAndClean(unittest.TestCase):
    def test_trusted_domain_is_safe(self):
        v = analyze_url("https://discord.com/channels/123")
        self.assertEqual((v.score, v.level), (0, "safe"))
        self.assertIn("trusted_domain", codes(v))

    def test_trusted_subdomain_is_safe(self):
        self.assertEqual(analyze_url("https://support.discord.com/hc").level, "safe")

    def test_unknown_clean_domain_is_safe(self):
        v = analyze_url("https://example.org/docs")
        self.assertEqual(v.level, "safe")

    def test_custom_trusted_domain(self):
        v = analyze_url("https://mint.exampleproject.xyz/", trusted=("exampleproject.xyz",))
        self.assertEqual(v.level, "safe")

    def test_http_on_trusted_domain_still_flagged(self):
        v = analyze_url("http://discord.com/login")
        self.assertIn("plain_http", codes(v))
        self.assertGreater(v.score, 0)


class Lookalikes(unittest.TestCase):
    def test_digit_homograph(self):
        v = analyze_url("https://disc0rd.com/login")
        self.assertIn("homograph", codes(v))
        self.assertEqual(v.level, "high")

    def test_cyrillic_homograph(self):
        v = analyze_url("https://dіscord.com/login")  # Cyrillic і
        self.assertIn("homograph", codes(v))
        self.assertIn("unicode_host", codes(v))
        self.assertEqual(v.level, "high")

    def test_typosquat_one_char(self):
        v = analyze_url("https://metamaskk.io/")
        self.assertIn("lookalike_domain", codes(v))
        self.assertEqual(v.level, "high")

    def test_brand_in_subdomain(self):
        v = analyze_url("https://discord.com.evil-host.net/claim")
        self.assertIn("brand_in_subdomain", codes(v))
        self.assertEqual(v.level, "high")

    def test_brand_in_domain(self):
        v = analyze_url("https://discord-giveaway.xyz/claim")
        self.assertIn("brand_in_domain", codes(v))
        self.assertGreaterEqual(v.score, 50)

    def test_punycode_flagged(self):
        v = analyze_url("https://xn--dscord-5ya.com/")
        self.assertIn("punycode", codes(v))


class StructuralTricks(unittest.TestCase):
    def test_userinfo_trick(self):
        v = analyze_url("https://discord.com@evil-host.net/")
        self.assertIn("userinfo_trick", codes(v))
        self.assertEqual(v.host, "evil-host.net")

    def test_ip_host(self):
        v = analyze_url("https://185.220.10.4/login")
        self.assertIn("ip_host", codes(v))

    def test_shortener(self):
        v = analyze_url("https://bit.ly/3xYzAbc")
        self.assertIn("shortener", codes(v))
        self.assertEqual(v.level, "medium")

    def test_nonstandard_port(self):
        v = analyze_url("https://example.org:8443/")
        self.assertIn("nonstandard_port", codes(v))

    def test_deep_subdomains(self):
        v = analyze_url("https://a.b.c.d.example.org/")
        self.assertIn("deep_subdomains", codes(v))

    def test_suspicious_tld_is_weak_alone(self):
        v = analyze_url("https://someproject.click/")
        self.assertIn("suspicious_tld", codes(v))
        self.assertEqual(v.level, "safe")  # 10 points: noted, not condemned

    def test_bare_domain_without_scheme(self):
        v = analyze_url("disc0rd.com/login")
        self.assertEqual(v.level, "high")

    def test_unparseable(self):
        v = analyze_url("https://")
        self.assertIn("unparseable", codes(v))


class MessageScanning(unittest.TestCase):
    def test_extract_urls_trims_punctuation(self):
        urls = extract_urls("see https://example.org/a, and www.example.net/b.")
        self.assertEqual(urls, ["https://example.org/a", "www.example.net/b"])

    def test_worst_link_first(self):
        verdicts = analyze_message("ok https://discord.com/x bad https://disc0rd.com/y")
        self.assertEqual(verdicts[0].host, "disc0rd.com")
        self.assertEqual(verdicts[-1].level, "safe")

    def test_no_links(self):
        self.assertEqual(analyze_message("no links here"), [])


class HelpersAndCli(unittest.TestCase):
    def test_registrable_domain_two_part_suffix(self):
        self.assertEqual(registrable_domain("login.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("a.b.example.com"), "example.com")

    def test_levenshtein_and_skeleton(self):
        self.assertEqual(levenshtein("discord", "discrod"), 2)
        self.assertEqual(skeleton("disc0rd"), "discord")

    def test_cli_exit_codes(self):
        self.assertEqual(main(["https://discord.com/"]), 0)
        self.assertEqual(main(["https://bit.ly/abc"]), 1)
        self.assertEqual(main(["https://disc0rd.com/"]), 2)

    def test_verdict_to_dict(self):
        data = analyze_url("https://disc0rd.com/").to_dict()
        self.assertEqual(data["level"], "high")
        self.assertTrue(data["findings"])


if __name__ == "__main__":
    unittest.main()
