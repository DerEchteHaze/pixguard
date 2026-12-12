import unittest

from pixguard import Level, Scanner


class Links(unittest.TestCase):
    def level(self, text, source="text", **kw):
        return Scanner(**kw).scan_text(text, source).level

    def test_known_loggers_are_found_in_every_disguise(self):
        for text in ("https://grabify.link/ABC123", "look: grabify.link/ABC", "HTTPS://WWW.GRABIFY.LINK/x",
                     "[cute cat](https://grabify.link/x)", "[https://google.com](https://grabify.link/x)",
                     "<https://grabify.link/x>", "hxxps://grabify[.]link/x", "grabify (dot) link",
                     "https://grab\u200bify.link/x", "https://discord.com@grabify.link/x",
                     "https://discord.com:pw@grabify.link:443/x", "https://grabify.link\\@discord.com",
                     "https://a.b.iplogger.org/x.png", "https://google.com/url?q=https%3A%2F%2Fgrabify.link%2Fx",
                     "https://\uff47\uff52\uff41\uff42\uff49\uff46\uff59.link/x", "https://grabify\u3002link/x", "https://grabify%2Elink/x",
                     "https://grabify.link./x", "http://2no.co/1.jpg", "**grabify.link**", "||https://grabify.link/a||"):
            with self.subTest(text):
                self.assertEqual(self.level(text), Level.DANGEROUS)

    def test_harmless_texts(self):
        for text in ("", "hello", "https://notgrabify.link/x", "https://grabify.link.example.com/x",
                     "https://example.com/grabify.link", "I hurt my foot. Wiki says rest", "I hurt my foot.Wiki says rest",
                     "mail me at someone@grabify.link", "https://discord.com/channels/1/2", "https://youtu.be/abc",
                     "v1.2.3 is out", "gg...wp", "https://[broken", "https://example.com", "https://bit.ly/x"):
            with self.subTest(text):
                self.assertEqual(self.level(text), Level.SAFE)

    def test_short_links_only_count_in_pictures(self):
        self.assertEqual(self.level("https://bit.ly/x", "qr"), Level.SUSPICIOUS)
        self.assertEqual(self.level("bit.ly/x", "ocr"), Level.SUSPICIOUS)

    def test_phishing_list_is_only_a_suspicion(self):
        from pixguard.domains import load
        domain = sorted(d for d in load("phishing") if d not in load("ip_loggers"))[500]
        self.assertEqual(self.level(f"https://{domain}/x"), Level.SUSPICIOUS)

    def test_own_lists(self):
        self.assertEqual(self.level("https://evil.example/x", blocked=["https://www.evil.example/"]), Level.DANGEROUS)
        self.assertEqual(self.level("https://grabify.link/x", allowed=["grabify.link"]), Level.SAFE)

    def test_ocr_gap(self):
        self.assertEqual(self.level("grabify .link/abc", "ocr"), Level.DANGEROUS)
        self.assertEqual(self.level("my foot. wiki says", "ocr"), Level.SAFE)

    def test_ocr_reads_a_slash_as_a_letter(self):
        for text in ("https://grabify.linklABC123", "grabify.link1ABC123", "grabify.linkIABC123"):
            self.assertEqual(self.level(text, "ocr"), Level.DANGEROUS, text)
            self.assertEqual(self.level(text), Level.SAFE, text)
        self.assertEqual(self.level("https://example.linklABC123", "ocr"), Level.SAFE)

    def test_login_qr(self):
        self.assertEqual(self.level("https://discord.com/ra/abc", "qr"), Level.SUSPICIOUS)
        self.assertNotIn("abc", Scanner().scan_text("https://discord.com/ra/abc", "qr").findings[0].target)

    def test_target_is_not_clickable(self):
        finding = Scanner().scan_text("https://grabify.link/ABC`123").findings[0]
        self.assertEqual(finding.target, "hxxps://grabify[.]link/ABC")

    def test_target_has_no_markup(self):
        text = "https://%60%20%5Bclick%5D%28https%3Aevil%29%0A%60.grabify.link/x"
        finding = Scanner().scan_text(text).findings[0]
        self.assertRegex(finding.target, r"^hxxps://[\w.\-\[\]]+/x$")
        self.assertNotIn("(", finding.target)

    def test_long_text_is_fast(self):
        import time
        start = time.perf_counter()
        for text in ("a." * 10_000, "a-" * 10_000, "https://" * 2500, "[.]" * 6000, "https%3A%2F%2F" * 1400):
            self.level(text)
        self.assertLess(time.perf_counter() - start, 2)


if __name__ == "__main__":
    unittest.main()
