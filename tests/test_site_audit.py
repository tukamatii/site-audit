import datetime as dt
import gzip
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import site_audit as sa  # noqa: E402

TODAY = dt.date(2026, 12, 17)


class NormalizeHostTest(unittest.TestCase):
    def test_plain_domain(self):
        self.assertEqual(sa.normalize_host("Example.RU"), "example.ru")

    def test_url_with_path(self):
        self.assertEqual(sa.normalize_host("https://shop.example.ru/catalog?a=1"), "shop.example.ru")

    def test_trailing_dot(self):
        self.assertEqual(sa.normalize_host("example.ru."), "example.ru")

    def test_garbage(self):
        with self.assertRaises(ValueError):
            sa.normalize_host("https://")


class PhpVersionTest(unittest.TestCase):
    def test_no_php(self):
        self.assertIsNone(sa.php_version_status("nginx/1.27.0", TODAY))

    def test_ancient(self):
        status, _ = sa.php_version_status("PHP/7.4.33", TODAY)
        self.assertEqual(status, sa.FAIL)

    def test_ended(self):
        status, text = sa.php_version_status("PHP/8.1.31", TODAY)
        self.assertEqual(status, sa.FAIL)
        self.assertIn("31.12.2025", text)

    def test_ends_soon(self):
        status, _ = sa.php_version_status("PHP/8.2.20", TODAY)
        self.assertEqual(status, sa.WARN)

    def test_supported(self):
        status, _ = sa.php_version_status("PHP/8.4.28", TODAY)
        self.assertEqual(status, sa.OK)

    def test_newer_than_table(self):
        status, _ = sa.php_version_status("PHP/9.0.1", TODAY)
        self.assertEqual(status, sa.OK)


class CertTest(unittest.TestCase):
    def test_days_left(self):
        now = dt.datetime(2026, 12, 17, tzinfo=dt.timezone.utc)
        self.assertEqual(sa.cert_days_left("Jan  6 12:00:00 2027 GMT", now), 20)

    def test_issuer(self):
        cert = {"issuer": ((("countryName", "US"),), (("organizationName", "Let's Encrypt"),), (("commonName", "R11"),))}
        self.assertEqual(sa.cert_issuer(cert), "Let's Encrypt")


class CmsTest(unittest.TestCase):
    def test_generator(self):
        body = b'<html><meta name="generator" content="WordPress 6.4.2" /></html>'
        self.assertEqual(sa.detect_cms({}, body), "WordPress 6.4.2")

    def test_wordpress_paths(self):
        self.assertEqual(sa.detect_cms({}, b'<link href="/wp-content/themes/x/style.css">'), "WordPress")

    def test_bitrix(self):
        self.assertEqual(sa.detect_cms({}, b'<script src="/bitrix/js/main/core.js"></script>'), "1С-Битрикс")

    def test_unknown(self):
        self.assertIsNone(sa.detect_cms({}, b"<html></html>"))


class SafetyTest(unittest.TestCase):
    def test_md_cell_escapes_markup_and_newlines(self):
        cell = sa.md_cell("<script>x</script>\n[link](http://evil) `code` a|b")
        self.assertNotIn("\n", cell)
        self.assertIn("\\<script\\>", cell)
        self.assertIn("\\[link\\]", cell)
        self.assertIn("\\`code\\`", cell)
        self.assertIn("a\\|b", cell)

    def test_md_cell_truncates(self):
        self.assertLessEqual(len(sa.md_cell("x" * 1000)), sa.MAX_CELL_CHARS)

    def test_same_site(self):
        self.assertTrue(sa.same_site("example.ru", "https://www.example.ru/"))
        self.assertTrue(sa.same_site("www.example.ru", "https://example.ru/ru/"))
        self.assertFalse(sa.same_site("example.ru", "http://example.ru/"))
        self.assertFalse(sa.same_site("example.ru", "https://example.ru:8443/"))
        self.assertFalse(sa.same_site("example.ru", "https://127.0.0.1/"))
        self.assertFalse(sa.same_site("example.ru", "https://evil.example.com/"))

    def test_meta_attribute_order(self):
        body = b'<meta content="Joomla! 4.2" name="generator">'
        self.assertEqual(sa.detect_cms({}, body), "Joomla! 4.2")

    def test_huge_meta_tag_is_fast(self):
        body = b"<meta " + b"name=generator " * 40000
        started = time.monotonic()
        self.assertIsNone(sa.detect_cms({}, body))
        self.assertLess(time.monotonic() - started, 1.0)


class DecodeBodyTest(unittest.TestCase):
    def test_gzip(self):
        self.assertEqual(sa.decode_body(gzip.compress(b"hello"), "gzip"), b"hello")

    def test_truncated_gzip(self):
        plain = b",".join(str(i * 7919).encode() for i in range(20000))
        data = gzip.compress(plain)
        partial = sa.decode_body(data[: len(data) // 2], "gzip")
        self.assertTrue(partial)
        self.assertTrue(plain.startswith(partial))

    def test_identity(self):
        self.assertEqual(sa.decode_body(b"raw", ""), b"raw")


class HeadersTest(unittest.TestCase):
    def statuses(self, headers):
        report = sa.Report("example.ru")
        sa.check_headers(report, headers, TODAY)
        return {f.check: f.status for f in report.findings}

    def test_good_headers(self):
        result = self.statuses({
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "x-frame-options": "SAMEORIGIN",
            "content-encoding": "gzip",
            "server": "nginx",
        })
        self.assertTrue(all(status == sa.OK for status in result.values()), result)

    def test_small_body_needs_no_compression(self):
        report = sa.Report("example.ru")
        sa.check_headers(report, {}, TODAY, body_size=200)
        status = {f.check: f.status for f in report.findings}["Сжатие"]
        self.assertEqual(status, sa.OK)

    def test_bad_headers(self):
        result = self.statuses({"server": "Apache/2.4.41 (Ubuntu)", "x-powered-by": "PHP/7.4.3"})
        self.assertEqual(result["Версия PHP"], sa.FAIL)
        self.assertEqual(result["Заголовок Server"], sa.WARN)
        self.assertEqual(result["HSTS"], sa.WARN)
        self.assertEqual(result["Сжатие"], sa.WARN)


class RenderTest(unittest.TestCase):
    def test_markdown(self):
        report = sa.Report("example.ru")
        report.add("HSTS", "a|b", sa.WARN)
        report.add("DNS", "1.2.3.4", sa.OK)
        text = sa.render_markdown([report], TODAY)
        self.assertIn("| example.ru | 0 | 1 |", text)
        self.assertIn("a\\|b", text)
        self.assertIn("17.12.2026", text)


if __name__ == "__main__":
    unittest.main()
