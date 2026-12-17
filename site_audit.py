#!/usr/bin/env python3
"""Passive website check: TLS, HTTPS redirect, security headers, PHP and CMS versions, response time.

Makes only the requests an ordinary visitor makes: one TLS handshake, GET / over HTTP and HTTPS.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import re
import socket
import ssl
import sys
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlsplit

OK = "ok"
WARN = "warn"
FAIL = "fail"
STATUS_LABEL = {OK: "✅ норма", WARN: "⚠️ внимание", FAIL: "❌ проблема"}

PHP_SECURITY_EOL = {
    (8, 1): dt.date(2025, 12, 31),
    (8, 2): dt.date(2026, 12, 31),
    (8, 3): dt.date(2027, 12, 31),
    (8, 4): dt.date(2028, 12, 31),
    (8, 5): dt.date(2029, 12, 31),
}
OLDEST_TRACKED_PHP = min(PHP_SECURITY_EOL)

CERT_WARN_DAYS = 21
TTFB_WARN_SECONDS = 0.8
TTFB_FAIL_SECONDS = 2.0
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 512 * 1024
CMS_SCAN_BYTES = 256 * 1024
MIN_COMPRESSIBLE_BYTES = 1024
MAX_CELL_CHARS = 200
META_TAG_RE = re.compile(r"<meta\b[^>]{0,2048}>", re.I)
META_ATTR_RE = re.compile(r"""([a-zA-Z-]+)\s*=\s*(["'])([^"'<>]{0,200})\2""")
MARKDOWN_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|])")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass
class Finding:
    check: str
    result: str
    status: str


@dataclass
class Report:
    host: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, check: str, result: str, status: str) -> None:
        self.findings.append(Finding(check, result, status))

    def count(self, status: str) -> int:
        return sum(1 for f in self.findings if f.status == status)


@dataclass
class HttpResult:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    ttfb: float


def normalize_host(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "//" + value
    host = urlsplit(value).hostname
    if not host:
        raise ValueError(f"не удалось разобрать адрес: {value!r}")
    return host.lower().rstrip(".")


def php_version_status(header_value: str, today: dt.date) -> tuple[str, str] | None:
    match = re.search(r"PHP/(\d+)\.(\d+)(?:\.(\d+))?", header_value)
    if not match:
        return None
    major, minor = int(match.group(1)), int(match.group(2))
    version = match.group(0).split("/", 1)[1]
    eol = PHP_SECURITY_EOL.get((major, minor))
    if eol is None:
        if (major, minor) < OLDEST_TRACKED_PHP:
            return FAIL, f"PHP {version}: версия давно без обновлений безопасности"
        return OK, f"PHP {version}"
    if eol < today:
        return FAIL, f"PHP {version}: обновления безопасности закончились {eol:%d.%m.%Y}"
    days_left = (eol - today).days
    if days_left <= 180:
        return WARN, f"PHP {version}: обновления безопасности закончатся {eol:%d.%m.%Y}"
    return OK, f"PHP {version}, поддерживается до {eol:%d.%m.%Y}"


def cert_days_left(not_after: str, now: dt.datetime) -> int:
    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=dt.timezone.utc)
    return (expires - now).days


def cert_issuer(cert: dict) -> str:
    fields = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    return fields.get("organizationName") or fields.get("commonName") or "неизвестен"


def detect_cms(headers: dict[str, str], body: bytes) -> str | None:
    text = body[:CMS_SCAN_BYTES].decode("utf-8", errors="replace")
    for tag in META_TAG_RE.finditer(text):
        attrs = {name.lower(): value for name, _, value in META_ATTR_RE.findall(tag.group(0))}
        if attrs.get("name", "").lower() == "generator" and attrs.get("content", "").strip():
            return attrs["content"].strip()
    if "/wp-content/" in text or "/wp-includes/" in text:
        return "WordPress"
    if "/bitrix/" in text or "bitrix" in headers.get("x-powered-cms", "").lower():
        return "1С-Битрикс"
    if "tilda" in text.lower() and "tildacdn" in text.lower():
        return "Tilda"
    return None


def check_headers(report: Report, headers: dict[str, str], today: dt.date, body_size: int = MIN_COMPRESSIBLE_BYTES) -> None:
    powered_by = headers.get("x-powered-by", "")
    server = headers.get("server", "")
    php = php_version_status(powered_by, today) or php_version_status(server, today)
    if php:
        status, text = php
        report.add("Версия PHP", text + ". Версия видна в заголовках", status)
    elif powered_by:
        report.add("X-Powered-By", f"Сервер раскрывает технологию: {powered_by}", WARN)

    if re.search(r"\d+\.\d+", server):
        report.add("Заголовок Server", f"Раскрыта версия сервера: {server}", WARN)

    hsts = headers.get("strict-transport-security")
    if hsts:
        report.add("HSTS", hsts, OK)
    else:
        report.add("HSTS", "Нет заголовка Strict-Transport-Security", WARN)

    if headers.get("x-content-type-options", "").lower() == "nosniff":
        report.add("X-Content-Type-Options", "nosniff", OK)
    else:
        report.add("X-Content-Type-Options", "Нет заголовка", WARN)

    csp = headers.get("content-security-policy", "")
    if headers.get("x-frame-options") or "frame-ancestors" in csp:
        report.add("Защита от встраивания во фрейм", "Есть", OK)
    else:
        report.add("Защита от встраивания во фрейм", "Нет X-Frame-Options и frame-ancestors", WARN)

    encoding = headers.get("content-encoding", "")
    if encoding:
        report.add("Сжатие", encoding, OK)
    elif body_size < MIN_COMPRESSIBLE_BYTES:
        report.add("Сжатие", f"Ответ {body_size} байт, сжимать нечего", OK)
    else:
        report.add("Сжатие", "Ответ не сжат: страница грузится дольше", WARN)


def check_ttfb(report: Report, ttfb: float) -> None:
    text = f"{ttfb:.2f} с до первого байта"
    if ttfb >= TTFB_FAIL_SECONDS:
        report.add("Скорость ответа", text, FAIL)
    elif ttfb >= TTFB_WARN_SECONDS:
        report.add("Скорость ответа", text, WARN)
    else:
        report.add("Скорость ответа", text, OK)


def decode_body(raw: bytes, encoding: str) -> bytes:
    encoding = encoding.strip().lower()
    if encoding not in ("gzip", "deflate"):
        return raw
    wbits = 16 + zlib.MAX_WBITS if encoding == "gzip" else zlib.MAX_WBITS
    try:
        return zlib.decompressobj(wbits).decompress(raw, MAX_BODY_BYTES)
    except zlib.error:
        return b""


def http_get(url: str, timeout: float, user_agent: str | None) -> HttpResult:
    parts = urlsplit(url)
    conn_cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(parts.hostname, parts.port, timeout=timeout)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    request_headers = {"Accept": "text/html", "Accept-Encoding": "gzip, deflate"}
    if user_agent:
        request_headers["User-Agent"] = user_agent
    try:
        started = time.monotonic()
        conn.request("GET", path, headers=request_headers)
        response = conn.getresponse()
        ttfb = time.monotonic() - started
        headers = {key.lower(): value for key, value in response.getheaders()}
        body = decode_body(response.read(MAX_BODY_BYTES), headers.get("content-encoding", ""))
        return HttpResult(url, response.status, headers, body, ttfb)
    finally:
        conn.close()


def check_dns(report: Report, host: str) -> bool:
    try:
        addresses = sorted({info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
    except socket.gaierror as error:
        report.add("DNS", f"Домен не резолвится: {error}", FAIL)
        return False
    report.add("DNS", ", ".join(addresses), OK)
    return True


def check_tls(report: Report, host: str, timeout: float, now: dt.datetime) -> bool:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                version = tls.version() or "?"
    except ssl.SSLCertVerificationError as error:
        report.add("SSL-сертификат", f"Браузер покажет ошибку: {error.verify_message}", FAIL)
        return False
    except (OSError, ssl.SSLError) as error:
        report.add("HTTPS", f"Порт 443 недоступен или TLS не работает: {error}", FAIL)
        return False

    days = cert_days_left(cert["notAfter"], now)
    text = f"Истекает через {days} дн., выпустил {cert_issuer(cert)}"
    report.add("SSL-сертификат", text, WARN if days <= CERT_WARN_DAYS else OK)
    report.add("Версия TLS", version, OK if version in ("TLSv1.2", "TLSv1.3") else FAIL)
    return True


def check_http_redirect(report: Report, host: str, timeout: float, user_agent: str | None) -> None:
    try:
        result = http_get(f"http://{host}/", timeout, user_agent)
    except OSError as error:
        report.add("Редирект на HTTPS", f"HTTP недоступен: {error}", WARN)
        return
    location = result.headers.get("location", "")
    if result.status in (301, 302, 307, 308) and urljoin(result.url, location).startswith("https://"):
        report.add("Редирект на HTTPS", f"{result.status} → {location}", OK)
    else:
        report.add("Редирект на HTTPS", f"Сайт открывается без шифрования (HTTP {result.status})", FAIL)


def same_site(host: str, url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.port not in (None, 443) or not parts.hostname:
        return False
    bare = host.removeprefix("www.")
    return parts.hostname.lower() in (bare, "www." + bare)


def fetch_https(host: str, timeout: float, user_agent: str | None) -> HttpResult:
    url = f"https://{host}/"
    result = http_get(url, timeout, user_agent)
    for _ in range(MAX_REDIRECTS):
        location = result.headers.get("location")
        if result.status not in (301, 302, 303, 307, 308) or not location:
            break
        target = urljoin(url, location)
        if not same_site(host, target):
            break
        url = target
        result = http_get(url, timeout, user_agent)
    return result


def audit(host: str, timeout: float, user_agent: str | None) -> Report:
    report = Report(host)
    now = dt.datetime.now(dt.timezone.utc)
    if not check_dns(report, host):
        return report
    check_http_redirect(report, host, timeout, user_agent)
    if not check_tls(report, host, timeout, now):
        return report
    try:
        result = fetch_https(host, timeout, user_agent)
    except OSError as error:
        report.add("Главная страница", f"Не открылась: {error}", FAIL)
        return report
    if result.status in (301, 302, 303, 307, 308):
        location = result.headers.get("location", "")
        report.add("Главная страница", f"Редирект на другой сайт: {location}", WARN)
        return report
    if result.status >= 400:
        report.add("Главная страница", f"HTTP {result.status} на {result.url}", FAIL)
    else:
        report.add("Главная страница", f"HTTP {result.status}", OK)
    check_ttfb(report, result.ttfb)
    check_headers(report, result.headers, now.date(), len(result.body))
    cms = detect_cms(result.headers, result.body)
    if cms:
        has_version = bool(re.search(r"\d+\.\d+", cms))
        text = f"{cms}. Версия CMS видна в коде страницы" if has_version else cms
        report.add("CMS", text, WARN if has_version else OK)
    return report


def md_cell(value: str) -> str:
    value = CONTROL_CHARS_RE.sub(" ", value).strip()
    if len(value) > MAX_CELL_CHARS:
        value = value[: MAX_CELL_CHARS - 1] + "…"
    return MARKDOWN_SPECIAL_RE.sub(r"\\\1", value)


def render_markdown(reports: list[Report], today: dt.date) -> str:
    lines = [f"# Проверка сайтов, {today:%d.%m.%Y}", ""]
    lines.append("| Сайт | Проблемы | Внимание |")
    lines.append("| --- | --- | --- |")
    for report in reports:
        lines.append(f"| {report.host} | {report.count(FAIL)} | {report.count(WARN)} |")
    for report in reports:
        lines += ["", f"## {report.host}", "", "| Проверка | Результат | Оценка |", "| --- | --- | --- |"]
        for finding in report.findings:
            lines.append(f"| {finding.check} | {md_cell(finding.result)} | {STATUS_LABEL[finding.status]} |")
    lines += [
        "",
        "Проверка пассивная: только то, что видит обычный посетитель сайта, без сканирования и подбора.",
        "",
    ]
    return "\n".join(lines)


def read_targets(args: argparse.Namespace) -> list[str]:
    targets = list(args.sites)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    return list(dict.fromkeys(normalize_host(t) for t in targets))


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Пассивная проверка сайтов, отчёт в Markdown")
    parser.add_argument("sites", nargs="*", help="домены или адреса сайтов")
    parser.add_argument("-f", "--file", help="файл со списком сайтов, по одному в строке")
    parser.add_argument("-o", "--output", help="куда записать отчёт, по умолчанию stdout")
    parser.add_argument("--timeout", type=float, default=10.0, help="таймаут соединения, секунды")
    parser.add_argument("--user-agent", help="заголовок User-Agent, по умолчанию не отправляется")
    args = parser.parse_args(argv)
    if not args.sites and not args.file:
        parser.error("укажите сайты аргументами или через --file")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        targets = read_targets(args)
    except (OSError, ValueError) as error:
        print(f"ошибка: {error}", file=sys.stderr)
        return 2
    reports = []
    for host in targets:
        print(f"проверяю {host}", file=sys.stderr)
        reports.append(audit(host, args.timeout, args.user_agent))
    markdown = render_markdown(reports, dt.date.today())
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
    else:
        sys.stdout.write(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
