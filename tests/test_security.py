import os
import socket
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "projeto"))

import app as checklinks
import network

PUBLIC_IP = "93.184.215.14"
CLOUDFLARE_IP = "104.16.0.1"
RAILWAY = {"RAILWAY_ENVIRONMENT_NAME": "production"}


def dns(*addresses):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in addresses]


class PublicAddressTests(unittest.TestCase):
    def test_rejects_non_public_addresses(self):
        for ip in (
            "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
            "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fd12::1", "fe80::1",
            "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "texto",
        ):
            with self.subTest(ip=ip):
                self.assertFalse(network.is_public_ip(ip))

    def test_accepts_public_addresses(self):
        for ip in (PUBLIC_IP, "8.8.8.8", "2606:4700:4700::1111"):
            with self.subTest(ip=ip):
                self.assertTrue(network.is_public_ip(ip))

    def test_one_private_address_blocks_the_domain(self):
        with patch("network.socket.getaddrinfo", return_value=dns(PUBLIC_IP, "10.0.0.1")):
            with self.assertRaises(network.BlockedAddressError):
                network.resolve_public_ips("misto.example")

    def test_dns_failure_returns_no_addresses(self):
        for error in (socket.gaierror(), UnicodeError()):
            with self.subTest(error=error), patch("network.socket.getaddrinfo", side_effect=error):
                self.assertEqual(network.resolve_public_ips("falha.example"), [])


class CheckRouteTests(unittest.TestCase):
    def setUp(self):
        checklinks.IP_DATA.clear()
        self.addCleanup(checklinks.IP_DATA.clear)
        self.client = checklinks.app.test_client()
        for target, value in (
            ("check_whois", (False, "domain_created", 9000, datetime(2001, 1, 1))),
            ("check_virustotal", {"status": "api", "stats": {"malicious": 0}}),
            ("check_google_safe_browsing", False),
            ("check_ip_abuse", 0),
        ):
            patcher = patch.object(checklinks, target, return_value=value)
            setattr(self, target, patcher.start())
            self.addCleanup(patcher.stop)

    def check(self, url, **kwargs):
        return self.client.post("/check", data={"url": url, "lang": "en"}, **kwargs)

    def test_internal_targets_are_never_contacted(self):
        # Inclui formas alternativas de 127.0.0.1 aceites pelo resolvedor.
        for url in ("https://127.0.0.1", "http://169.254.169.254/", "https://127.1", "https://0x7f.0.0.1"):
            checklinks.IP_DATA.clear()
            with self.subTest(url=url), patch("app.socket.create_connection") as connect:
                response = self.check(url)
                self.assertEqual(response.status_code, 200)
                self.assertIn("internal or reserved network address", response.text)
                connect.assert_not_called()
        self.check_whois.assert_not_called()
        self.check_virustotal.assert_not_called()
        self.check_google_safe_browsing.assert_not_called()
        self.check_ip_abuse.assert_not_called()

    def test_connects_to_the_validated_ip_without_resolving_again(self):
        # Uma segunda resolução devolveria um IP interno (DNS rebinding).
        answers = [dns(PUBLIC_IP), dns("127.0.0.1")]
        context = MagicMock()
        with patch("network.socket.getaddrinfo", side_effect=answers) as resolve, \
                patch("app.socket.create_connection") as connect, \
                patch("app.ssl.create_default_context", return_value=context):
            response = self.check("https://site.example")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(resolve.call_count, 1)
        connect.assert_called_once_with((PUBLIC_IP, 443), timeout=5)
        self.assertEqual(context.wrap_socket.call_args.kwargs["server_hostname"], "site.example")

    def test_analyses_the_real_domain_and_warns_about_userinfo(self):
        for url in (
            "https://google.com:x@evil.example/login",
            "https://google.com@evil.example",
            "google.com:x@evil.example:8443",
        ):
            checklinks.IP_DATA.clear()
            self.check_whois.reset_mock()
            with self.subTest(url=url), \
                    patch("network.socket.getaddrinfo", return_value=dns(PUBLIC_IP)), \
                    patch.object(checklinks, "ssl_check_advanced", return_value="valid"), \
                    patch.object(checklinks, "render_index", return_value="ok") as render:
                self.check(url)
                self.check_whois.assert_called_once_with("evil.example")
                result = render.call_args.kwargs
                self.assertIn(checklinks.t("userinfo_in_url", "en"), result["problems"])
                self.assertNotEqual(result["status_key"], "low")

    def test_normal_links_have_no_userinfo_warning(self):
        for url, domain in (
            ("https://medium.com/@luis", "medium.com"),
            ("https://www.site.example:8080/?email=a@b.example", "site.example"),
            # O browser abre evil.example; o resto é apenas o caminho.
            ("https://evil.example\\@google.com", "evil.example"),
        ):
            checklinks.IP_DATA.clear()
            self.check_whois.reset_mock()
            with self.subTest(url=url), \
                    patch("network.socket.getaddrinfo", return_value=dns(PUBLIC_IP)), \
                    patch.object(checklinks, "ssl_check_advanced", return_value="valid"), \
                    patch.object(checklinks, "render_index", return_value="ok") as render:
                self.check(url)
                self.check_whois.assert_called_once_with(domain)
                self.assertEqual(render.call_args.kwargs["problems"], [])

    def test_malformed_url_is_reported_as_invalid(self):
        response = self.check("https://[")
        self.assertEqual(response.status_code, 200)
        self.assertIn(checklinks.t("invalid_url", "en"), response.text)

    def test_clients_behind_cloudflare_have_separate_limits(self):
        def headers(ip):
            return {"X-Real-IP": CLOUDFLARE_IP, "CF-Connecting-IP": ip}

        with patch.dict(os.environ, RAILWAY):
            self.check("https://127.0.0.1", headers=headers("198.51.100.1"))
            repeated = self.check("https://127.0.0.1", headers=headers("198.51.100.1"))
            other = self.check("https://127.0.0.1", headers=headers("198.51.100.2"))
        self.assertEqual(repeated.text, checklinks.t("rate_too_fast", "en"))
        self.assertNotEqual(other.text, checklinks.t("rate_too_fast", "en"))


class ClientIpTests(unittest.TestCase):
    def client_ip(self, headers, railway=True):
        with patch.dict(os.environ, RAILWAY if railway else {}, clear=True), \
                checklinks.app.test_request_context(
                    headers=headers, environ_base={"REMOTE_ADDR": "100.64.0.5"}):
            return network.get_client_ip(checklinks.request)

    def test_ignores_spoofed_cloudflare_header(self):
        headers = {"X-Real-IP": "203.0.113.9", "CF-Connecting-IP": "198.51.100.1"}
        self.assertEqual(self.client_ip(headers), "203.0.113.9")

    def test_ignores_headers_outside_railway(self):
        headers = {"X-Real-IP": CLOUDFLARE_IP, "CF-Connecting-IP": "198.51.100.1"}
        self.assertEqual(self.client_ip(headers, railway=False), "100.64.0.5")

    def test_invalid_header_falls_back_to_edge_ip(self):
        headers = {"X-Real-IP": CLOUDFLARE_IP, "CF-Connecting-IP": "lixo"}
        self.assertEqual(self.client_ip(headers), CLOUDFLARE_IP)

    def test_groups_ipv6_by_64(self):
        headers = {"X-Real-IP": CLOUDFLARE_IP, "CF-Connecting-IP": "2001:db8:1:2::abcd"}
        self.assertEqual(self.client_ip(headers), "2001:db8:1:2::/64")


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        checklinks.IP_DATA.clear()
        self.addCleanup(checklinks.IP_DATA.clear)

    def test_blocks_the_ninth_request_and_removes_idle_clients(self):
        with patch("app.time.time") as clock:
            for number in range(8):
                clock.return_value = 1000 + number * 3
                self.assertIsNone(checklinks.check_client_rate_limit("a", "en"))
            clock.return_value = 1024
            self.assertEqual(
                checklinks.check_client_rate_limit("a", "en"),
                checklinks.t("rate_limit_exceeded", "en"),
            )
            clock.return_value = 1100
            self.assertIsNone(checklinks.check_client_rate_limit("b", "en"))
            self.assertEqual(set(checklinks.IP_DATA), {"b"})


class WhoisTests(unittest.TestCase):
    def test_calculates_domain_age(self):
        created = datetime.now() - timedelta(days=10)
        with patch("app.whois.whois", return_value={"creation_date": created}):
            recent, key, age, _ = checklinks.check_whois("novo.example")
        self.assertTrue(recent)
        self.assertEqual(key, "domain_recent")
        self.assertIn(age, (9, 10))


if __name__ == "__main__":
    unittest.main()
