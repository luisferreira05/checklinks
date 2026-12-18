import re
import socket
import ssl
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "projeto"))

import app as checklinks
from brands import ENTRIES, find_impersonation

OLD_DOMAIN = (False, "domain_created", 9000, datetime(2001, 1, 1))
PUBLIC_IP = "93.184.215.14"


def new_domain(days):
    return True, "domain_recent", days, datetime.now() - timedelta(days=days)


def vt(malicious=0, suspicious=0):
    return {"status": "api", "stats": {"malicious": malicious, "suspicious": suspicious}}


class BrandTests(unittest.TestCase):
    def test_official_and_unrelated_sites_have_no_warning(self):
        for host in (
            "netflix.com", "www.netflix.com", "help.netflix.com", "ctt.pt", "google.pt",
            "google.co.ao", "aws.amazon.com", "groups.com", "otherwise.com", "revolution.com",
            "pineapple.com", "amazonas.am.gov.br", "pcloud.com", "apple.stackexchange.com",
            "uminho.pt", "xn--cmara-3qa.pt",
        ):
            with self.subTest(host=host):
                self.assertIsNone(find_impersonation(host))

    def test_detects_brand_names_outside_official_sites(self):
        for host, brand in (
            ("netflix-pagamento.com", "Netflix"),
            ("netflix.com.conta.example", "Netflix"),
            ("securepaypal.example", "PayPal"),
            ("paypal-login.pages.dev", "PayPal"),
            ("ctt-encomendas.com", "CTT"),
            ("appleid-verify.com", "Apple"),
            ("mb-way.app", "MB WAY"),
        ):
            with self.subTest(host=host):
                self.assertEqual(find_impersonation(host), ("name", brand))

    def test_portuguese_official_and_unrelated_sites_have_no_warning(self):
        for host in (
            "www.cgd.pt", "ind.millenniumbcp.pt", "santander.pt", "novobanco.pt", "bancoctt.pt",
            "www.portaldasfinancas.gov.pt", "www.seg-social.pt", "sns24.gov.pt", "www.edp.pt",
            "e-redes.pt", "nos.pt", "meo.pt", "viaverde.pt", "vodafone.pt", "multibanco.pt",
            # Palavras comuns e nomes parecidos com marcas.
            "todosnos.pt", "nos-clients.fr", "millenniumhotels.com", "finance.example",
            "gestaoderedes.pt", "minted.com", "ocontinente.pt", "turismo-santander.example",
        ):
            with self.subTest(host=host):
                self.assertIsNone(find_impersonation(host))

    def test_detects_portuguese_brands(self):
        for host, brand in (
            ("cgd-verificar.com", "Caixa Geral de Depósitos"),
            ("caixadirecta-online.com", "Caixa Geral de Depósitos"),
            ("millenniumbcp-cliente.com", "Millennium bcp"),
            ("santander-acesso.com", "Santander"),
            ("novo-banco.app", "novobanco"),
            ("portaldasfinancas-reembolso.com", "Autoridade Tributária"),
            ("portaldasfinancas.gov.pt.reembolso.example", "Autoridade Tributária"),
            ("seg-social-apoio.com", "Segurança Social"),
            ("sns24-multa.com", "SNS"),
            ("edpfatura.com", "EDP"),
            ("pagamento-edp.com", "EDP"),
            ("nos-fatura.com", "NOS"),
            ("e-redes-divida.com", "E-REDES"),
            ("viaverde-portugal.com", "Via Verde"),
            ("viaverde-portagens.com", "Via Verde"),
            ("vinted-pagamento.com", "Vinted"),
        ):
            with self.subTest(host=host):
                self.assertEqual(find_impersonation(host), ("name", brand))
        self.assertEqual(find_impersonation("mill3nniumbcp.com"), ("lookalike", "Millennium bcp"))
        self.assertEqual(find_impersonation("novobamco.com"), ("lookalike", "novobanco"))

    def test_brand_list_is_consistent(self):
        for name, brand, domains in ENTRIES:
            with self.subTest(brand=brand):
                self.assertEqual(brand, brand.lower())
                for domain in domains:
                    self.assertRegex(domain, r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
                    self.assertIsNone(find_impersonation(domain))

    def test_detects_lookalike_names(self):
        for host, brand in (
            ("netfl1x.com", "Netflix"), ("netfilx.com", "Netflix"), ("paypa1.com", "PayPal"),
            ("arnazon.com", "Amazon"), ("rev0lut.com", "Revolut"),
            ("nétflix.com".encode("idna").decode(), "Netflix"),
            ("раypal.com".encode("idna").decode(), "PayPal"),  # "ра" em cirílico
        ):
            with self.subTest(host=host):
                self.assertEqual(find_impersonation(host), ("lookalike", brand))


class VerdictTests(unittest.TestCase):
    def analyse(self, url="https://site.example", source="no", ips=(PUBLIC_IP,), **overrides):
        """Analisa um link com serviços externos simulados e todos favoráveis por omissão."""
        values = {
            "resolve_public_ips": list(ips),
            "check_whois": OLD_DOMAIN,
            "ssl_check_advanced": "valid",
            "check_google_safe_browsing": False,
            "check_virustotal": vt(),
            "check_ip_abuse": 0,
            **overrides,
        }
        if values["resolve_public_ips"] is None:
            del values["resolve_public_ips"]
        checklinks.IP_DATA.clear()
        self.addCleanup(checklinks.IP_DATA.clear)
        self.mocks = {}
        with patch.object(checklinks, "render_index", return_value="ok") as render:
            patchers = [patch.object(checklinks, name, return_value=value) for name, value in values.items()]
            for name, patcher in zip(values, patchers):
                self.mocks[name] = patcher.start()
            try:
                checklinks.app.test_client().post(
                    "/check", data={"url": url, "lang": "en", "message_source": source})
            finally:
                for patcher in patchers:
                    patcher.stop()
        return render.call_args.kwargs

    def test_clean_link_is_low_risk(self):
        result = self.analyse()
        self.assertEqual((result["status_key"], result["risk_score"], result["problems"]), ("low", 100, []))

    def test_warning_signs_are_never_low_risk(self):
        no_vt = {"status": "indisponivel", "stats": None}
        cases = {
            "certificado inválido": {"ssl_check_advanced": "invalid"},
            "sem resposta HTTPS": {"ssl_check_advanced": "unreachable"},
            "sem DNS": {"ips": ()},
            "uma deteção no VirusTotal": {"check_virustotal": vt(malicious=1)},
            "domínio com 30 dias": {"check_whois": new_domain(30)},
            "link encurtado": {"url": "https://bit.ly/abc"},
            "endereço IP": {"url": "https://8.8.8.8/login"},
            "sem HTTPS": {"url": "http://site.example"},
            "marca": {"url": "https://netflix-pagamento.com"},
            "sem reputação": {"check_virustotal": no_vt, "check_google_safe_browsing": None},
            "alojamento partilhado por mensagem": {"url": "https://a.pages.dev", "source": "yes"},
        }
        for name, case in cases.items():
            with self.subTest(name):
                result = self.analyse(**case)
                self.assertEqual(result["status_key"], "suspicious")
                self.assertTrue(result["problems"])

    def test_strong_signs_are_dangerous(self):
        cases = {
            "Safe Browsing": {"check_google_safe_browsing": True},
            "VirusTotal": {"check_virustotal": vt(malicious=4)},
            "marca com letras trocadas": {"url": "https://netfl1x.com"},
            "marca recebida por mensagem": {"url": "https://netflix-pagamento.com", "source": "yes"},
            "domínio novo por mensagem": {"check_whois": new_domain(3), "source": "yes"},
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.assertEqual(self.analyse(**case)["status_key"], "danger")

    def test_one_working_reputation_service_is_enough(self):
        for case in (
            {"check_google_safe_browsing": None},
            {"check_virustotal": {"status": "indisponivel", "stats": None}},
        ):
            with self.subTest(case=case):
                self.assertEqual(self.analyse(**case)["status_key"], "low")

    def test_official_sites_save_virustotal_requests(self):
        result = self.analyse("https://www.netflix.com")
        self.assertEqual(result["status_key"], "low")
        self.mocks["check_virustotal"].assert_not_called()
        # Sem resposta da Google, ou onde qualquer pessoa publica, continua a consultar.
        for case in (
            {"url": "https://www.netflix.com", "check_google_safe_browsing": None},
            {"url": "https://sites.google.com/view/x"},
        ):
            with self.subTest(case=case):
                self.analyse(**case)
                self.mocks["check_virustotal"].assert_called_once()

    def test_www_is_kept_for_connections_only(self):
        self.analyse("https://www.uminho.pt/")
        self.mocks["resolve_public_ips"].assert_called_once_with("www.uminho.pt")
        self.assertEqual(self.mocks["ssl_check_advanced"].call_args.args[0], "www.uminho.pt")
        self.mocks["check_whois"].assert_called_once_with("uminho.pt")
        self.mocks["check_virustotal"].assert_called_once_with("uminho.pt")

    def analyse_with_dns(self, url, records):
        """Como analyse(), mas com DNS simulado: {nome: [ips]}."""
        def lookup(name, *args, **kwargs):
            if name not in records:
                raise socket.gaierror()
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in records[name]]

        with patch("network.socket.getaddrinfo", side_effect=lookup):
            return self.analyse(url, resolve_public_ips=None)

    def test_tries_www_when_the_main_domain_has_no_address(self):
        result = self.analyse_with_dns("uminho.pt:443/a?b=1", {"www.uminho.pt": [PUBLIC_IP]})
        self.assertEqual((result["status_key"], result["problems"]), ("low", []))
        self.assertIn(checklinks.t("www_used", "en").format(host="www.uminho.pt"), result["info"])
        self.assertEqual(self.mocks["ssl_check_advanced"].call_args.args[0], "www.uminho.pt")
        self.mocks["check_google_safe_browsing"].assert_called_once_with("https://www.uminho.pt:443/a?b=1")

    def test_www_attempt_keeps_the_protections(self):
        missing = self.analyse_with_dns("https://naoexiste.pt", {})
        self.assertIn(checklinks.t("domain_unresolved", "en"), missing["problems"])
        internal = self.analyse_with_dns("https://interno.pt", {"www.interno.pt": ["10.0.0.1"]})
        self.assertIn(checklinks.t("internal_address", "en"), internal["problems"])
        self.mocks["ssl_check_advanced"].assert_not_called()
        subdomain = self.analyse_with_dns("https://login.site.pt", {"www.login.site.pt": [PUBLIC_IP]})
        self.assertIn(checklinks.t("domain_unresolved", "en"), subdomain["problems"])

    def test_safe_browsing_gets_full_link_without_fragment(self):
        self.analyse("https://site.example/a?b=1#segredo")
        self.mocks["check_google_safe_browsing"].assert_called_once_with("https://site.example/a?b=1")

    def test_accepts_accents_and_uppercase(self):
        for url in ("https://câmara.pt", "HTTPS://CÂMARA.PT"):
            with self.subTest(url=url):
                self.assertEqual(self.analyse(url)["status_key"], "low")
                self.mocks["resolve_public_ips"].assert_called_once_with("xn--cmara-3qa.pt")

    def test_hyphens_in_the_path_are_not_suspicious(self):
        self.assertEqual(self.analyse("https://site.example/uma-noticia-com-titulo-longo")["problems"], [])


class ExternalServiceTests(unittest.TestCase):
    def test_virustotal_limit_does_not_block_the_request(self):
        with patch.object(checklinks, "VT_REQUEST_TIMESTAMPS", checklinks.deque()), \
                patch("app.time.time", return_value=1000), patch("app.time.sleep") as sleep:
            answers = [checklinks.take_virustotal_slot() for _ in range(5)]
        self.assertEqual(answers, [True] * 4 + [False])
        sleep.assert_not_called()

    def test_virustotal_distinguishes_unknown_domains(self):
        for code, status in ((404, "desconhecido"), (429, "indisponivel"), (500, "indisponivel")):
            with self.subTest(code=code), patch.object(checklinks, "VT_API_KEY", "x"), \
                    patch.object(checklinks, "VT_CACHE", {}), \
                    patch.object(checklinks, "save_virustotal_cache_locked"), \
                    patch.object(checklinks, "take_virustotal_slot", return_value=True), \
                    patch("app.requests.get", return_value=MagicMock(status_code=code)):
                self.assertEqual(checklinks.check_virustotal("site.example")["status"], status)

    def test_virustotal_cache_time_depends_on_the_answer(self):
        for stats, hours in (
            ({"malicious": 0, "suspicious": 1}, 6), ({"malicious": 1}, 24), ({"unknown": True}, 1),
        ):
            with self.subTest(stats=stats), patch.object(checklinks, "VT_CACHE", {}) as cache, \
                    patch.object(checklinks, "save_virustotal_cache_locked"), \
                    patch("app.time.time", return_value=1000):
                checklinks.store_cached_virustotal_result("site.example", stats)
                self.assertEqual(cache["site.example"]["expires_at"], 1000 + hours * 3600)

    def test_unknown_domain_uses_one_virustotal_request(self):
        with patch.object(checklinks, "VT_API_KEY", "x"), patch.object(checklinks, "VT_CACHE", {}), \
                patch.object(checklinks, "save_virustotal_cache_locked"), \
                patch.object(checklinks, "take_virustotal_slot", return_value=True), \
                patch("app.requests.get", return_value=MagicMock(status_code=404)) as get:
            answers = [checklinks.check_virustotal("site.example") for _ in range(2)]
        self.assertEqual(answers, [{"status": "desconhecido", "stats": None}] * 2)
        get.assert_called_once()

    def test_ssl_distinguishes_bad_certificate_from_no_answer(self):
        context = MagicMock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError()
        with patch("app.ssl.create_default_context", return_value=context), patch("app.socket.create_connection"):
            self.assertEqual(checklinks.ssl_check_advanced("site.example", [PUBLIC_IP]), "invalid")
        with patch("app.socket.create_connection", side_effect=socket.timeout()):
            self.assertEqual(checklinks.ssl_check_advanced("site.example", [PUBLIC_IP]), "unreachable")


class SafeBrowsingTests(unittest.TestCase):
    URL = "https://site.example/a?b=1&c=2"

    def setUp(self):
        for patcher in (
            patch.object(checklinks, "GSB_API_KEY", "chave"),
            patch.object(checklinks, "GSB_CACHE", {}),
            patch.object(checklinks.app.logger, "warning"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("get", "post"):
            patcher = patch(f"app.requests.{name}")
            setattr(self, name, patcher.start())
            self.addCleanup(patcher.stop)

    @staticmethod
    def answer(data=None, code=200):
        return MagicMock(status_code=code, json=lambda: data)

    def test_v5_request_and_answers(self):
        phishing = {"threats": [{"url": "site.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}]}
        unspecified = {"threats": [{"url": "site.example/", "threatTypes": ["THREAT_TYPE_UNSPECIFIED"]}]}
        for data, expected in ((phishing, True), ({"cacheDuration": "300s"}, False), ({}, False), (unspecified, False)):
            checklinks.GSB_CACHE.clear()
            self.get.return_value = self.answer(data)
            with self.subTest(data=data):
                self.assertIs(checklinks.check_google_safe_browsing(self.URL), expected)
        self.post.assert_not_called()
        self.assertEqual(self.get.call_args.args[0], "https://safebrowsing.googleapis.com/v5/urls:search")
        self.assertEqual(self.get.call_args.kwargs["params"], {"urls": self.URL, "alt": "json"})

    def test_falls_back_to_v4_and_then_to_no_answer(self):
        self.get.return_value = self.answer(code=404)
        self.post.return_value = self.answer({"matches": [{}]})
        self.assertIs(checklinks.check_google_safe_browsing(self.URL), True)
        checklinks.GSB_CACHE.clear()
        self.get.side_effect = checklinks.requests.ConnectionError()
        self.post.return_value = self.answer(code=429)
        self.assertIsNone(checklinks.check_google_safe_browsing(self.URL))
        self.assertEqual(checklinks.GSB_CACHE, {})

    def test_cache_follows_google_duration_and_hides_the_link(self):
        self.get.return_value = self.answer({"cacheDuration": "60.5s"})
        with patch("app.time.time") as clock:
            for now, requests_made in ((1000, 1), (1060, 1), (1061, 2)):
                clock.return_value = now
                checklinks.check_google_safe_browsing(self.URL)
                self.assertEqual(self.get.call_count, requests_made)
        self.assertNotIn("site.example", str(checklinks.GSB_CACHE))

    def test_cache_has_a_maximum_size(self):
        self.get.return_value = self.answer({"cacheDuration": "300s"})
        with patch.object(checklinks, "GSB_CACHE_MAX_ENTRIES", 3):
            for number in range(5):
                checklinks.check_google_safe_browsing(f"https://site.example/{number}")
        self.assertEqual(len(checklinks.GSB_CACHE), 3)

    def test_invalid_durations_use_the_default(self):
        for value in (None, "", "abc", "-1s", "nan", "999999s"):
            with self.subTest(value=value):
                self.assertEqual(checklinks.parse_google_duration(value), checklinks.GSB_CACHE_DEFAULT_SECONDS)


class PageTests(unittest.TestCase):
    def test_google_attribution_only_on_google_warnings(self):
        for key, shown in (("gsb_malicious", True), ("virustotal_malicious", False)):
            with self.subTest(key=key), checklinks.app.test_request_context():
                page = checklinks.render_index("pt", status="x", problems=[checklinks.t(key, "pt")])
                self.assertEqual("Advisory provided by Google" in page, shown)

    def test_security_headers_and_nonce(self):
        client = checklinks.app.test_client()
        first, second = client.get("/?lang=en"), client.get("/?lang=en")
        nonce = re.search(r"script-src 'self' 'nonce-([^']+)'", first.headers["Content-Security-Policy"])[1]
        self.assertIn(f'<script nonce="{nonce}">', first.text)
        self.assertIn(f'<style nonce="{nonce}">', first.text)
        self.assertNotIn(nonce, second.text)
        self.assertEqual(first.headers["X-Frame-Options"], "DENY")
        self.assertIn("max-age", first.headers["Strict-Transport-Security"])
        self.assertIn("password reset links", first.text)

    def test_languages_have_the_same_texts(self):
        keys = {lang: set(texts) for lang, texts in checklinks.translations.items()}
        self.assertEqual(keys["pt"], keys["en"])
        self.assertEqual(keys["pt"], keys["es"])

    def test_every_text_used_in_the_code_exists(self):
        source = Path(checklinks.__file__).read_text(encoding="utf-8")
        used = set(re.findall(r'(?:\bt|add_problem)\("(\w+)"', source))
        used |= {"brand_name", "brand_lookalike", "ssl_invalid", "ssl_unreachable",
                 "virustotal_unknown", "virustotal_unavailable", "whois_failed", "domain_creation_unavailable"}
        self.assertEqual(used - set(checklinks.translations["pt"]), set())


if __name__ == "__main__":
    unittest.main()
