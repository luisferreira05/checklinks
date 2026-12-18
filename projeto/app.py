import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests  # para consultar a API do VirusTotal
import whois
from flask import Flask, g, render_template, request

from brands import belongs_to, find_impersonation, is_official
from network import BlockedAddressError, get_client_ip, resolve_public_ips


app = Flask(__name__)

# A chave da API nunca deve ficar hardcoded no código.
VT_API_KEY = os.getenv("VT_API_KEY")
GSB_API_KEY = os.getenv("GSB_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

# Cache do VirusTotal:
# - mantém resultados em memória para resposta rápida
# - persiste em JSON para sobreviver a reinícios da aplicação
VT_CACHE = {}
# As deteções duram mais; um site limpo pode passar a malicioso entretanto.
VT_CACHE_TTL_CLEAN_SECONDS = 6 * 3600
VT_CACHE_TTL_FLAGGED_SECONDS = 24 * 3600
VT_CACHE_TTL_UNKNOWN_SECONDS = 3600
VT_CACHE_MAX_ENTRIES = 1000
VT_CACHE_FILE = os.path.join(os.path.dirname(__file__), "vt_cache.json")

# Cache do Google Safe Browsing: só em memória e com o hash do link, para não
# guardar endereços completos, que podem ter dados privados. A duração vem na
# resposta da Google; este valor só serve quando ela não a indica.
GSB_CACHE = {}
GSB_CACHE_DEFAULT_SECONDS = 300
GSB_CACHE_MAX_SECONDS = 24 * 3600
GSB_CACHE_MAX_ENTRIES = 1000
GSB_THREAT_TYPES = {
    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
}

# Cache do AbuseIPDB:
# A reputação de IP é usada apenas como sinal de apoio e pode envolver IPs
# partilhados por muitos sites legítimos. Guardar resultados durante 1 hora
# evita chamadas repetidas para o mesmo IP e ajuda a respeitar limites da API.
ABUSEIPDB_CACHE = {}
ABUSEIPDB_CACHE_TTL_SECONDS = 3600  # 1 hora
ABUSEIPDB_CACHE_MAX_ENTRIES = 1000
ABUSEIPDB_CACHE_FILE = os.path.join(os.path.dirname(__file__), "abuseipdb_cache.json")

# Rate limiting por IP do cliente:
# - 2 segundos mínimos entre pedidos para travar spam imediato
# - 8 pedidos por minuto para impedir abuso sem afetar uso normal
IP_DATA = {}
IP_COOLDOWN_SECONDS = 2
IP_RATE_LIMIT = 8
IP_RATE_WINDOW_SECONDS = 60
VERY_RECENT_DOMAIN_DAYS = 7
NEW_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 365
MAX_URL_LENGTH = 2048

# Limites da pontuação: >= 80 baixo risco, >= 60 suspeito, abaixo disso perigoso.
LOW_RISK_MIN = 80
SUSPICIOUS_MIN = 60
# Tetos aplicados pelos sinais que, sozinhos, impedem um resultado melhor.
SUSPICIOUS_CAP = 70
DANGER_CAP = 40
CONFIRMED_THREAT_CAP = 10

SHORTENERS = (
    "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "rb.gy", "shorturl.at", "t.ly", "tiny.cc", "s.id", "lnkd.in",
    "bl.ink", "soo.gd", "shorturl.asia", "urlz.fr", "qrco.de", "surl.li", "acortar.link",
    "amzn.to", "dub.sh", "x.gd", "did.li", "n9.cl", "l.ead.me",
)

# Serviços onde qualquer pessoa pode publicar páginas, ficheiros ou formulários.
SHARED_HOSTING = (
    "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com", "github.io", "gitlab.io",
    "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "appspot.com", "run.app",
    "blogspot.com", "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle",
    "storage.googleapis.com", "googleusercontent.com", "googlepages.com", "googledrive.com",
    "translate.goog", "amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "azurestaticapps.net", "core.windows.net", "onmicrosoft.com",
    "forms.office.com", "1drv.ms", "sharepoint.com", "dropbox.com", "herokuapp.com",
    "onrender.com", "up.railway.app", "fly.dev", "glitch.me", "replit.app", "repl.co",
    "surge.sh", "ngrok.io", "ngrok-free.app", "ngrok.app", "duckdns.org", "000webhostapp.com",
    "weebly.com", "wixsite.com", "wixstudio.com", "wordpress.com", "webflow.io", "framer.app",
    "framer.website", "notion.site", "canva.site", "godaddysites.com", "square.site",
    "mystrikingly.com", "carrd.co", "jimdosite.com", "webador.com", "lovable.app",
)
SSL_MAX_ADDRESSES = 3

# Rate limiter simples em memória.
# Guardamos os timestamps das últimas chamadas reais ao VirusTotal
# para nunca ultrapassar 4 pedidos por minuto.
VT_RATE_LIMIT = 4
VT_RATE_WINDOW_SECONDS = 60
VT_REQUEST_TIMESTAMPS = deque()

# Locks para evitar race conditions se a app receber vários requests ao mesmo tempo.
VT_CACHE_LOCK = threading.Lock()
GSB_CACHE_LOCK = threading.Lock()
VT_RATE_LIMIT_LOCK = threading.Lock()
ABUSEIPDB_CACHE_LOCK = threading.Lock()
IP_RATE_LIMIT_LOCK = threading.Lock()

translations = {
    "pt": {
        "page_title": "Verificador de Segurança de Sites",
        "title": "Verificador de Segurança de Sites",
        "subtitle": "Verifique sinais comuns de risco antes de visitar um link.",
        "input_placeholder": "Insira um link para verificar",
        "message_source_question": "Recebeste este link por mensagem, email ou conversa?",
        "message_source_yes": "Sim",
        "message_source_no": "Não",
        "message_source_not_sure": "Não sei",
        "button_text": "Verificar",
        "checking_text": "A verificar...",
        "created_by": "Criado por Luís Ferreira",
        "language_selector": "Seletor de idioma",
        "language_en": "Inglês",
        "language_pt": "Português",
        "language_es": "Espanhol",
        "result_title": "Resultado",
        "security_score": "Pontuação de Segurança",
        "analyzed_link": "Link analisado",
        "problems_found": "Problemas encontrados",
        "information": "Informações",
        "no_issues": "Não encontrámos sinais de risco nas verificações feitas.",
        "status_low": "🟢 Baixo risco",
        "status_suspicious": "🟡 Suspeito",
        "status_danger": "🔴 Risco elevado",
        "site_safe": "Não encontrámos sinais de risco, mas isto não garante que o link seja seguro. Não introduzas dados se tiveres dúvidas.",
        "site_suspicious": "Há sinais de risco ou verificações em falta. Não introduzas dados sem confirmar o endereço junto da entidade oficial.",
        "site_danger": "Há sinais fortes de perigo. Não abras este link.",
        "rate_too_fast": "Estás a fazer pedidos demasiado rápidos. Tenta novamente em alguns segundos.",
        "rate_limit_exceeded": "Limite de pedidos excedido. Tenta novamente daqui a 1 minuto.",
        "empty_url": "Não foi inserido nenhum link.",
        "https_missing": "O site não usa HTTPS.",
        "invalid_url": "O link parece inválido.",
        "internal_address": "O link aponta para um endereço de rede interno ou reservado.",
        "userinfo_in_url": "O link tem um \"@\" antes do domínio, um truque usado para esconder o site verdadeiro.",
        "suspicious_domain_format": "O nome do site parece estranho ou imitado (possível phishing).",
        "domain_created": "Domínio criado em {date} ({age} dias)",
        "domain_recent": "Domínio criado há pouco tempo ({age} dias). Os sites de phishing costumam ser recentes.",
        "domain_creation_unavailable": "Data de criação do domínio indisponível.",
        "message_source_warning": "Links recebidos por mensagem, email ou chat são uma forma comum de phishing.",
        "message_source_unsure_info": "Não foi possível confirmar a origem do link. Mantém cuidado se tiver chegado por mensagem, email ou chat.",
        "message_source_recent_domain_warning": "Domínio muito recente e recebido por mensagem. Este é um forte sinal de possível phishing.",
        "whois_failed": "Não foi possível concluir a verificação WHOIS.",
        "ssl_valid": "Certificado SSL válido.",
        "ssl_invalid": "O certificado SSL é inválido ou não confiável.",
        "virustotal_malicious": "O domínio foi identificado como malicioso por sistemas de segurança.",
        "virustotal_suspicious": "O domínio é considerado suspeito por alguns sistemas.",
        "virustotal_unavailable": "VirusTotal temporariamente indisponível.",
        "gsb_malicious": "O Google Safe Browsing indica que este site pode ser perigoso (possível phishing ou software malicioso).",
        "gsb_unavailable": "Google Safe Browsing indisponível.",
        "vt_skipped_invalid": "A verificação no VirusTotal foi ignorada porque o link é inválido.",
        "vt_skipped_risky": "A verificação no VirusTotal foi ignorada porque já existem vários sinais locais de risco.",
        "abuseipdb_unavailable": "AbuseIPDB indisponível.",
        "abuseipdb_ip_suspicious": "O IP associado ao domínio tem histórico de atividade suspeita.",
        "abuseipdb_ip_reports": "O IP tem alguns relatórios, mas não é altamente suspeito.",
        "www_used": "O endereço sem \"www\" não existe, por isso analisámos {host}.",
        "domain_unresolved": "O domínio não tem um endereço na internet. Pode não existir ou já ter sido desativado.",
        "ssl_unreachable": "Não foi possível ligar ao site por HTTPS para verificar o certificado.",
        "ip_address_link": "O link usa um endereço IP em vez de um nome. Os sites legítimos raramente o fazem.",
        "short_link": "Link encurtado: só foi analisado o serviço que o encurta, não o site de destino.",
        "shared_hosting": "O site está num serviço onde qualquer pessoa pode publicar. A idade e a reputação do domínio não dizem quem o criou.",
        "brand_name": "O endereço usa o nome {brand}, mas não está entre os sites oficiais que conhecemos.",
        "brand_lookalike": "O endereço imita o nome {brand} com letras trocadas ou parecidas.",
        "virustotal_clean": "VirusTotal: sem deteções para este domínio.",
        "virustotal_unknown": "O VirusTotal ainda não conhece este domínio.",
        "gsb_clean": "Google Safe Browsing: sem ameaças conhecidas neste link.",
        "gsb_learn_phishing": "O que é phishing",
        "gsb_learn_malware": "O que é software malicioso",
        "gsb_notice": "A proteção do Google Safe Browsing não é perfeita: alguns sites perigosos podem não ser identificados e alguns sites seguros podem ser assinalados por engano.",
        "official_site": "O domínio está na nossa lista de sites oficiais, por isso não foi preciso consultar o VirusTotal.",
        "reputation_unavailable": "Nenhum serviço de reputação respondeu, por isso não podemos dar este link como de baixo risco. Tenta mais tarde.",
        "privacy_notice": "Para a análise, o link é enviado ao Google Safe Browsing. O domínio é consultado no VirusTotal e em servidores WHOIS, e o IP do site pode ser consultado no AbuseIPDB. Não coles links privados, como os de recuperação de password.",
    },
    "en": {
        "page_title": "Website Safety Checker",
        "title": "Website Safety Checker",
        "subtitle": "Check a link for common warning signs before you visit.",
        "input_placeholder": "Enter a link to check",
        "message_source_question": "Did this link come from a message, email, or chat?",
        "message_source_yes": "Yes",
        "message_source_no": "No",
        "message_source_not_sure": "Not sure",
        "button_text": "Check",
        "checking_text": "Checking...",
        "created_by": "Created by Luís Ferreira",
        "language_selector": "Language selector",
        "language_en": "English",
        "language_pt": "Portuguese",
        "language_es": "Spanish",
        "result_title": "Result",
        "security_score": "Security Score",
        "analyzed_link": "Analyzed link",
        "problems_found": "Problems found",
        "information": "Information",
        "no_issues": "We found no signs of risk in the checks performed.",
        "status_low": "🟢 Low risk",
        "status_suspicious": "🟡 Suspicious",
        "status_danger": "🔴 High risk",
        "site_safe": "We found no signs of risk, but this does not guarantee that the link is safe. If in doubt, do not enter any data.",
        "site_suspicious": "There are signs of risk or checks that could not be completed. Do not enter any data before confirming the address with the official source.",
        "site_danger": "There are strong signs of danger. Do not open this link.",
        "rate_too_fast": "You are making requests too quickly. Try again in a few seconds.",
        "rate_limit_exceeded": "Request limit exceeded. Try again in 1 minute.",
        "empty_url": "No link was entered.",
        "https_missing": "The site does not use HTTPS.",
        "invalid_url": "The link appears to be invalid.",
        "internal_address": "The link points to an internal or reserved network address.",
        "userinfo_in_url": "The link has an \"@\" before the domain, a trick used to hide the real site.",
        "suspicious_domain_format": "The site name looks unusual or imitated (possible phishing).",
        "domain_created": "Domain created on {date} ({age} days)",
        "domain_recent": "The domain was created recently ({age} days ago). Phishing sites are often new.",
        "domain_creation_unavailable": "Domain creation date is unavailable.",
        "message_source_warning": "Links received through messages, emails, or chats are a common phishing vector.",
        "message_source_unsure_info": "The link source could not be confirmed. Stay cautious if it arrived through a message, email, or chat.",
        "message_source_recent_domain_warning": "Very recent domain received through a message. This is a strong phishing warning sign.",
        "whois_failed": "The WHOIS check could not be completed.",
        "ssl_valid": "Valid SSL certificate.",
        "ssl_invalid": "The SSL certificate is invalid or not trusted.",
        "virustotal_malicious": "The domain was identified as malicious by security systems.",
        "virustotal_suspicious": "The domain is considered suspicious by some systems.",
        "virustotal_unavailable": "VirusTotal is temporarily unavailable.",
        "gsb_malicious": "Google Safe Browsing indicates that this site may be dangerous (possible phishing or malicious software).",
        "gsb_unavailable": "Google Safe Browsing is unavailable.",
        "vt_skipped_invalid": "The VirusTotal check was skipped because the link is invalid.",
        "vt_skipped_risky": "The VirusTotal check was skipped because there are already several local risk signals.",
        "abuseipdb_unavailable": "AbuseIPDB is unavailable.",
        "abuseipdb_ip_suspicious": "The IP associated with the domain has a history of suspicious activity.",
        "abuseipdb_ip_reports": "The IP has some reports, but is not highly suspicious.",
        "www_used": "The address without \"www\" does not exist, so we checked {host}.",
        "domain_unresolved": "The domain has no internet address. It may not exist or may have been taken down.",
        "ssl_unreachable": "Could not connect to the site over HTTPS to check its certificate.",
        "ip_address_link": "The link uses an IP address instead of a name. Legitimate sites rarely do this.",
        "short_link": "Shortened link: only the shortening service was checked, not the destination site.",
        "shared_hosting": "The site is on a service where anyone can publish. The domain's age and reputation do not tell you who created it.",
        "brand_name": "The address uses the name {brand}, but it is not among the official sites we know.",
        "brand_lookalike": "The address imitates the name {brand} with swapped or similar letters.",
        "virustotal_clean": "VirusTotal: no detections for this domain.",
        "virustotal_unknown": "VirusTotal does not know this domain yet.",
        "gsb_clean": "Google Safe Browsing: no known threats for this link.",
        "gsb_learn_phishing": "What is phishing",
        "gsb_learn_malware": "What is malicious software",
        "gsb_notice": "Google Safe Browsing protection is not perfect: some risky sites may not be identified, and some safe sites may be identified in error.",
        "official_site": "The domain is on our list of official sites, so VirusTotal did not need to be consulted.",
        "reputation_unavailable": "No reputation service responded, so we cannot rate this link as low risk. Try again later.",
        "privacy_notice": "To run the check, the link is sent to Google Safe Browsing. The domain is looked up on VirusTotal and WHOIS servers, and the site's IP may be looked up on AbuseIPDB. Do not paste private links, such as password reset links.",
    },
    "es": {
        "page_title": "Verificador de Seguridad de Sitios",
        "title": "Verificador de Seguridad de Sitios",
        "subtitle": "Comprueba señales comunes de riesgo antes de visitar un enlace.",
        "input_placeholder": "Introduce un enlace para comprobar",
        "message_source_question": "¿Recibiste este enlace por mensaje, correo electrónico o chat?",
        "message_source_yes": "Sí",
        "message_source_no": "No",
        "message_source_not_sure": "No lo sé",
        "button_text": "Comprobar",
        "checking_text": "Verificando...",
        "created_by": "Creado por Luís Ferreira",
        "language_selector": "Selector de idioma",
        "language_en": "Inglés",
        "language_pt": "Portugués",
        "language_es": "Español",
        "result_title": "Resultado",
        "security_score": "Puntuación de Seguridad",
        "analyzed_link": "Enlace analizado",
        "problems_found": "Problemas encontrados",
        "information": "Información",
        "no_issues": "No encontramos señales de riesgo en las comprobaciones realizadas.",
        "status_low": "🟢 Bajo riesgo",
        "status_suspicious": "🟡 Sospechoso",
        "status_danger": "🔴 Riesgo alto",
        "site_safe": "No encontramos señales de riesgo, pero esto no garantiza que el enlace sea seguro. Si tienes dudas, no introduzcas datos.",
        "site_suspicious": "Hay señales de riesgo o comprobaciones incompletas. No introduzcas datos sin confirmar la dirección con la entidad oficial.",
        "site_danger": "Hay señales claras de peligro. No abras este enlace.",
        "rate_too_fast": "Estás haciendo solicitudes demasiado rápido. Inténtalo de nuevo en unos segundos.",
        "rate_limit_exceeded": "Límite de solicitudes excedido. Inténtalo de nuevo en 1 minuto.",
        "empty_url": "No se introdujo ningún enlace.",
        "https_missing": "El sitio no usa HTTPS.",
        "invalid_url": "El enlace parece inválido.",
        "internal_address": "El enlace apunta a una dirección de red interna o reservada.",
        "userinfo_in_url": "El enlace tiene una \"@\" antes del dominio, un truco usado para ocultar el sitio real.",
        "suspicious_domain_format": "El nombre del sitio parece extraño o imitado (posible phishing).",
        "domain_created": "Dominio creado el {date} ({age} días)",
        "domain_recent": "El dominio se creó hace poco ({age} días). Los sitios de phishing suelen ser recientes.",
        "domain_creation_unavailable": "Fecha de creación del dominio no disponible.",
        "message_source_warning": "Los enlaces recibidos por mensaje, correo electrónico o chat son una forma común de phishing.",
        "message_source_unsure_info": "No se pudo confirmar el origen del enlace. Mantén la precaución si llegó por mensaje, correo electrónico o chat.",
        "message_source_recent_domain_warning": "Dominio muy reciente recibido por mensaje. Esta es una señal fuerte de posible phishing.",
        "whois_failed": "No se pudo completar la comprobación WHOIS.",
        "ssl_valid": "Certificado SSL válido.",
        "ssl_invalid": "El certificado SSL es inválido o no es confiable.",
        "virustotal_malicious": "El dominio fue identificado como malicioso por sistemas de seguridad.",
        "virustotal_suspicious": "El dominio es considerado sospechoso por algunos sistemas.",
        "virustotal_unavailable": "VirusTotal no está disponible temporalmente.",
        "gsb_malicious": "Google Safe Browsing indica que este sitio puede ser peligroso (posible phishing o software malicioso).",
        "gsb_unavailable": "Google Safe Browsing no está disponible.",
        "vt_skipped_invalid": "La comprobación en VirusTotal se omitió porque el enlace es inválido.",
        "vt_skipped_risky": "La comprobación en VirusTotal se omitió porque ya hay varias señales locales de riesgo.",
        "abuseipdb_unavailable": "AbuseIPDB no está disponible.",
        "abuseipdb_ip_suspicious": "La IP asociada al dominio tiene historial de actividad sospechosa.",
        "abuseipdb_ip_reports": "La IP tiene algunos reportes, pero no es altamente sospechosa.",
        "www_used": "La dirección sin \"www\" no existe, así que analizamos {host}.",
        "domain_unresolved": "El dominio no tiene una dirección en internet. Puede que no exista o que ya se haya desactivado.",
        "ssl_unreachable": "No se pudo conectar al sitio por HTTPS para comprobar el certificado.",
        "ip_address_link": "El enlace usa una dirección IP en lugar de un nombre. Los sitios legítimos rara vez lo hacen.",
        "short_link": "Enlace acortado: solo se analizó el servicio que lo acorta, no el sitio de destino.",
        "shared_hosting": "El sitio está en un servicio donde cualquiera puede publicar. La antigüedad y la reputación del dominio no indican quién lo creó.",
        "brand_name": "La dirección usa el nombre {brand}, pero no está entre los sitios oficiales que conocemos.",
        "brand_lookalike": "La dirección imita el nombre {brand} con letras cambiadas o parecidas.",
        "virustotal_clean": "VirusTotal: sin detecciones para este dominio.",
        "virustotal_unknown": "VirusTotal todavía no conoce este dominio.",
        "gsb_clean": "Google Safe Browsing: sin amenazas conocidas en este enlace.",
        "gsb_learn_phishing": "Qué es el phishing",
        "gsb_learn_malware": "Qué es el software malicioso",
        "gsb_notice": "La protección de Google Safe Browsing no es perfecta: algunos sitios peligrosos pueden no identificarse y algunos sitios seguros pueden señalarse por error.",
        "official_site": "El dominio está en nuestra lista de sitios oficiales, por lo que no fue necesario consultar VirusTotal.",
        "reputation_unavailable": "Ningún servicio de reputación respondió, así que no podemos calificar este enlace como de bajo riesgo. Inténtalo más tarde.",
        "privacy_notice": "Para el análisis, el enlace se envía a Google Safe Browsing. El dominio se consulta en VirusTotal y en servidores WHOIS, y la IP del sitio puede consultarse en AbuseIPDB. No pegues enlaces privados, como los de recuperación de contraseña.",
    },
}


def get_lang():
    lang = request.form.get("lang") or request.args.get("lang", "pt")
    if lang not in translations:
        return "pt"
    return lang


def t(key, lang):
    return translations.get(lang, translations["pt"]).get(key, key)


@app.after_request
def add_security_headers(response):
    nonce = getattr(g, "csp_nonce", None)
    inline = f" 'nonce-{nonce}'" if nonce else ""
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'self'{inline}; style-src 'self'{inline}; "
        "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


def render_index(lang, **context):
    g.csp_nonce = secrets.token_urlsafe(16)
    return render_template(
        "index.html",
        lang=lang,
        csp_nonce=g.csp_nonce,
        max_url_length=MAX_URL_LENGTH,
        t=lambda key: t(key, lang),
        **context,
    )


def parse_url(url):
    # Os browsers tratam "\" como "/". Sem isto, "https://mau.example\@google.com"
    # seria analisado como google.com, mas abriria mau.example.
    try:
        return urlparse(url.replace("\\", "/"))
    except ValueError:
        return urlparse("")


def normalize_host(hostname):
    # Recebe parsed_url.hostname, que já exclui "utilizador:password@" e a porta.
    # Os nomes com acentos ou outros alfabetos passam a Punycode (xn--).
    host = (hostname or "").lower().strip().rstrip(".")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    return host


def normalize_domain(host):
    # O "www." só é retirado para WHOIS e VirusTotal. As ligações usam o host
    # completo, porque há sites sem endereço na versão sem "www.".
    return host[4:] if host.startswith("www.") else host


def can_try_www(host):
    # Só domínios principais (uminho.pt, exemplo.com.br); em subdomínios não faz sentido.
    labels = host.split(".")
    if is_ip_host(host) or labels[0] == "www":
        return False
    return len(labels) == 2 or (
        len(labels) == 3
        and len(labels[2]) == 2
        and labels[1] in {"com", "co", "org", "net", "edu", "gov", "ac"}
    )


def is_ip_host(host):
    # Inclui formas como 127.1 e 0x7f.0.0.1, que os browsers aceitam como IP.
    return bool(re.fullmatch(r"(?:0x[0-9a-f]*|[0-9]+)", host.rsplit(".", 1)[-1]))


def is_valid_domain(domain):
    return bool(domain and "." in domain and re.fullmatch(r"[a-z0-9.-]+", domain))


def normalize_whois_creation_date(creation_date):
    if creation_date is None:
        return None

    if isinstance(creation_date, list):
        valid_dates = [
            item.replace(tzinfo=None)
            for item in creation_date
            if isinstance(item, datetime)
        ]
        return min(valid_dates) if valid_dates else None

    if isinstance(creation_date, datetime):
        return creation_date.replace(tzinfo=None)

    return None


def check_whois(domain):
    try:
        whois_data = whois.whois(domain)
    except Exception:
        return False, "whois_failed", None, None

    if isinstance(whois_data, dict):
        raw_creation_date = whois_data.get("creation_date")
    else:
        raw_creation_date = getattr(whois_data, "creation_date", None)

    creation_date = normalize_whois_creation_date(raw_creation_date)
    if creation_date is None:
        return False, "domain_creation_unavailable", None, None

    age_days = max((datetime.now(timezone.utc).replace(tzinfo=None) - creation_date).days, 0)

    if age_days <= RECENT_DOMAIN_DAYS:
        return True, "domain_recent", age_days, creation_date

    return False, "domain_created", age_days, creation_date


def normalize_message_source(raw_value):
    value = (raw_value or "no").strip().lower()
    if value in {"yes", "no", "not_sure"}:
        return value
    return "no"


def load_persistent_virustotal_cache():
    if not os.path.exists(VT_CACHE_FILE):
        return

    try:
        with open(VT_CACHE_FILE, "r", encoding="utf-8") as cache_file:
            file_cache = json.load(cache_file)

        if not isinstance(file_cache, dict):
            return

        now = time.time()
        valid_entries = {}

        for domain, entry in file_cache.items():
            if not isinstance(entry, dict):
                continue

            expires_at = entry.get("expires_at")
            data = entry.get("data")
            if not isinstance(expires_at, (int, float)) or not isinstance(data, dict):
                continue

            if expires_at > now:
                valid_entries[domain] = {
                    "expires_at": expires_at,
                    "data": data,
                }

        with VT_CACHE_LOCK:
            VT_CACHE.clear()
            VT_CACHE.update(valid_entries)
            trim_virustotal_cache_locked()
            save_virustotal_cache_locked()
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        with VT_CACHE_LOCK:
            VT_CACHE.clear()


def save_virustotal_cache_locked():
    with open(VT_CACHE_FILE, "w", encoding="utf-8") as cache_file:
        json.dump(VT_CACHE, cache_file, ensure_ascii=False, indent=2)


def trim_virustotal_cache_locked():
    now = time.time()

    expired_domains = [
        domain
        for domain, entry in VT_CACHE.items()
        if not isinstance(entry, dict) or entry.get("expires_at", 0) <= now
    ]
    for domain in expired_domains:
        VT_CACHE.pop(domain, None)

    if len(VT_CACHE) <= VT_CACHE_MAX_ENTRIES:
        return

    sorted_domains = sorted(
        VT_CACHE.items(),
        key=lambda item: item[1].get("expires_at", 0),
        reverse=True,
    )
    VT_CACHE.clear()
    VT_CACHE.update(dict(sorted_domains[:VT_CACHE_MAX_ENTRIES]))


def cleanup_and_persist_virustotal_cache():
    with VT_CACHE_LOCK:
        trim_virustotal_cache_locked()
        try:
            save_virustotal_cache_locked()
        except OSError:
            pass


def load_persistent_abuseipdb_cache():
    if not os.path.exists(ABUSEIPDB_CACHE_FILE):
        return

    try:
        with open(ABUSEIPDB_CACHE_FILE, "r", encoding="utf-8") as cache_file:
            file_cache = json.load(cache_file)

        if not isinstance(file_cache, dict):
            return

        now = time.time()
        valid_entries = {}

        for ip, entry in file_cache.items():
            if not isinstance(entry, dict):
                continue

            expires_at = entry.get("expires_at")
            data = entry.get("data")
            if not isinstance(expires_at, (int, float)) or not isinstance(data, int):
                continue

            if expires_at > now:
                valid_entries[ip] = {
                    "expires_at": expires_at,
                    "data": data,
                }

        with ABUSEIPDB_CACHE_LOCK:
            ABUSEIPDB_CACHE.clear()
            ABUSEIPDB_CACHE.update(valid_entries)
            trim_abuseipdb_cache_locked()
            save_abuseipdb_cache_locked()
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        with ABUSEIPDB_CACHE_LOCK:
            ABUSEIPDB_CACHE.clear()


def save_abuseipdb_cache_locked():
    with open(ABUSEIPDB_CACHE_FILE, "w", encoding="utf-8") as cache_file:
        json.dump(ABUSEIPDB_CACHE, cache_file, ensure_ascii=False, indent=2)


def trim_abuseipdb_cache_locked():
    now = time.time()

    expired_ips = [
        ip
        for ip, entry in ABUSEIPDB_CACHE.items()
        if not isinstance(entry, dict) or entry.get("expires_at", 0) <= now
    ]
    for ip in expired_ips:
        ABUSEIPDB_CACHE.pop(ip, None)

    if len(ABUSEIPDB_CACHE) <= ABUSEIPDB_CACHE_MAX_ENTRIES:
        return

    sorted_ips = sorted(
        ABUSEIPDB_CACHE.items(),
        key=lambda item: item[1].get("expires_at", 0),
        reverse=True,
    )
    ABUSEIPDB_CACHE.clear()
    ABUSEIPDB_CACHE.update(dict(sorted_ips[:ABUSEIPDB_CACHE_MAX_ENTRIES]))


def cleanup_and_persist_abuseipdb_cache():
    with ABUSEIPDB_CACHE_LOCK:
        trim_abuseipdb_cache_locked()
        try:
            save_abuseipdb_cache_locked()
        except OSError:
            pass


def ssl_check_advanced(domain, ips):
    # Liga-se aos IPs já validados, sem voltar a resolver o domínio.
    # O certificado continua a ser verificado contra o nome do domínio.
    # Distingue um certificado inválido de um site que não respondeu.
    context = ssl.create_default_context()
    for ip in ips[:SSL_MAX_ADDRESSES]:
        try:
            with socket.create_connection((ip, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain):
                    return "valid"
        except ssl.SSLCertVerificationError:
            return "invalid"
        except (OSError, ValueError):
            continue
    return "unreachable"


def get_cached_virustotal_result(domain):
    now = time.time()

    with VT_CACHE_LOCK:
        cached_entry = VT_CACHE.get(domain)
        if not cached_entry:
            return None

        if cached_entry["expires_at"] <= now:
            VT_CACHE.pop(domain, None)
            try:
                save_virustotal_cache_locked()
            except OSError:
                pass
            return None

        return cached_entry["data"]


def has_virustotal_detections(stats):
    return stats.get("malicious", 0) > 0 or stats.get("suspicious", 0) > 1


def store_cached_virustotal_result(domain, vt_stats):
    if vt_stats.get("unknown"):
        ttl = VT_CACHE_TTL_UNKNOWN_SECONDS
    elif has_virustotal_detections(vt_stats):
        ttl = VT_CACHE_TTL_FLAGGED_SECONDS
    else:
        ttl = VT_CACHE_TTL_CLEAN_SECONDS

    with VT_CACHE_LOCK:
        VT_CACHE[domain] = {
            "expires_at": time.time() + ttl,
            "data": vt_stats,
        }
        trim_virustotal_cache_locked()
        try:
            save_virustotal_cache_locked()
        except OSError:
            pass


def take_virustotal_slot():
    # Só as chamadas reais à API contam para o limite; a cache não passa por aqui.
    # Sem vaga, não espera: prender o pedido até 60 segundos deixaria a app
    # bloqueada com poucos visitantes. A análise segue com o Safe Browsing.
    now = time.time()

    with VT_RATE_LIMIT_LOCK:
        while VT_REQUEST_TIMESTAMPS and now - VT_REQUEST_TIMESTAMPS[0] >= VT_RATE_WINDOW_SECONDS:
            VT_REQUEST_TIMESTAMPS.popleft()

        if len(VT_REQUEST_TIMESTAMPS) >= VT_RATE_LIMIT:
            return False

        VT_REQUEST_TIMESTAMPS.append(now)
        return True


def get_cached_abuseipdb_result(ip):
    now = time.time()

    with ABUSEIPDB_CACHE_LOCK:
        cached_entry = ABUSEIPDB_CACHE.get(ip)
        if not cached_entry:
            return None

        if cached_entry["expires_at"] <= now:
            ABUSEIPDB_CACHE.pop(ip, None)
            try:
                save_abuseipdb_cache_locked()
            except OSError:
                pass
            return None

        return cached_entry["data"]


def store_cached_abuseipdb_result(ip, abuse_score):
    with ABUSEIPDB_CACHE_LOCK:
        ABUSEIPDB_CACHE[ip] = {
            "expires_at": time.time() + ABUSEIPDB_CACHE_TTL_SECONDS,
            "data": abuse_score,
        }
        trim_abuseipdb_cache_locked()
        try:
            save_abuseipdb_cache_locked()
        except OSError:
            pass


def check_virustotal(domain):
    # 1. Não tenta chamar a API se faltar configuração ou o domínio for inválido.
    if not VT_API_KEY or not is_valid_domain(domain):
        return {"status": "indisponivel", "stats": None}

    # 2. Reutiliza resultados recentes do cache em memória/ficheiro.
    cached_stats = get_cached_virustotal_result(domain)
    if cached_stats is not None:
        if cached_stats.get("unknown"):
            return {"status": "desconhecido", "stats": None}
        return {"status": "cache", "stats": cached_stats}

    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}  

    try:
        # 3. Antes de fazer uma chamada real, confirma que há vaga no rate limiter.
        if not take_virustotal_slot():
            return {"status": "indisponivel", "stats": None}

        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 404:
            store_cached_virustotal_result(domain, {"unknown": True})
            return {"status": "desconhecido", "stats": None}
        if response.status_code != 200:
            return {"status": "indisponivel", "stats": None}

        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]

        store_cached_virustotal_result(domain, stats)
        return {"status": "api", "stats": stats}
    except (requests.RequestException, KeyError, TypeError, ValueError):
        return {"status": "indisponivel", "stats": None}


def check_ip_abuse(ip):
    if not ABUSEIPDB_API_KEY:
        return None

    cached_score = get_cached_abuseipdb_result(ip)
    if cached_score is not None:
        return cached_score

    endpoint = "https://api.abuseipdb.com/api/v2/check"
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
    }
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }

    try:
        response = requests.get(endpoint, params=params, headers=headers, timeout=5)
        if response.status_code != 200:
            return None

        data = response.json()
        abuse_score = data["data"]["abuseConfidenceScore"]
        if not isinstance(abuse_score, int):
            return None

        store_cached_abuseipdb_result(ip, abuse_score)
        return abuse_score
    except (requests.RequestException, KeyError, TypeError, ValueError):
        return None


def parse_google_duration(value):
    # A Google envia durações como "300s" ou "3.5s".
    try:
        seconds = float(str(value).removesuffix("s"))
    except ValueError:
        return GSB_CACHE_DEFAULT_SECONDS
    if not 0 <= seconds <= GSB_CACHE_MAX_SECONDS:
        return GSB_CACHE_DEFAULT_SECONDS
    return seconds


def query_safe_browsing_v5(url):
    """Devolve (resultado, segundos em cache); o resultado é None sem resposta válida."""
    response = requests.get(
        "https://safebrowsing.googleapis.com/v5/urls:search",
        # Sem alt=json, a resposta vem em Protocol Buffers.
        params={"urls": url, "alt": "json"},
        headers={"X-Goog-Api-Key": GSB_API_KEY, "User-Agent": "checklinks/2.0"},
        timeout=5,
    )
    if response.status_code != 200:
        app.logger.warning("Safe Browsing v5: HTTP %s", response.status_code)
        return None, 0

    data = response.json()
    flagged = any(
        GSB_THREAT_TYPES.intersection(threat.get("threatTypes", []))
        for threat in data.get("threats", [])
    )
    return flagged, parse_google_duration(data.get("cacheDuration"))


def query_safe_browsing_v4(url):
    """Versão descontinuada, usada só se a v5 falhar. Apagar quando a Google a desligar."""
    response = requests.post(
        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        headers={"X-Goog-Api-Key": GSB_API_KEY},
        json={
            "client": {"clientId": "checklinks", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        },
        timeout=5,
    )
    if response.status_code != 200:
        app.logger.warning("Safe Browsing v4: HTTP %s", response.status_code)
        return None, 0
    return bool(response.json().get("matches")), GSB_CACHE_DEFAULT_SECONDS


def check_google_safe_browsing(url):
    # Consultado em todas as análises: vê o link completo, enquanto o VirusTotal
    # só recebe o domínio e não deteta uma página má num site legítimo.
    # Devolve True (possível ameaça), False (sem ameaças) ou None (sem resposta).
    if not GSB_API_KEY:
        return None

    key = hashlib.sha256(url.encode("utf-8", "surrogatepass")).hexdigest()
    now = time.time()
    with GSB_CACHE_LOCK:
        cached = GSB_CACHE.get(key)
        if cached and cached["expires_at"] > now:
            return cached["flagged"]

    for query in (query_safe_browsing_v5, query_safe_browsing_v4):
        try:
            flagged, seconds = query(url)
        except (requests.RequestException, ValueError, TypeError, AttributeError) as error:
            # Só o tipo do erro: a mensagem pode incluir o link do utilizador.
            app.logger.warning("%s: %s", query.__name__, type(error).__name__)
            continue
        if flagged is None:
            continue

        with GSB_CACHE_LOCK:
            for old_key in [k for k, entry in GSB_CACHE.items() if entry["expires_at"] <= now]:
                del GSB_CACHE[old_key]
            while len(GSB_CACHE) >= GSB_CACHE_MAX_ENTRIES:
                del GSB_CACHE[next(iter(GSB_CACHE))]
            GSB_CACHE[key] = {"flagged": flagged, "expires_at": now + seconds}
        return flagged

    return None


def check_client_rate_limit(ip_address, lang):
    # Este limitador fica em memória para ser leve e rápido. Em produção com
    # vários processos/servidores, Redis ou outro armazenamento partilhado seria
    # necessário para aplicar limites globais.
    now = time.time()

    with IP_RATE_LIMIT_LOCK:
        # Remove clientes inativos para a memória não crescer sem limite.
        for key in [
            key
            for key, entry in IP_DATA.items()
            if now - entry["last_request"] >= IP_RATE_WINDOW_SECONDS
        ]:
            del IP_DATA[key]

        ip_entry = IP_DATA.setdefault(
            ip_address,
            {
                "last_request": 0,
                "requests": [],
            },
        )

        if now - ip_entry["last_request"] < IP_COOLDOWN_SECONDS:
            return t("rate_too_fast", lang)

        recent_requests = [
            timestamp
            for timestamp in ip_entry["requests"]
            if now - timestamp < IP_RATE_WINDOW_SECONDS
        ]

        if len(recent_requests) >= IP_RATE_LIMIT:
            ip_entry["requests"] = recent_requests
            return t("rate_limit_exceeded", lang)

        recent_requests.append(now)
        ip_entry["requests"] = recent_requests
        ip_entry["last_request"] = now

    return None


load_persistent_virustotal_cache()
cleanup_and_persist_virustotal_cache()
load_persistent_abuseipdb_cache()
cleanup_and_persist_abuseipdb_cache()


@app.route("/")
def home():
    lang = get_lang()
    return render_index(lang)


@app.route("/check", methods=["POST"])
def check():
    lang = get_lang()
    client_ip = get_client_ip(request)
    rate_limit_message = check_client_rate_limit(client_ip, lang)
    if rate_limit_message:
        return rate_limit_message

    url = request.form.get("url", "").strip()
    message_source = normalize_message_source(request.form.get("message_source"))

    if not url:
        return t("empty_url", lang)
    if len(url) > MAX_URL_LENGTH:
        return t("invalid_url", lang)

    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url

    parsed_url = parse_url(url)
    host = normalize_host(parsed_url.hostname)
    domain = normalize_domain(host)
    from_message = message_source == "yes"

    risk_score = 100
    problems = []
    info = []

    def add_problem(key, penalty=0, cap=100, **values):
        nonlocal risk_score
        risk_score = min(risk_score - penalty, cap)
        problems.append(t(key, lang).format(**values))

    # Antes de qualquer ligação, recusa destinos internos (SSRF).
    valid_host = parsed_url.scheme in {"http", "https"} and is_valid_domain(host)
    resolved_ips = []
    lookup_url = parsed_url
    if not valid_host:
        add_problem("invalid_url", 21, SUSPICIOUS_CAP)
    else:
        try:
            resolved_ips = resolve_public_ips(host)
            # Alguns sites só existem com "www." (ex.: uminho.pt não tem endereço).
            if not resolved_ips and can_try_www(host):
                resolved_ips = resolve_public_ips("www." + host)
                if resolved_ips:
                    host = "www." + host
                    port = re.search(r":\d+$", parsed_url.netloc)
                    lookup_url = lookup_url._replace(netloc=host + (port[0] if port else ""))
                    info.append(t("www_used", lang).format(host=host))
        except BlockedAddressError:
            valid_host = False
            add_problem("internal_address", 21, SUSPICIOUS_CAP)

    # 1. Sinais no próprio endereço.
    if parsed_url.scheme != "https":
        add_problem("https_missing", 21)

    if "@" in parsed_url.netloc:
        add_problem("userinfo_in_url", 30)

    # Só o nome do site conta: hífenes no caminho são normais em notícias e blogues.
    if host.count("-") > 3 or host.count(".") > 4:
        add_problem("suspicious_domain_format", 10)

    impersonation = find_impersonation(host) if valid_host else None
    if impersonation:
        kind, brand = impersonation
        strong = kind == "lookalike" or from_message
        add_problem(f"brand_{kind}", 30, DANGER_CAP if strong else SUSPICIOUS_CAP, brand=brand)

    if from_message:
        add_problem("message_source_warning", 10)
    elif message_source == "not_sure":
        risk_score -= 5
        info.append(t("message_source_unsure_info", lang))

    # 2. Verificações que contactam serviços externos.
    if valid_host:
        is_ip = is_ip_host(host)
        if is_ip:
            add_problem("ip_address_link", 20, SUSPICIOUS_CAP)
        if belongs_to(domain, SHORTENERS):
            add_problem("short_link", 15, SUSPICIOUS_CAP)
        if belongs_to(domain, SHARED_HOSTING):
            add_problem("shared_hosting", 15)

        if not is_ip:
            is_recent, whois_message_key, age_days, creation_date = check_whois(domain)
            if is_recent:
                if age_days <= NEW_DOMAIN_DAYS:
                    add_problem("domain_recent", 30, SUSPICIOUS_CAP, age=age_days)
                else:
                    add_problem("domain_recent", 15, age=age_days)
                if from_message and age_days <= VERY_RECENT_DOMAIN_DAYS:
                    add_problem("message_source_recent_domain_warning", 20, DANGER_CAP)
            elif creation_date is not None:
                info.append(
                    t("domain_created", lang).format(
                        date=creation_date.strftime("%Y-%m-%d"),
                        age=age_days,
                    )
                )
            else:
                info.append(t(whois_message_key, lang))

        if not resolved_ips:
            add_problem("domain_unresolved", 15, SUSPICIOUS_CAP)
        else:
            ssl_status = ssl_check_advanced(host, resolved_ips)
            if ssl_status == "valid":
                info.append(t("ssl_valid", lang))
            else:
                add_problem(f"ssl_{ssl_status}", 15, SUSPICIOUS_CAP)

        # 3. Reputação. Se nenhum serviço responder, o link nunca fica a verde.
        gsb_result = check_google_safe_browsing(lookup_url._replace(fragment="").geturl())
        if gsb_result is True:
            add_problem("gsb_malicious", 50, CONFIRMED_THREAT_CAP)
        elif gsb_result is False:
            info.append(t("gsb_clean", lang))
        else:
            info.append(t("gsb_unavailable", lang))

        vt_answered = False
        # Com o resultado já em "perigoso", poupa a quota do VirusTotal.
        if risk_score < SUSPICIOUS_MIN:
            info.append(t("vt_skipped_risky", lang))
        elif gsb_result is False and is_official(host) and not belongs_to(domain, SHARED_HOSTING):
            info.append(t("official_site", lang))
        elif not is_ip:
            vt_result = check_virustotal(domain)
            vt_stats = vt_result["stats"]
            if vt_stats:
                vt_answered = True
                malicious = vt_stats.get("malicious", 0)
                if malicious > 3:
                    add_problem("virustotal_malicious", 30, DANGER_CAP)
                elif has_virustotal_detections(vt_stats):
                    add_problem("virustotal_suspicious", 15, SUSPICIOUS_CAP)
                else:
                    info.append(t("virustotal_clean", lang))
            else:
                risk_score -= 10
                unknown = vt_result["status"] == "desconhecido"
                info.append(t("virustotal_unknown" if unknown else "virustotal_unavailable", lang))

        if gsb_result is None and not vt_answered:
            add_problem("reputation_unavailable", 0, SUSPICIOUS_CAP)

        # O IP é um sinal auxiliar, porque pode ser partilhado por muitos sites
        # (Cloudflare, AWS). Só é consultado quando já há algum problema.
        if problems and resolved_ips:
            ip_abuse_score = check_ip_abuse(resolved_ips[0])
            if ip_abuse_score is None:
                info.append(t("abuseipdb_unavailable", lang))
            elif ip_abuse_score > 50:
                add_problem("abuseipdb_ip_suspicious", 10)
            elif ip_abuse_score >= 1:
                info.append(t("abuseipdb_ip_reports", lang))
    else:
        info.append(t("vt_skipped_invalid", lang))

    risk_score = max(0, min(100, risk_score))

    if risk_score >= LOW_RISK_MIN:
        status_key = "low"
        status = t("status_low", lang)
        risk_explanation = t("site_safe", lang)
    elif risk_score >= SUSPICIOUS_MIN:
        status_key = "suspicious"
        status = t("status_suspicious", lang)
        risk_explanation = t("site_suspicious", lang)
    else:
        status_key = "danger"
        status = t("status_danger", lang)
        risk_explanation = t("site_danger", lang)

    return render_index(
        lang,
        status=status,
        status_key=status_key,
        risk_score=risk_score,
        risk_explanation=risk_explanation,
        url=url,
        message_source=message_source,
        problems=problems,
        info=info,
    )


if __name__ == "__main__":
        app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
