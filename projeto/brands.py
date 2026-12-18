"""Deteção de imitação de marcas no nome do domínio."""

import re
import unicodedata

def _regional(name, suffixes):
    return tuple(f"{name}.{suffix}" for suffix in suffixes.split())


# Só entram domínios confirmados (verificados em 2026-12-18). Um domínio por registar
# nesta lista seria uma falha: alguém podia comprá-lo e passar sem aviso.
# Marca -> domínios oficiais conhecidos (os subdomínios também contam).
BRANDS = {
    "PayPal": ("paypal", ("paypal.com", "paypal.me", "paypalobjects.com", "paypal-community.com", "paypalinc.com")),
    "Mastercard": ("mastercard", _regional("mastercard", "com pt es fr de it nl be pl se ie at ch cz ca in ae sg com.br co.uk com.mx com.au co.jp com.tr us")),
    "MB WAY": ("mbway", ("mbway.pt",)),
    "Revolut": ("revolut", ("revolut.com", "revolut.me")),
    # Os domínios nacionais (google.pt, google.co.ao) são aceites por GOOGLE_NATIONAL.
    "Google": ("google", ("google.com", "google.net", "google.org", "google.cat", "google.dev",
          "googledomains.com", "googletagservices.com", "googlezip.net", "googlehosted.com",
          "googlepages.com", "googlecode.com", "googleapis.cn", "googlegroups.com", "googledrive.com",
          "googleapis.com", "googleusercontent.com", "googleblog.com", "googlevideo.com",
          "googletagmanager.com", "googlesyndication.com", "googleadservices.com",
          "google-analytics.com", "googlesource.com", "googlemail.com", "withgoogle.com",
          "thinkwithgoogle.com", "google.github.io")),
    "Microsoft": ("microsoft", ("microsoft.com", "microsoftonline.com", "microsoft.net",
                                "microsoftstream.com", "microsoftedge.com", "microsoft.github.io",
                                "microsoft365.com", "microsoft.us", "microsoftonline.us", "microsoftapp.net",
                                "microsoftpersonalcontent.com", "microsoftazuread-sso.com",
                                "microsoftcasualgames.com", "s-microsoft.com", "onmicrosoft.com")),
    "Amazon": ("amazon", _regional("amazon", "com pt es fr de it nl be pl se ie at ch cz ca in ae sg com.br co.uk com.mx com.au co.jp com.tr eg sa com.be co.za") + (
        "amazonaws.com", "amazonaws.com.cn", "amazon.eu", "amazon.cn", "payments-amazon.com", "images-amazon.com", "amazon.dev", "amazonvideo.com",
        "amazonalexa.com", "amazonsilk.com", "amazoncognito.com", "amazon.jobs", "aboutamazon.com", "amazonses.com",
        "amazontrust.com", "amazon-adsystem.com", "amazonpay.com", "amazonmusic.com",
        "media-amazon.com", "ssl-images-amazon.com")),
    "iCloud": ("icloud", ("icloud.com", "icloud.com.cn", "icloud-content.com")),
    "Outlook": ("outlook", ("outlook.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com")),
    "Facebook": ("facebook", ("facebook.com", "facebook.net", "facebookmail.com")),
    "Instagram": ("instagram", ("instagram.com", "cdninstagram.com")),
    "WhatsApp": ("whatsapp", ("whatsapp.com", "whatsapp.net", "whatsappbusiness.com")),
    "Twitter": ("twitter", ("twitter.com", "ads-twitter.com")),
    "TikTok": ("tiktok", ("tiktok.com", "tiktokshop.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com",
                          "tiktokv.com", "tiktokv.us", "tiktokv.eu", "tiktokw.us", "tiktokw.eu")),
    "LinkedIn": ("linkedin", ("linkedin.com",)),
    "Netflix": ("netflix", ("netflix.com", "netflix.net", "netflix.shop", "netflixtechblog.com", "netflix.github.io")),
    "Spotify": ("spotify", ("spotify.com", "spotify.link", "spotify.dev", "spotify.net", "spotifycdn.com",
                            "tospotify.com", "byspotify.com")),
    "Disney": ("disney", _regional("disney", "com pt es fr de it nl be pl se ie cz in sg com.br co.uk com.au co.jp com.tr") + ("disneyplus.com", "disneyland.com", "disneylandparis.com", "disneystore.com",
                                            "thewaltdisneycompany.com", "tokyodisneyresort.jp", "disney.go.com")),
    "Prime Video": ("primevideo", ("primevideo.com",)),
    "AliExpress": ("aliexpress", ("aliexpress.com", "aliexpress.us", "aliexpress.ru", "aliexpress-media.com")),
    "Visa": ("visa", _regional("visa", "com pt es fr de it nl be pl se ie cz ca com.br co.uk com.mx com.au co.jp com.tr")),
    "Wise": ("wise", ("wise.com",)),
    "DHL": ("dhl", _regional("dhl", "com pt es fr de it nl be se ie at ch cz ca in ae com.br co.uk com.mx com.au co.jp com.tr")),
    "FedEx": ("fedex", ("fedex.com",)),
    "UPS": ("ups", ("ups.com",)),
    "GLS": ("gls", ("gls-group.com", "gls-group.eu", "gls-group.net")),
    "CTT": ("ctt", ("ctt.pt", "cttexpress.com", "cttexpresso.pt", "bancoctt.pt")),
    "DPD": ("dpd", _regional("dpd", "com pt fr de nl be pl ie at ch cz sg co.uk com.au co.jp") + ("dpdgroup.com",)),
    "USPS": ("usps", ("usps.com",)),
    "Apple": ("apple", ("apple.com", "apple.com.cn", "applemusic.com")),
    "eBay": ("ebay", _regional("ebay", "com pt es fr de it nl be pl se ie at ch cz ca in ae com.br co.uk com.mx com.au co.jp")),
    "OLX": ("olx", ("olx.pt", "olx.com", "olx.com.br", "olx.com.pk", "olx.pl", "olx.ro", "olx.ua", "olx.bg", "olx.kz", "olx.uz", "olx.in")),
}

# Marcas muito usadas em phishing em Portugal: banca, Estado, energia,
# telecomunicações, transportes e compras. Uma marca pode ter vários nomes.
PORTUGUESE_BRANDS = {
    "Caixa Geral de Depósitos": (("cgd", "caixadirecta", "caixageraldedepositos"), ("cgd.pt",)),
    "Millennium bcp": (("millenniumbcp", "bcp", "millennium"), ("millenniumbcp.pt",)),
    "ActivoBank": (("activobank",), ("activobank.pt",)),
    "Santander": (("santander",), _regional("santander", "com pt es de it nl be pl se ie at com.br co.uk com.mx cl com.ar com.uy") + ("santanderbank.com",)),
    "novobanco": (("novobanco",), ("novobanco.pt",)),
    "BPI": (("bancobpi", "bpi"), ("bancobpi.pt", "bpi.pt")),
    "Banco Montepio": (("bancomontepio", "montepio"), ("bancomontepio.pt", "montepio.pt", "montepio.org")),
    "Crédito Agrícola": (("creditoagricola",), ("creditoagricola.pt",)),
    "Banco CTT": (("bancoctt",), ("bancoctt.pt",)),
    "Bankinter": (("bankinter",), _regional("bankinter", "com pt")),
    "Cofidis": (("cofidis",), _regional("cofidis", "pt es fr be")),
    "Cetelem": (("cetelem",), _regional("cetelem", "pt es fr")),
    "Multibanco": (("multibanco",), ("multibanco.pt", "sibs.pt", "sibs.com")),
    "Autoridade Tributária": (("portaldasfinancas", "portalfinancas", "autoridadetributaria", "financas"), ("gov.pt",)),
    "Segurança Social": (("segsocial", "segurancasocial"), ("seg-social.pt", "gov.pt", "seg-social.es", "seg-social.gob.es")),
    "SNS": (("sns24", "sns"), ("gov.pt",)),
    "Chave Móvel Digital": (("chavemoveldigital", "autenticacaogov"), ("gov.pt",)),
    "ANSR": (("ansr",), ("ansr.pt",)),
    "EDP": (("edp",), _regional("edp", "com pt com.br")),
    "E-REDES": (("e-redes", "eredes"), ("e-redes.pt",)),
    "Endesa": (("endesa",), _regional("endesa", "com es pt") + ("endesaclientes.com", "endesaclientes.pt")),
    "Galp": (("galp",), ("galp.com", "galp.pt")),
    "Goldenergy": (("goldenergy",), ("goldenergy.pt",)),
    "MEO": (("meo",), ("meo.pt",)),
    "NOS": (("nos",), ("nos.pt",)),
    "Vodafone": (("vodafone",), _regional("vodafone", "com pt es de it nl ie cz co.uk com.au com.tr ro gr al qa com.eg ua net.tr") + ("vodafone-ip.de",)),
    "Via Verde": (("viaverde",), ("viaverde.pt",)),
    "Worten": (("worten",), ("worten.pt", "worten.es")),
    "Continente": (("continente",), ("continente.pt",)),
    "Pingo Doce": (("pingodoce",), ("pingodoce.pt",)),
    "Lidl": (("lidl",), _regional("lidl", "com pt es fr de it nl be pl se ie at ch cz sg co.uk ro hu gr sk bg hr si rs lt lv ee lu dk fi com.mt com.cy") + ("lidl-connect.de",)),
    "Vinted": (("vinted",), _regional("vinted", "com pt es fr de it nl be pl se ie at cz ca co.uk com.au lt lu dk ro hu sk fi hr gr ee lv si bg net")),
    "Temu": (("temu",), ("temu.com",)),
    "SHEIN": (("shein",), _regional("shein", "com com.br co.uk in")),
    "Booking.com": (("bookingcom", "booking-com"), ("booking.com",)),
    "CustoJusto": (("custojusto",), ("custojusto.pt",)),
    "Standvirtual": (("standvirtual",), ("standvirtual.com",)),
    "Binance": (("binance",), ("binance.com", "binance.us", "binance.org", "binance.vision", "binance.info")),
}

# (nome a mostrar, nome a procurar, domínios oficiais)
ENTRIES = [(name, brand, domains) for name, (brand, domains) in BRANDS.items()] + [
    (name, brand, domains) for name, (brands, domains) in PORTUGUESE_BRANDS.items() for brand in brands
]

GOOGLE_NATIONAL = re.compile(r"(?:.+\.)?google\.(?:com?\.)?[a-z]{2}")

# Nomes curtos ou palavras comuns ("ups", "wise"): só contam como palavra inteira
# e acompanhados de um termo típico de phishing.
AMBIGUOUS = {"visa", "wise", "dhl", "fedex", "ups", "gls", "ctt", "dpd", "usps", "apple", "ebay", "olx", "outlook",
             "cgd", "bcp", "millennium", "santander", "bpi", "montepio", "financas", "sns", "ansr", "edp",
             "meo", "nos", "continente"}
# Aparecem dentro de outras palavras ("revolution", "digicloud").
WHOLE_WORD_ONLY = AMBIGUOUS | {
    "revolut", "icloud", "eredes", "e-redes", "endesa", "galp", "viaverde", "lidl", "vinted", "temu",
    "shein", "sns24", "bookingcom", "booking-com",
}
# A uma letra de palavras comuns ("finance", "wooten").
NO_TYPO_CHECK = WHOLE_WORD_ONLY | {"binance", "worten"}

PHISHING_WORDS = {
    "login", "signin", "verify", "secure", "security", "account", "update", "confirm", "support",
    "payment", "billing", "unlock", "recover", "wallet", "refund", "customs", "track", "tracking",
    "delivery", "parcel", "package", "express", "id", "pay",
    "conta", "pagamento", "pagar", "entrega", "encomenda", "encomendas", "verificar", "verificacao",
    "confirmar", "atualizar", "seguranca", "suporte", "cliente", "clientes", "alfandega", "taxa",
    "expresso", "envio", "fatura", "faturas", "reembolso", "portagem", "portagens", "multa", "multas",
    "coima", "coimas", "divida", "dividas", "acesso", "homebanking", "netbanking", "cartao", "irs",
    "ativar", "validar", "bloqueada", "bloqueado",
    "cuenta", "pago", "paquete", "seguridad", "actualizar", "aduana", "factura", "soporte",
}

# "Nos" é uma palavra comum em português, espanhol e francês.
SPECIFIC_WORDS = {"nos": {"fatura", "faturas", "pagamento", "login", "reembolso", "divida"}}

# Palavras e nomes legítimos parecidos com marcas.
LEGITIMATE_WORDS = {
    "amazonas", "amazonia", "amazonico", "amazonica", "goggle", "goggles", "googly", "googol",
    "paypay", "twister", "revolt",
}

_CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "i": "l",
    "а": "a", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "l", "ј": "j", "ӏ": "l", "к": "k",
    "м": "m", "о": "o", "р": "p", "ѕ": "s", "т": "t", "у": "y", "х": "x", "ѡ": "w", "в": "b",
    "α": "a", "ε": "e", "ι": "l", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "χ": "x",
    "ı": "l", "ɡ": "g", "ɩ": "l",
})


def _skeleton(text):
    text = unicodedata.normalize("NFKD", text)
    text = "".join(char for char in text if not unicodedata.combining(char))
    return text.translate(_CONFUSABLES).replace("rn", "m").replace("vv", "w")


def _one_edit_apart(a, b):
    """Uma letra a mais, a menos, trocada por outra, ou duas vizinhas trocadas."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    rest_a, rest_b = a[start:], b[start:]
    return (
        rest_a[1:] == rest_b[1:]
        or rest_a[1:] == rest_b
        or rest_a == rest_b[1:]
        or (rest_a[:2] == rest_b[:2][::-1] and rest_a[2:] == rest_b[2:])
    )


def belongs_to(host, domains):
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def decode_host(host):
    """Converte Punycode (xn--) nos caracteres que o utilizador vê."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def is_official(host):
    return bool(GOOGLE_NATIONAL.fullmatch(host)) or any(belongs_to(host, domains) for _, _, domains in ENTRIES)


def find_impersonation(host):
    """Devolve (tipo, marca) ou None.

    "lookalike": o nome disfarça a marca (paypa1, netfllx).
    "name": usa o nome da marca fora dos sites oficiais conhecidos.
    """
    if is_official(host):
        return None

    labels = decode_host(host).split(".")[:-1]
    tokens = [token for label in labels for token in re.split(r"[-_]", label) if token]
    joined = [label.replace("-", "") for label in labels]
    has_phishing_word = any(
        token in PHISHING_WORDS or any(len(word) >= 5 and word in token for word in PHISHING_WORDS)
        for token in tokens
    )
    searchable = [word for word in tokens + joined if not any(ok in word for ok in LEGITIMATE_WORDS)]

    for name, brand, domains in ENTRIES:
        # Ex.: netflix.com.conta.example
        if any(f".{domain}." in f".{host}" for domain in domains):
            return "name", name

        if brand not in WHOLE_WORD_ONLY:
            if any(brand in word for word in searchable):
                return "name", name
            continue

        # Ex.: edpfatura, pagamentoedp
        words = SPECIFIC_WORDS.get(brand, PHISHING_WORDS)
        if any(
            (word.startswith(brand) and word[len(brand):] in words)
            or (word.endswith(brand) and word[:-len(brand)] in words)
            for word in searchable
        ):
            return "name", name

        whole_word = brand in searchable or any(f"-{brand}-" in f"-{label}-" for label in labels)
        if brand in SPECIFIC_WORDS:
            confirmed = any(token in words for token in tokens)
        else:
            confirmed = brand not in AMBIGUOUS or has_phishing_word
        if whole_word and confirmed:
            return "name", name

    for name, brand, _ in ENTRIES:
        target = _skeleton(brand)
        for word in searchable:
            shape = _skeleton(word)
            if word == brand or len(brand) < 4:
                continue
            if shape == target or (brand not in WHOLE_WORD_ONLY and target in shape):
                return "lookalike", name
            if len(brand) >= 6 and brand not in NO_TYPO_CHECK and len(word) >= 6 and _one_edit_apart(word, brand):
                return "lookalike", name
    return None
