"""Resolução segura de destinos (anti-SSRF) e identificação do cliente."""

import ipaddress
import os
import socket

# Fonte: https://www.cloudflare.com/ips/ (consultado em 2026-12-18).
CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )
)

# Formatos IPv6 que transportam um IPv4 e podem esconder um destino interno.
IPV6_TRANSLATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
)


class BlockedAddressError(Exception):
    """O domínio aponta para um endereço que não é público."""


def is_public_ip(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False

    if ip.version == 6 and any(ip in network for network in IPV6_TRANSLATION_NETWORKS):
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def resolve_public_ips(domain):
    """Devolve os IPs do domínio, com os IPv4 primeiro; lista vazia se o DNS falhar.

    Basta um endereço não público para recusar o domínio. As ligações devem usar
    os IPs devolvidos: resolver o nome outra vez permitiria DNS rebinding.
    """
    try:
        results = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []

    addresses = list(dict.fromkeys(result[4][0] for result in results))
    if not all(is_public_ip(address) for address in addresses):
        raise BlockedAddressError(domain)
    return sorted(addresses, key=lambda address: ":" in address)


def _parse_ip(value):
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def get_client_ip(request):
    """Devolve a chave do cliente para o rate limiting.

    Os cabeçalhos só contam no Railway, que substitui o X-Real-IP enviado pelo
    cliente. O CF-Connecting-IP só conta se o pedido vier de um IP do Cloudflare;
    caso contrário, bastava falsificá-lo para contornar o limite.
    """
    client = _parse_ip(request.remote_addr)

    if os.getenv("RAILWAY_ENVIRONMENT_NAME") or os.getenv("RAILWAY_PROJECT_ID"):
        edge_ip = _parse_ip(request.headers.get("X-Real-IP"))
        if edge_ip is not None:
            client = edge_ip
            if any(edge_ip in network for network in CLOUDFLARE_NETWORKS):
                client = _parse_ip(request.headers.get("CF-Connecting-IP")) or edge_ip

    if client is None:
        return "unknown"
    if client.version == 6:
        # Um utilizador costuma controlar um /64 inteiro.
        return str(ipaddress.ip_network((client, 64), strict=False))
    return str(client)
