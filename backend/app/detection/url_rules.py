"""Purely local URL heuristics. This module performs no DNS or HTTP activity."""

import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from app.detection.scoring import heuristic_indicator
from app.models import Indicator

KNOWN_BRANDS: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com"}),
    "microsoft": frozenset({"microsoft.com", "microsoftonline.com", "live.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "amazon": frozenset({"amazon.com", "amazon.co.uk", "amazon.de"}),
    "paypal": frozenset({"paypal.com"}),
    "sbi": frozenset({"sbi.co.in", "onlinesbi.sbi", "sbi"}),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com"}),
    "icici": frozenset({"icicibank.com"}),
    "paytm": frozenset({"paytm.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "indiapost": frozenset({"indiapost.gov.in"}),
    "irctc": frozenset({"irctc.co.in"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "incometax": frozenset({"incometax.gov.in"}),
}
URL_SHORTENERS = frozenset({"bit.ly", "tinyurl.com", "t.co", "is.gd"})
SUSPICIOUS_TLDS = frozenset({"click", "country", "gq", "link", "top", "work", "xyz", "zip"})
_SENSITIVE_PATH_WORDS = re.compile(r"\b(?:account|credential|login|password|signin|verify)\b")
_BRAND_TOKEN_SPLIT = re.compile(r"[.-]+")
_HEX_COMPONENT = re.compile(r"^[0-9a-f]{24,}$", re.IGNORECASE)
_RANDOM_COMPONENT = re.compile(r"^[a-z0-9]{32,}$", re.IGNORECASE)


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return True


def _is_official_brand_host(hostname: str, official_domains: frozenset[str]) -> bool:
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in official_domains)


def _impersonated_brands(hostname: str) -> list[str]:
    tokens = set(_BRAND_TOKEN_SPLIT.split(hostname))
    return [
        brand
        for brand, official_domains in KNOWN_BRANDS.items()
        if brand in tokens and not _is_official_brand_host(hostname, official_domains)
    ]


def _has_suspicious_structure(url: str, hostname: str, path: str, query: str) -> bool:
    parameters = parse_qsl(query, keep_blank_values=True)
    nested_urls = sum(value.lower().startswith(("http://", "https://")) for _, value in parameters)
    suspicious_path = bool(_SENSITIVE_PATH_WORDS.search(unquote(path).lower()))
    host_is_complex = hostname.count("-") >= 2 or len(hostname.split(".")) > 4
    has_userinfo = "@" in urlsplit(url).netloc
    unusual_delimiters = "//" in path or "@@" in url
    return any(
        (
            len(url) > 180,
            len(parameters) > 5,
            nested_urls > 1,
            suspicious_path and host_is_complex,
            has_userinfo,
            unusual_delimiters,
        )
    )


def _is_obfuscated(url: str, hostname: str, path: str) -> bool:
    percent_sequences = re.findall(r"%[0-9a-fA-F]{2}", url)
    decoded_path = unquote(path).lower()
    encoded_sensitive_path = len(percent_sequences) >= 2 and bool(
        _SENSITIVE_PATH_WORDS.search(decoded_path)
    )

    components = [part for part in (*hostname.split("."), *path.split("/")) if part]
    long_hex = any(_HEX_COMPONENT.fullmatch(part) for part in components)
    random_component = any(
        _RANDOM_COMPONENT.fullmatch(part)
        and sum(character.isalpha() for character in part) >= 8
        and sum(character.isdigit() for character in part) >= 8
        for part in components
    )
    return len(percent_sequences) >= 5 or encoded_sensitive_path or long_hex or random_component


def analyze_url(url: str) -> list[Indicator]:
    """Analyze URL syntax without resolving or contacting the destination."""
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    indicators: list[Indicator] = []
    is_ip = _is_ip_address(hostname)

    if parsed.scheme.lower() == "http":
        indicators.append(
            heuristic_indicator(
                "insecure_url",
                "The link uses unencrypted HTTP; this is a weak risk signal on its own.",
            )
        )
    if is_ip:
        indicators.append(
            heuristic_indicator(
                "ip_address_url",
                "The link uses an IP address instead of a recognizable domain name.",
            )
        )
    if any(label.startswith("xn--") for label in hostname.split(".")):
        indicators.append(
            heuristic_indicator(
                "punycode_domain",
                "The domain uses Punycode, which can be used to disguise look-alike names.",
            )
        )
    if not is_ip and len(hostname.split(".")) > 4:
        indicators.append(
            heuristic_indicator(
                "excessive_subdomains",
                "The hostname has an unusually deep subdomain structure that may obscure its owner.",
            )
        )
    if _has_suspicious_structure(url, hostname, parsed.path, parsed.query):
        indicators.append(
            heuristic_indicator(
                "suspicious_url_structure",
                "The link has a complex structure commonly used to obscure its destination or purpose.",
            )
        )

    shortener_host = hostname.removeprefix("www.")
    if shortener_host in URL_SHORTENERS:
        indicators.append(
            heuristic_indicator(
                "shortened_url",
                "The shortened link hides the final destination until it is followed.",
            )
        )

    tld = hostname.rsplit(".", maxsplit=1)[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        indicators.append(
            heuristic_indicator(
                "suspicious_tld",
                f"The .{tld} domain ending has elevated abuse risk but is not malicious by itself.",
            )
        )

    impersonated = _impersonated_brands(hostname)
    if impersonated:
        displayed = ", ".join(impersonated)
        indicators.append(
            heuristic_indicator(
                "brand_impersonation",
                f"The hostname references {displayed} but is not an official {displayed} domain.",
            )
        )

    if _is_obfuscated(url, hostname, parsed.path):
        indicators.append(
            heuristic_indicator(
                "url_obfuscation",
                "The link contains unusually encoded or random-looking components that obscure its meaning.",
            )
        )

    host_types = {
        "ip_address_url",
        "punycode_domain",
        "excessive_subdomains",
        "shortened_url",
        "suspicious_tld",
        "brand_impersonation",
    }
    display_url = url[:160]
    return [
        indicator.model_copy(
            update={
                "evidence": [hostname]
                if indicator.type in host_types and hostname
                else [display_url]
            }
        )
        for indicator in indicators
    ]
