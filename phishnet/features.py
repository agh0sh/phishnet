"""Lexical URL feature extraction for PhishNet.

All features are computed from the URL string alone — no network requests,
no WHOIS, no page content. That keeps scoring fast, offline, and safe
(we never fetch a potentially malicious URL).
"""
from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from urllib.parse import parse_qs, unquote, urlparse

# TLDs disproportionately abused for phishing (cheap / free registration).
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "ml", "cf", "tk",
    "ga", "work", "party", "review", "science", "trade", "webcam", "win",
    "bid", "date", "download", "faith", "loan", "men", "racing", "stream",
    "accountant", "cricket", "ru", "su", "buzz", "rest", "uno", "sbs",
    "cfd", "icu", "monster", "quest", "bond", "cam", "lol", "mom", "vip",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id",
    "bl.ink", "short.io", "trib.al", "qr.ae", "v.gd", "x.co", "yourls.org",
}

# Brands frequently impersonated in phishing lures.
BRAND_KEYWORDS = [
    "paypal", "apple", "microsoft", "amazon", "google", "facebook",
    "instagram", "netflix", "bankofamerica", "chase", "wellsfargo",
    "citibank", "hsbc", "barclays", "steam", "binance", "coinbase",
    "metamask", "outlook", "office365", "onedrive", "dropbox", "adobe",
    "linkedin", "twitter", "whatsapp", "telegram", "dhl", "fedex", "ups",
    "usps", "irs", "hmrc", "walmart", "target", "bestbuy", "ebay",
    "spotify", "yahoo", "aol", "icloud", "gmail", "yandex", "sberbank",
]

# Words that create urgency / credential-harvesting context in a URL.
LURE_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "security", "account", "update", "confirm", "password", "credential",
    "wallet", "recover", "suspended", "locked", "unusual", "alert",
    "billing", "invoice", "payment", "refund", "prize", "winner",
    "free", "bonus", "claim", "authenticate", "webscr", "cmd",
]

# Common second-level suffixes so subdomain counting isn't fooled.
_MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz",
                   "com.br", "com.cn", "com.tw", "co.jp", "co.kr", "co.in",
                   "com.mx", "com.sg", "com.hk", "gov.uk"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _registrable(host: str) -> tuple[str, str, int]:
    """Return (domain_label, tld, subdomain_count) with a small PSL subset."""
    host = host.lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return (parts[0] if parts else ""), "", 0
    suffix2 = ".".join(parts[-2:])
    if suffix2 in _MULTI_SUFFIXES and len(parts) >= 3:
        return parts[-3], suffix2, len(parts) - 3
    return parts[-2], parts[-1], len(parts) - 2


def _has_mixed_scripts(s: str) -> bool:
    scripts = set()
    for ch in s:
        o = ord(ch)
        if o < 128:
            if ch.isalpha():
                scripts.add("LATIN")
        elif 0x0400 <= o <= 0x04FF:
            scripts.add("CYRILLIC")
        elif 0x0370 <= o <= 0x03FF:
            scripts.add("GREEK")
        elif ch.isalpha():
            scripts.add("OTHER")
        if len(scripts) > 1:
            return True
    return False


def normalize_url(url: str) -> str:
    url = url.strip()
    if url and "://" not in url:
        url = "http://" + url
    return url


def extract_features(url: str) -> dict[str, float]:
    """Extract the fixed-order lexical feature vector for a URL."""
    raw = url.strip()
    parsed = urlparse(normalize_url(raw))
    host = (parsed.hostname or "").lower()
    domain_label, tld, sub_count = _registrable(host)
    path = unquote(parsed.path or "")
    query = parsed.query or ""
    full = raw.lower()
    host_and_path = (host + path).lower()

    digits = sum(c.isdigit() for c in raw)
    letters = sum(c.isalpha() for c in raw)
    specials = sum(not c.isalnum() for c in raw)

    brand_hits = [b for b in BRAND_KEYWORDS
                  if b in host_and_path and b not in domain_label]
    lure_hits = [w for w in LURE_KEYWORDS if w in host_and_path]

    features: dict[str, float] = {
        "url_length": len(raw),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "domain_length": len(domain_label),
        "tld_length": len(tld),
        "subdomain_count": sub_count,
        "is_ip_host": float(_is_ip(host)),
        "has_at_symbol": float("@" in raw.split("://", 1)[-1].split("/")[0]),
        "has_https": float(parsed.scheme == "https"),
        "has_port": float(parsed.port is not None) if _safe_port(parsed) else 0.0,
        "hyphen_count_host": host.count("-"),
        "digit_ratio": digits / max(len(raw), 1),
        "letter_ratio": letters / max(len(raw), 1),
        "special_ratio": specials / max(len(raw), 1),
        "digit_count_host": sum(c.isdigit() for c in host),
        "dot_count_host": host.count("."),
        "slash_count_path": path.count("/"),
        "query_param_count": len(parse_qs(query)),
        "equals_count": raw.count("="),
        "ampersand_count": raw.count("&"),
        "percent_count": raw.count("%"),
        "underscore_count": raw.count("_"),
        "tilde_count": raw.count("~"),
        "host_entropy": _entropy(host),
        "path_entropy": _entropy(path),
        "domain_entropy": _entropy(domain_label),
        "suspicious_tld": float(tld.split(".")[-1] in SUSPICIOUS_TLDS),
        "is_shortener": float(host in URL_SHORTENERS),
        "brand_impersonation_count": len(brand_hits),
        "lure_keyword_count": len(lure_hits),
        "has_punycode": float("xn--" in host),
        "mixed_script_host": float(_has_mixed_scripts(host)),
        "double_slash_in_path": float("//" in path),
        "has_fragment": float(bool(parsed.fragment)),
        "path_has_file_ext": float(bool(re.search(
            r"\.(php|html?|aspx?|jsp|exe|zip|scr|js)$", path, re.I))),
        "longest_word_length": max((len(w) for w in re.split(r"[^a-zA-Z]+", raw)), default=0),
        "vowel_ratio_domain": (
            sum(c in "aeiou" for c in domain_label) / max(len(domain_label), 1)),
        "has_hex_encoding": float(bool(re.search(r"%[0-9a-fA-F]{2}", raw))),
        "redirect_param": float(bool(re.search(
            r"(redirect|url|next|return|goto|dest)=", query, re.I))),
    }
    return features


def _safe_port(parsed) -> bool:
    try:
        _ = parsed.port
        return True
    except ValueError:
        return False


FEATURE_NAMES: list[str] = list(extract_features("https://example.com/").keys())


def feature_vector(url: str) -> list[float]:
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]
