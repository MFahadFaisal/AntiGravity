"""Tier 1: Fast Lexical and Network Infrastructure Feature Extractor."""

import ipaddress
import math
import re
import socket
import ssl
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import dns.resolver
import tldextract
import whois

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "work", "vip", "buzz", "cfd", "rest", "tk", "ml",
    "ga", "cf", "gq", "cc", "click", "site", "online", "link", "live", "info",
    "biz", "party", "icu", "loan", "men", "country", "space", "support"
}

BRAND_KEYWORDS = [
    # Turkish Public & Banking
    "ziraat", "garanti", "vakif", "halkbank", "isbank", "akbank", "yapikredi",
    "edevlet", "e-devlet", "ptt", "hgs", "trendyol", "hepsiburada", "sahibinden",
    # Global Brands
    "paypal", "apple", "microsoft", "netflix", "chase", "wellsfargo", "binance",
    "metamask", "amazon", "google", "facebook", "instagram", "whatsapp", "telegram"
]


def shannon_entropy(text: str) -> float:
    """Calculates the Shannon entropy of a string."""
    if not text:
        return 0.0
    entropy = 0.0
    length = len(text)
    counts = Counter(text)
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(entropy)


class LexicalNetworkExtractor:
    """Extracts Tier 1 URL lexical, Shannon entropy, WHOIS, DNS, and TLS certificate features."""

    def __init__(self, dns_timeout: float = 2.5, whois_timeout: float = 3.0, tls_timeout: float = 3.0):
        self.dns_timeout = dns_timeout
        self.whois_timeout = whois_timeout
        self.tls_timeout = tls_timeout
        self.tld_extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def extract_lexical_features(self, url: str) -> Dict[str, Any]:
        """Extracts purely lexical and syntactic properties of the URL."""
        if not url.startswith("http://") and not url.startswith("https://"):
            url_to_parse = "http://" + url
        else:
            url_to_parse = url

        parsed = urlparse(url_to_parse)
        raw_netloc = parsed.netloc or ""
        hostname = raw_netloc.split(":")[0].lower()
        path = parsed.path or ""
        query = parsed.query or ""

        ext = self.tld_extractor(hostname)
        subdomain = ext.subdomain.lower()
        domain = ext.domain.lower()
        suffix = ext.suffix.lower()
        registered_domain = ext.registered_domain.lower()

        # IP Address in URL check
        is_ip = 0
        try:
            ipaddress.ip_address(hostname)
            is_ip = 1
        except ValueError:
            is_ip = 0

        # Digit to letter ratio
        digits = sum(c.isdigit() for c in url)
        letters = sum(c.isalpha() for c in url)
        digit_letter_ratio = float(digits / letters) if letters > 0 else float(digits)

        # Punycode / IDN homoglyph
        is_punycode = 1 if "xn--" in hostname else 0

        # Suspicious TLD check
        is_suspicious_tld = 1 if suffix in SUSPICIOUS_TLDS else 0

        # Brand keyword spoofing check (keyword inside subdomain or domain when not official)
        brand_keyword_found = 0
        for b in BRAND_KEYWORDS:
            if b in subdomain:
                brand_keyword_found = 1
                break
            if b in domain and b != domain:
                # e.g., ziraat-online, garanti-portal
                brand_keyword_found = 1
                break

        features = {
            "url_length": len(url),
            "hostname_length": len(hostname),
            "path_length": len(path),
            "dot_count": url.count("."),
            "hyphen_count": url.count("-"),
            "at_symbol_count": url.count("@"),
            "double_slash_count": url.count("//") - 1 if url.count("//") > 1 else 0,
            "digit_letter_ratio": round(digit_letter_ratio, 4),
            "hostname_entropy": round(shannon_entropy(hostname), 4),
            "path_entropy": round(shannon_entropy(path), 4),
            "is_ip_address": is_ip,
            "is_punycode": is_punycode,
            "is_suspicious_tld": is_suspicious_tld,
            "brand_in_subdomain": brand_keyword_found,
            "subdomain_length": len(subdomain),
            "subdomain_parts": len(subdomain.split(".")) if subdomain else 0,
            "has_https": 1 if url.startswith("https://") else 0,
        }
        return features

    def extract_dns_features(self, hostname: str) -> Dict[str, Any]:
        """Queries DNS A, MX records, and TTL."""
        features = {
            "has_dns_a_record": 0,
            "has_dns_mx_record": 0,
            "dns_ttl_value": 0,
        }
        if not hostname:
            return features

        # Skip DNS if hostname is pure IP address
        try:
            ipaddress.ip_address(hostname)
            features["has_dns_a_record"] = 1
            return features
        except ValueError:
            pass

        try:
            resolver = dns.resolver.Resolver()
        except Exception:
            try:
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = ["8.8.8.8", "1.1.1.1"]
            except Exception:
                resolver = None

        if not resolver:
            return features

        resolver.lifetime = self.dns_timeout
        resolver.timeout = self.dns_timeout

        try:
            answers = resolver.resolve(hostname, "A")
            if answers:
                features["has_dns_a_record"] = 1
                features["dns_ttl_value"] = int(answers.rrset.ttl if answers.rrset else 0)
        except Exception:
            features["has_dns_a_record"] = 0

        try:
            mx_answers = resolver.resolve(hostname, "MX")
            if mx_answers and len(mx_answers) > 0:
                features["has_dns_mx_record"] = 1
        except Exception:
            features["has_dns_mx_record"] = 0

        return features

    def extract_whois_features(self, registered_domain: str) -> Dict[str, Any]:
        """Queries RDAP (primary, Port 443) with WHOIS fallback for registration age and duration."""
        features = {
            "domain_age_days": 365,       # Default fallback
            "registration_duration_days": 365,
            "whois_available": 0,
        }
        if not registered_domain:
            return features

        # Primary: RDAP + cached lookup via shared ai_engine/domain_intel.py
        try:
            import sys
            from pathlib import Path
            ai_engine_dir = str(Path(__file__).resolve().parents[3] / "ai_engine")
            if ai_engine_dir not in sys.path:
                sys.path.insert(0, ai_engine_dir)
            from domain_intel import registration_lookup, _to_utc

            reg = registration_lookup(registered_domain, use_cache=True)
            if reg.get("status") == "registered":
                created_dt = _to_utc(reg.get("created"))
                expires_dt = _to_utc(reg.get("expires"))
                if created_dt:
                    now_utc = datetime.now(timezone.utc)
                    features["domain_age_days"] = max(0, (now_utc - created_dt).days)
                    features["whois_available"] = 1
                    if expires_dt:
                        features["registration_duration_days"] = max(0, (expires_dt - created_dt).days)
                    return features
        except Exception:
            pass

        # Fallback: direct Port 43 python-whois
        try:
            w = whois.whois(registered_domain)
            now = datetime.now()

            # Creation date
            creation_date = w.creation_date
            if isinstance(creation_date, list) and creation_date:
                creation_date = creation_date[0]

            # Expiration date
            expiration_date = w.expiration_date
            if isinstance(expiration_date, list) and expiration_date:
                expiration_date = expiration_date[0]

            if creation_date and isinstance(creation_date, datetime):
                features["domain_age_days"] = max(0, (now - creation_date).days)
                features["whois_available"] = 1

            if creation_date and expiration_date and isinstance(creation_date, datetime) and isinstance(expiration_date, datetime):
                features["registration_duration_days"] = max(0, (expiration_date - creation_date).days)
        except Exception:
            # Fallback values kept
            pass

        return features

    def extract_tls_features(self, hostname: str, port: int = 443) -> Dict[str, Any]:
        """Retrieves and analyzes TLS certificate validity window and issuer properties."""
        features = {
            "tls_validity_days": 0,
            "is_free_or_self_signed_ca": 0,
            "tls_cert_active": 0,
        }
        if not hostname:
            return features

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # Safe inspection of all certs (even self-signed)

            with socket.create_connection((hostname, port), timeout=self.tls_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    # If CERT_NONE, getpeercert() dictionary might be empty, so grab DER cert
                    if not cert:
                        der = ssock.getpeercert(binary_form=True)
                        if der:
                            features["tls_cert_active"] = 1
                            features["tls_validity_days"] = 90
                            features["is_free_or_self_signed_ca"] = 1
                            return features

                    features["tls_cert_active"] = 1
                    not_before = cert.get("notBefore")
                    not_after = cert.get("notAfter")
                    issuer = str(cert.get("issuer", "")).lower()

                    if not_before and not_after:
                        fmt = "%b %d %H:%M:%S %Y %Z"
                        t1 = datetime.strptime(not_before, fmt)
                        t2 = datetime.strptime(not_after, fmt)
                        features["tls_validity_days"] = max(0, (t2 - t1).days)

                    # Check for free CAs commonly abused (Let's Encrypt, ZeroSSL, cPanel) or self-signed
                    if any(term in issuer for term in ["let's encrypt", "zerossl", "cpanel", "self-signed", "untrusted"]):
                        features["is_free_or_self_signed_ca"] = 1
        except Exception:
            # Failed TLS connection or timeout
            pass

        return features

    def extract_all(self, url: str, skip_network: bool = False) -> Dict[str, Any]:
        """
        Extracts all Tier 1 features (Lexical + Network).
        If skip_network=True, populates realistic defaults for Network features.
        """
        lexical = self.extract_lexical_features(url)
        all_features = dict(lexical)

        parsed = urlparse(url if "://" in url else f"http://{url}")
        hostname = (parsed.netloc or "").split(":")[0].lower()
        ext = self.tld_extractor(hostname)
        registered_domain = ext.registered_domain.lower() or hostname

        if skip_network:
            # Heuristic realistic network defaults for fast/offline simulation
            is_mal = (lexical["is_suspicious_tld"] or lexical["brand_in_subdomain"] or lexical["is_ip_address"])
            all_features.update({
                "has_dns_a_record": 1,
                "has_dns_mx_record": 0 if is_mal else 1,
                "dns_ttl_value": 300 if is_mal else 3600,
                "domain_age_days": 14 if is_mal else 2400,
                "registration_duration_days": 365 if is_mal else 1825,
                "whois_available": 1,
                "tls_validity_days": 90 if is_mal else 365,
                "is_free_or_self_signed_ca": 1 if is_mal else 0,
                "tls_cert_active": lexical["has_https"],
            })
        else:
            dns_feats = self.extract_dns_features(hostname)
            whois_feats = self.extract_whois_features(registered_domain)
            tls_feats = self.extract_tls_features(hostname) if lexical["has_https"] else {
                "tls_validity_days": 0,
                "is_free_or_self_signed_ca": 0,
                "tls_cert_active": 0,
            }

            all_features.update(dns_feats)
            all_features.update(whois_feats)
            all_features.update(tls_feats)

        return all_features


if __name__ == "__main__":
    extractor = LexicalNetworkExtractor()
    sample = "https://ziraat-online-sube-giris.vip/login.php"
    feats = extractor.extract_all(sample, skip_network=True)
    print("Sample Extracted Features:")
    for k, v in feats.items():
        print(f"  {k}: {v}")
