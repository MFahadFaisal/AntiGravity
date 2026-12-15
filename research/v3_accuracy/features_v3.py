"""
V3 Accuracy Upgrade — Pure, Label-Free Feature Engineering Module
==================================================================
Strictly isolated under research/v3_accuracy/. Never mutates ai_engine/ or any frozen bundle.

Key upgrades over E2 v3.1 tabular features:
1. Rich SLD/TLD lexical & structural statistics (entropy, vowel/consonant ratios,
   character-class transitions, longest consonant/digit runs, token stats, hex burst detection,
   separate high-abuse gTLD vs developer/tech gTLD indicators).
2. Fine-grained RDAP age_at_seen buckets (<=3d, <=7d, <=14d, <=30d, <=90d, <=365d, >3yr)
   that separate fresh phishing (median 3-4d) from newly launched legitimate sites (Show HN
   median 57-69d), using ONLY age_at_seen_days + binary rdap_age_missing (strictly fair:
   zero registry-outcome leakage!).
3. Text/string representation helper for char_wb (2-5) + token TF-IDF linear models.
"""

from __future__ import annotations

import math
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.e2_v3_1.run_e2_v3_1 import (  # noqa: E402
    BLOCK_A_URL_LEXICAL,
    BLOCK_B_DOMAIN_SIMILARITY,
    extract_row_features as extract_e2_base_features,
)

VOWELS = set("aeiou")
HEX_CHARS = set("0123456789abcdef")

CLASSIC_TLDS = {"com", "org", "net", "edu", "gov", "mil"}
TECH_STARTUP_TLDS = {"io", "dev", "app", "ai", "co", "sh", "gg", "so", "fm", "rs", "design"}
HIGH_ABUSE_GTLDS = {
    "xyz", "top", "cfd", "sbs", "shop", "click", "site", "online", "buzz",
    "icu", "vip", "live", "store", "link", "club", "info", "cc", "pw",
    "tk", "ml", "ga", "cf", "gq", "cyou", "bond", "rest", "mom", "lol",
    "pro", "vip", "work", "fun", "world", "today", "cloud", "digital",
}
SUSPICIOUS_URL_TOKENS = (
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "bank", "wallet", "auth", "support", "service", "billing", "invoice",
    "recover", "unlock", "client", "portal", "webmail", "sso", "id",
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "dhl",
    "fedex", "usps", "chase", "wellsfargo", "binance", "coinbase", "metamask",
    "steam", "roblox", "telegram", "whatsapp", "instagram", "facebook",
    "adobe", "dropbox", "icloud", "office", "outlook", "allegro", "post",
)
FREE_HOST_SUFFIXES = (
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "netlify.app",
    "vercel.app", "github.io", "gitlab.io", "herokuapp.com", "blogspot.com",
    "wordpress.com", "weebly.com", "wixsite.com", "duckdns.org", "ngrok.io",
    "trycloudflare.com", "4everland.app", "surge.sh", "glitch.me", "replit.app",
    "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "r2.dev",
    "myshopify.com", "godaddysites.com", "carrd.co", "webflow.io",
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    counts = Counter(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _max_run(s: str, predicate) -> int:
    best = cur = 0
    for ch in s:
        if predicate(ch):
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


def _char_class(ch: str) -> int:
    if ch.isdigit():
        return 1
    if ch.isalpha():
        return 2
    return 3


def extract_v3_lexical_features(url: str, host: str, registrable: str) -> Dict[str, float]:
    """Rich purely lexical & structural features (label-free, works identically on root or full URLs)."""
    reg = (registrable or "").lower().strip(".")
    h = (host or "").lower().strip(".")
    if not reg and h:
        parts = h.split(".")
        reg = ".".join(parts[-2:]) if len(parts) >= 2 else h

    reg_parts = reg.split(".")
    sld = reg_parts[0] if reg_parts else ""
    tld = reg_parts[-1] if len(reg_parts) >= 2 else ""
    full_tld = ".".join(reg_parts[1:]) if len(reg_parts) >= 2 else ""

    sld_len = max(1, len(sld))
    letters = [c for c in sld if c.isalpha()]
    n_letters = len(letters)
    n_digits = sum(1 for c in sld if c.isdigit())
    n_hyphens = sld.count("-")
    n_vowels = sum(1 for c in letters if c in VOWELS)
    n_consonants = n_letters - n_vowels

    transitions = sum(
        1 for a, b in zip(sld, sld[1:]) if _char_class(a) != _char_class(b)
    )
    tokens = [t for t in re.split(r"[-._]+", sld) if t]
    token_lens = [len(t) for t in tokens] or [0]

    has_hex_burst = 1.0 if any(
        len(t) >= 6 and all(c in HEX_CHARS for c in t) and any(c.isdigit() for c in t)
        for t in tokens
    ) else 0.0

    # Brand / phishing token matches strictly on token boundaries or >=4-char keywords inside SLD
    kw_hits = sum(1 for kw in SUSPICIOUS_URL_TOKENS if (len(kw) >= 4 and kw in sld) or kw in tokens)
    host_kw_hits = sum(1 for kw in SUSPICIOUS_URL_TOKENS if len(kw) >= 4 and kw in h)

    sub_str = h[: -len(reg)].strip(".") if h.endswith(reg) and len(h) > len(reg) else ""
    sub_depth = len([p for p in sub_str.split(".") if p]) if sub_str else 0
    sub_len = len(sub_str)
    sub_digits = sum(1 for c in sub_str if c.isdigit())

    is_free_host = 1.0 if any(h == suf or h.endswith("." + suf) for suf in FREE_HOST_SUFFIXES) else 0.0

    # Path/query signals (0 on root-domain URLs, informative on full URLs)
    parsed = urlparse(url if "://" in url else f"https://{url}")
    path = parsed.path or ""
    query = parsed.query or ""
    path_clean = path.strip("/")
    path_depth = len([p for p in path_clean.split("/") if p]) if path_clean else 0

    return {
        "v3_sld_len": float(len(sld)),
        "v3_tld_len": float(len(tld)),
        "v3_full_tld_parts": float(len(reg_parts) - 1),
        "v3_reg_len": float(len(reg)),
        "v3_sld_digit_count": float(n_digits),
        "v3_sld_digit_ratio": float(n_digits / sld_len),
        "v3_sld_hyphen_count": float(n_hyphens),
        "v3_sld_hyphen_ratio": float(n_hyphens / sld_len),
        "v3_sld_vowel_ratio": float(n_vowels / max(1, n_letters)),
        "v3_sld_consonant_ratio": float(n_consonants / max(1, n_letters)),
        "v3_sld_max_consonant_run": float(_max_run(sld, lambda c: c.isalpha() and c not in VOWELS)),
        "v3_sld_max_digit_run": float(_max_run(sld, lambda c: c.isdigit())),
        "v3_sld_char_transitions": float(transitions),
        "v3_sld_transition_ratio": float(transitions / sld_len),
        "v3_sld_entropy": float(_shannon_entropy(sld)),
        "v3_reg_entropy": float(_shannon_entropy(reg)),
        "v3_sld_unique_ratio": float(len(set(sld)) / sld_len),
        "v3_sld_token_count": float(len(tokens)),
        "v3_sld_max_token_len": float(max(token_lens)),
        "v3_sld_min_token_len": float(min(token_lens)),
        "v3_sld_has_hex_burst": has_hex_burst,
        "v3_sld_kw_hits": float(kw_hits),
        "v3_host_kw_hits": float(host_kw_hits),
        "v3_tld_is_classic": 1.0 if tld in CLASSIC_TLDS else 0.0,
        "v3_tld_is_tech": 1.0 if tld in TECH_STARTUP_TLDS else 0.0,
        "v3_tld_is_high_abuse": 1.0 if tld in HIGH_ABUSE_GTLDS else 0.0,
        "v3_tld_is_cc": 1.0 if len(tld) == 2 and tld not in TECH_STARTUP_TLDS else 0.0,
        "v3_is_punycode": 1.0 if "xn--" in reg else 0.0,
        "v3_is_free_host": is_free_host,
        "v3_sub_depth": float(sub_depth),
        "v3_sub_len": float(sub_len),
        "v3_sub_digits": float(sub_digits),
        "v3_path_len": float(len(path_clean)),
        "v3_path_depth": float(path_depth),
        "v3_query_len": float(len(query)),
        "v3_full_tld_is_multi": 1.0 if "." in full_tld else 0.0,
    }


def extract_v3_rdap_features(rdap_record: Dict[str, Any]) -> Dict[str, float]:
    """
    Strictly fair RDAP age features using ONLY age_at_seen_days + binary rdap_age_missing
    (zero outcome-type leakage from rate_limited/not_registered!).
    Fine-grained fresh buckets (<=3d, <=7d, <=14d, <=30d) separate fresh phishing (3-4d)
    from newly launched legitimate Show HN domains (57-69d).
    """
    outcome = rdap_record.get("outcome")
    raw_age = rdap_record.get("age_at_seen_days")
    if outcome == "success" and raw_age is not None:
        age = max(0.0, float(raw_age))
        return {
            "rdap_age_days": age,
            "rdap_log_age_days": math.log1p(age),
            "rdap_sqrt_age_days": math.sqrt(age),
            "rdap_age_missing": 0.0,
            "rdap_age_lt_3d": 1.0 if age <= 3.0 else 0.0,
            "rdap_age_lt_7d": 1.0 if age <= 7.0 else 0.0,
            "rdap_age_lt_14d": 1.0 if age <= 14.0 else 0.0,
            "rdap_age_lt_30d": 1.0 if age <= 30.0 else 0.0,
            "rdap_age_lt_90d": 1.0 if age < 90.0 else 0.0,
            "rdap_age_lt_365d": 1.0 if age <= 365.0 else 0.0,
            "rdap_age_gt_3yr": 1.0 if age > 1095.0 else 0.0,
        }
    return {
        "rdap_age_days": float("nan"),
        "rdap_log_age_days": float("nan"),
        "rdap_sqrt_age_days": float("nan"),
        "rdap_age_missing": 1.0,
        "rdap_age_lt_3d": 0.0,
        "rdap_age_lt_7d": 0.0,
        "rdap_age_lt_14d": 0.0,
        "rdap_age_lt_30d": 0.0,
        "rdap_age_lt_90d": 0.0,
        "rdap_age_lt_365d": 0.0,
        "rdap_age_gt_3yr": 0.0,
    }


def build_v3_row(url: str, host: str, registrable: str, rdap_record: Dict[str, Any]) -> Dict[str, float]:
    """Combined E2 base (Blocks A+B) + V3 lexical features + strictly fair fine-grained RDAP age features."""
    base = extract_e2_base_features(url, host, registrable, rdap_record)
    row = {k: float(base[k]) for k in (BLOCK_A_URL_LEXICAL + BLOCK_B_DOMAIN_SIMILARITY)}
    row.update(extract_v3_lexical_features(url, host, registrable))
    row.update(extract_v3_rdap_features(rdap_record))
    return row


def domain_text_for_ngrams(url: str, host: str, registrable: str, use_full_url: bool = False) -> str:
    """Clean string representation for character n-gram TF-IDF (root domain or full URL)."""
    reg = (registrable or host or "").lower().strip(".")
    if not use_full_url:
        # Repeat TLD token cleanly as an explicit suffix token so char_wb captures both SLD & TLD
        parts = reg.split(".")
        tld = parts[-1] if len(parts) >= 2 else ""
        return f"{reg} tld_{tld}"
    h = (host or reg).lower().strip(".")
    parsed = urlparse(url if "://" in url else f"https://{url}")
    path = (parsed.path or "").lower()[:120]
    parts = reg.split(".")
    tld = parts[-1] if len(parts) >= 2 else ""
    return f"{h}{path} tld_{tld}"


V3_RDAP_COLS: List[str] = [
    "rdap_age_days",
    "rdap_log_age_days",
    "rdap_sqrt_age_days",
    "rdap_age_missing",
    "rdap_age_lt_3d",
    "rdap_age_lt_7d",
    "rdap_age_lt_14d",
    "rdap_age_lt_30d",
    "rdap_age_lt_90d",
    "rdap_age_lt_365d",
    "rdap_age_gt_3yr",
]
