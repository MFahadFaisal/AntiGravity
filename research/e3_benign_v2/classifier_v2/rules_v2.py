"""
E3 Benign Addendum v2 — Isolated Classifier v2 (Minimal Rule Fixes Only)
========================================================================
Copies evaluate_page_decision() without touching production code or retraining
any ML model (`antigravity_url_model.pkl`, `antigravity_text_model.pkl`).

Implements ONLY the 4 pre-registered rule fixes (PREREGISTRATION.md Section 2):
  1. Brand-title mismatch (`_dom_brand_mismatch_v2`):
       Evaluates primary page title / <h1> brand claim ONLY (not generic body
       OAuth buttons), strips third-party sign-in phrases ("Sign in with Google",
       "Continue with Apple", "e-Devlet ile giris", etc.), and uses word boundaries.
  2. Domain-similarity substring matching (`check_brand_spoofing_v2`):
       Token-boundary matching on domain/URL tokens; "x.com" matches only exact
       domain/subdomain label (never inside "idefix.com" / "proxmox.com");
       ambiguous short brand "meta" never matches "metafilter.com" or generic
       subdomain "meta.discourse.org" without phishing context.
  3. Urgency heuristics (`count_coercive_urgency_v2`):
       Unicode word-boundary regex (`(?<!\\w)...(?!\\w)`) so "acil" never matches
       "facility" / "facil"; removes corporate footer word "limited" and generic
       help-text-only triggers.
  4. Free-hosting pattern (`check_free_hosting_v2`):
       Removes first-party corporate domain "render.com" from FREE_HOSTING_PATTERNS
       while retaining user-hosted app suffix "onrender.com".
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, lexical_signals, registrable_domain
from feature_extractor import (
    FEATURE_NAMES,
    FREE_HOSTING_PATTERNS,
    LEGIT_BRAND_DOMAINS,
    TARGET_BRANDS,
    check_brand_spoofing,
    check_free_hosting,
    check_punycode,
    extract_features_dict,
    extract_features_vector,
)
from research.run_experiments_e1_to_e5 import (
    COERCIVE_URGENCY_CUES,
    DOM_TITLE_BRANDS,
    REAL_SYSTEM_SAFE_DOMAINS,
    _dom_brand_mismatch,
    _is_official_domain,
)

# ---------------------------------------------------------------------------
# FIX 1: Brand-Title Mismatch — Strip third-party OAuth / SSO phrases & check title/H1 only
# ---------------------------------------------------------------------------
_THIRD_PARTY_OAUTH_PHRASE_RE = re.compile(
    r"(?:"
    r"(?:sign\s*in|log\s*in|login|continue|connect|use|authenticate|register)\s+(?:with|via|using)\s+"
    r"|(?:iniciar\s+sesi[oó]n|entrar|continuar|acceder)\s+con\s+"
    r"|(?:anmelden|weiter)\s+mit\s+"
    r"|mit\s+"
    r"|(?:se\s+connecter|continuer)\s+avec\s+"
    r")[a-z0-9\s\-]{1,28}"
    r"|"
    r"[a-z0-9\-\u00c0-\u024f]{2,24}\s+ile\s+(?:giri[sş]|oturum|devam|ba[gğ]lan)",
    re.IGNORECASE,
)

_BRAND_WORD_PATTERNS: Dict[str, re.Pattern] = {
    phrase: re.compile(rf"(?<!\w){re.escape(phrase)}(?!\w)", re.IGNORECASE)
    for phrase in DOM_TITLE_BRANDS
}


_GENERIC_TITLES = {
    "", "login", "log in", "sign in", "signin", "auth", "authentication", "sso",
    "anmelden", "giris", "giriş", "oturum ac", "oturum aç", "iniciar sesion", "iniciar sesión",
    "acceso", "entrar", "connexion", "portal", "account", "member login",
}


def _extract_primary_claim_text(page_title: str, page_text: str, html_source: str = "") -> str:
    """
    Extracts the page's primary brand claim: uses <title> directly whenever non-generic;
    only inspects primary <h1> when <title> is empty or generic ("Sign In", "Login", etc.),
    and always strips third-party federated OAuth button phrases ("Sign in with Google", etc.).
    """
    clean_title = (page_title or "").strip()
    parts = [clean_title]
    if clean_title.lower() in _GENERIC_TITLES:
        if html_source:
            h1_matches = re.findall(r"<h1\b[^>]*>(.*?)</h1>", html_source, flags=re.IGNORECASE | re.DOTALL)
            for raw_h1 in h1_matches[:1]:
                clean_h1 = re.sub(r"<[^>]+>", " ", raw_h1)
                clean_h1 = re.sub(r"\s+", " ", clean_h1).strip()
                if clean_h1:
                    parts.append(clean_h1)
        elif not clean_title:
            parts.append((page_text or "")[:80])
    combined = " ".join(parts)
    cleaned = _THIRD_PARTY_OAUTH_PHRASE_RE.sub(" ", combined)
    return cleaned.lower()


def _dom_brand_mismatch_v2(page_title: str, page_text: str, domain: str, html_source: str = "") -> bool:
    claim = _extract_primary_claim_text(page_title, page_text, html_source=html_source)
    if not claim.strip():
        return False
    for brand_phrase, officials in DOM_TITLE_BRANDS.items():
        if _BRAND_WORD_PATTERNS[brand_phrase].search(claim) and not _is_official_domain(domain, officials):
            return True
    return False


# ---------------------------------------------------------------------------
# FIX 2: Domain-Similarity Brand Spoofing — Token-boundary matching (never raw substring!)
# ---------------------------------------------------------------------------
_AMBIGUOUS_SHORT_BRANDS = {"meta", "chase", "steam", "apple", "yahoo", "x.com"}
_PHISH_CONTEXT_TOKENS = {
    "login", "signin", "verify", "verification", "secure", "security", "account", "support",
    "help", "auth", "oauth", "password", "update", "confirm", "wallet", "billing", "pay",
    "bank", "giris", "dogrula", "hesap", "guvenlik", "portal", "recovery", "suspend",
}


def check_brand_spoofing_v2(url: str, domain: str) -> int:
    """
    Token-boundary brand-spoofing detector:
      - `x.com` matches ONLY exact domain/subdomain label (never inside `idefix.com` / `proxmox.com`).
      - Short/ambiguous brands (e.g. `meta`) match ONLY when present as a discrete token in the
        registrable SLD (not inside `metafilter`) OR paired with phishing context tokens (never
        standalone Discourse subdomain `meta.discourse.org`).
      - Unambiguous longer brands (len >= 5, e.g. `paypal`, `microsoft`, `netflix`, `ziraat`)
        match on token boundaries OR prefix/suffix compounds within host/path tokens (catching
        `paypalverify.com`, `ziraatbank-giris.xyz`, etc.).
    """
    d = (domain or "").lower().strip().rstrip(".")
    if not d:
        return 0
    try:
        reg = registrable_domain(d)
    except Exception:
        reg = d
    reg_sld = reg.split(".")[0] if "." in reg else reg

    parsed = urlparse(url if "://" in (url or "") else f"https://{url or d}")
    path_and_q = f"{parsed.path or ''} {parsed.query or ''}".lower()

    host_labels = [lbl for lbl in d.split(".") if lbl]
    host_tokens = [tok for tok in re.split(r"[^a-z0-9]+", d) if tok]
    sld_tokens = [tok for tok in re.split(r"[^a-z0-9]+", reg_sld) if tok]
    path_tokens = [tok for tok in re.split(r"[^a-z0-9]+", path_and_q) if tok]
    all_tokens = set(host_tokens) | set(path_tokens)

    for brand in TARGET_BRANDS:
        authorized = LEGIT_BRAND_DOMAINS.get(brand, [])
        if any(d == auth or d.endswith("." + auth) for auth in authorized):
            continue

        # Special case: "x.com" must NEVER match as substring inside idefix.com / proxmox.com
        if brand == "x.com":
            # Only flag exact domain-like spoof label such as x-com-login.* or path token "x.com"
            if any(lbl == "x-com" for lbl in host_labels) or re.search(r"(?<!\w)x\.com(?!\w)", path_and_q):
                return 1
            continue

        if brand in _AMBIGUOUS_SHORT_BRANDS:
            # Must be a discrete token in the registrable SLD (e.g., meta-verify.com -> sld_tokens=['meta','verify']),
            # NOT inside a single non-hyphenated word like "metafilter", and NOT a benign subdomain like "meta.discourse.org"
            if brand in sld_tokens:
                return 1
            # Or subdomain token ONLY when paired with another phishing context token in host
            if brand in host_tokens and any(t in _PHISH_CONTEXT_TOKENS for t in host_tokens if t != brand):
                return 1
            continue

        # Longer, unambiguous brands (e.g., paypal, microsoft, netflix, binance, ziraat, trendyol, papara...)
        # 1. Exact token match in host or URL path
        if brand in all_tokens:
            return 1
        # 2. Prefix/suffix impersonation compound inside registrable SLD or subdomain token (e.g. paypalverify, mypaypal)
        if len(brand) >= 5 and any(tok.startswith(brand) or tok.endswith(brand) for tok in host_tokens):
            return 1

    return 0


# ---------------------------------------------------------------------------
# FIX 3: Urgency Heuristics — Unicode word boundaries + drop generic "limited" / benign help text
# ---------------------------------------------------------------------------
# Removed generic corporate word "limited" (triggers on "Ltd / Limited" in bank/company footers).
# Kept genuinely coercive urgency/threat cues, matched strictly on Unicode word boundaries.
COERCIVE_URGENCY_CUES_V2: Tuple[str, ...] = (
    "suspended", "expired", "urgent", "immediately", "unauthorized",
    "declined", "restriction", "askıya", "kısıtlandı", "acil", "yetkisiz",
    "şüpheli işlem", "verify your account", "confirm your account",
    "account locked", "temporarily locked", "will be suspended",
)

_URGENCY_PATTERNS_V2: List[Tuple[str, re.Pattern]] = [
    (kw, re.compile(rf"(?<!\w){re.escape(kw)}(?!\w)", re.IGNORECASE | re.UNICODE))
    for kw in COERCIVE_URGENCY_CUES_V2
]

# Generic benign help-link phrases to mask before urgency counting (e.g., "Forgot password / account locked?")
_BENIGN_HELP_PHRASES_RE = re.compile(
    r"(?:forgot\s+(?:your\s+)?(?:password|username|user\s*id)"
    r"|trouble\s+signing\s+in"
    r"|unlock\s+your\s+account"
    r"|if\s+your\s+account\s+is\s+locked"
    r"|reset\s+your\s+expired\s+password)",
    re.IGNORECASE,
)


def find_coercive_urgency_v2(lower_content: str) -> List[str]:
    cleaned = _BENIGN_HELP_PHRASES_RE.sub(" ", lower_content or "")
    return [kw for kw, pat in _URGENCY_PATTERNS_V2 if pat.search(cleaned)]


# ---------------------------------------------------------------------------
# FIX 4: Free-Hosting Pattern — Remove first-party "render.com", keep user-hosted "onrender.com"
# ---------------------------------------------------------------------------
FREE_HOSTING_PATTERNS_V2: Tuple[str, ...] = tuple(
    p for p in FREE_HOSTING_PATTERNS if p != "render.com"
)


def check_free_hosting_v2(domain: str) -> int:
    d = (domain or "").lower().strip()
    for provider in FREE_HOSTING_PATTERNS_V2:
        if d == provider or d.endswith("." + provider):
            return 1
    return 0


# ---------------------------------------------------------------------------
# ISOLATED CLASSIFIER V2 (with per-fix toggle flags for clean dev ablation!)
# ---------------------------------------------------------------------------
def evaluate_page_decision_v2(
    url: str,
    domain: str,
    dom: Dict[str, Any],
    url_model,
    text_model,
    html_source: str = "",
    use_dom_nlp: bool = True,
    use_forensics: bool = True,
    enable_fix1_brand_title: bool = True,
    enable_fix2_domain_sim: bool = True,
    enable_fix3_urgency: bool = True,
    enable_fix4_free_host: bool = True,
) -> Dict[str, Any]:
    """
    Isolated copy of evaluate_page_decision() applying ONLY the 4 pre-registered rule fixes.
    Production models (`url_model`, `text_model`) and all numeric thresholds are UNCHANGED.
    """
    clean_dom = (domain or "").lower().replace("www.", "")
    if _is_official_domain(clean_dom, REAL_SYSTEM_SAFE_DOMAINS):
        return {"pred": 0, "score": 0, "url_score": 0, "text_score": 0, "forensics_score": 0}

    vec = extract_features_vector(url)
    fdict = extract_features_dict(url)
    df = pd.DataFrame([vec], columns=FEATURE_NAMES)

    probs = url_model.predict_proba(df)[0]
    url_prob = float(probs[1]) if len(probs) > 1 else 0.0
    url_score = int(url_prob * 100)

    punycode = bool(check_punycode(clean_dom))
    brand_spoof = bool(
        check_brand_spoofing_v2(url, clean_dom) if enable_fix2_domain_sim else check_brand_spoofing(url, clean_dom)
    )
    free_host = bool(
        check_free_hosting_v2(clean_dom) if enable_fix4_free_host else check_free_hosting(clean_dom)
    )

    forensics_score = 0
    if use_forensics:
        try:
            host = extract_host(clean_dom)
            reg = registrable_domain(host)
            sigs = lexical_signals(host, reg)
            forensics_score = min(100, sum(s.points for s in sigs))
        except Exception:
            forensics_score = 0

    text_score = 0
    dom_phish_triggered = False
    has_pw = bool(dom.get("has_password_field"))
    if use_dom_nlp:
        title = str(dom.get("page_title", "") or "")
        text = str(dom.get("page_text", "") or "")
        content = f"{title} {text}".strip()
        lower_content = content.lower()
        has_cc = bool(dom.get("has_credit_card_field"))
        ext_form = bool(dom.get("external_form_action"))

        if enable_fix1_brand_title:
            title_brand_mismatch = _dom_brand_mismatch_v2(title, text, clean_dom, html_source=html_source)
        else:
            title_brand_mismatch = _dom_brand_mismatch(title, text, clean_dom)

        if enable_fix3_urgency:
            urgency_hits = len(find_coercive_urgency_v2(lower_content))
        else:
            urgency_hits = sum(1 for kw in COERCIVE_URGENCY_CUES if kw in lower_content)

        is_news_context = ("haber" in lower_content or "iddia" in lower_content) and not has_pw and not has_cc

        if text_model and content and not is_news_context:
            try:
                t_probs = text_model.predict_proba([content[:10000]])[0]
                t_prob = float(t_probs[1]) if len(t_probs) > 1 else 0.0
                if t_prob >= 0.80:
                    text_score = int(t_prob * 100)
            except Exception:
                pass

        if (has_pw or has_cc) and (
            title_brand_mismatch
            or ext_form
            or free_host
            or brand_spoof
            or urgency_hits >= 2
            or (has_cc and urgency_hits >= 1)
        ):
            dom_phish_triggered = True
            text_score = max(text_score, 90)

    hard_url_threat = (
        punycode
        or brand_spoof
        or (fdict["suspicious_tld"] == 1 and url_prob >= 0.45)
        or (free_host and url_prob >= 0.60)
        or (use_forensics and forensics_score >= 55)
    )

    if use_dom_nlp:
        is_phish = (
            hard_url_threat
            or dom_phish_triggered
            or text_score >= 85
            or (url_prob >= 0.96 and not has_pw)
        )
    else:
        is_phish = hard_url_threat or (url_prob >= 0.70)

    final_score = max(forensics_score, text_score)
    if is_phish:
        final_score = max(final_score, url_score, 95 if (punycode or brand_spoof or dom_phish_triggered) else url_score)
    else:
        final_score = min(final_score, 45)

    return {
        "pred": 1 if is_phish else 0,
        "score": min(100, final_score),
        "url_score": url_score,
        "text_score": text_score,
        "forensics_score": forensics_score,
    }


def diagnose_v2_triggers(
    url: str,
    domain: str,
    dom: Dict[str, Any],
    url_model,
    text_model,
    decision: Dict[str, Any],
    html_source: str = "",
) -> Dict[str, Any]:
    """Diagnostic root-cause trace for classifier_v2 false positives."""
    clean_dom = (domain or "").lower().replace("www.", "")
    if _is_official_domain(clean_dom, REAL_SYSTEM_SAFE_DOMAINS):
        return {"allowlisted_safe_domain": True, "categories": [], "triggers": []}

    fdict = extract_features_dict(url)
    vec = extract_features_vector(url)
    probs = url_model.predict_proba(pd.DataFrame([vec], columns=FEATURE_NAMES))[0]
    url_prob = float(probs[1]) if len(probs) > 1 else 0.0

    punycode = bool(check_punycode(clean_dom))
    brand_spoof = bool(check_brand_spoofing_v2(url, clean_dom))
    free_host = bool(check_free_hosting_v2(clean_dom))
    suspicious_tld = bool(fdict["suspicious_tld"] == 1)

    forensics_score = 0
    forensics_msgs: List[str] = []
    try:
        host = extract_host(clean_dom)
        reg = registrable_domain(host)
        sigs = lexical_signals(host, reg)
        forensics_score = min(100, sum(s.points for s in sigs))
        forensics_msgs = [f"{s.text} (+{s.points})" for s in sigs]
    except Exception:
        pass

    title = str(dom.get("page_title", "") or "")
    text = str(dom.get("page_text", "") or "")
    content = f"{title} {text}".strip()
    lower_content = content.lower()
    has_pw = bool(dom.get("has_password_field"))
    has_cc = bool(dom.get("has_credit_card_field"))
    ext_form = bool(dom.get("external_form_action"))
    title_brand_mismatch = _dom_brand_mismatch_v2(title, text, clean_dom, html_source=html_source)
    urgency_hits = find_coercive_urgency_v2(lower_content)
    is_news_context = ("haber" in lower_content or "iddia" in lower_content) and not has_pw and not has_cc

    text_prob = 0.0
    if text_model and content and not is_news_context:
        try:
            tp = text_model.predict_proba([content[:10000]])[0]
            text_prob = float(tp[1]) if len(tp) > 1 else 0.0
        except Exception:
            pass

    triggers: List[str] = []
    categories: List[str] = []
    if punycode:
        triggers.append("hard_url:punycode")
        categories.append("forensics_rule")
    if brand_spoof:
        triggers.append("hard_url:brand_spoofing_v2")
        categories.append("domain_similarity")
    if suspicious_tld and url_prob >= 0.45:
        triggers.append(f"hard_url:suspicious_tld+url_prob={url_prob:.3f}")
        categories.append("forensics_rule")
    if free_host and url_prob >= 0.60:
        triggers.append(f"hard_url:free_host_v2+url_prob={url_prob:.3f}")
        categories.append("forensics_rule")
    if forensics_score >= 55:
        triggers.append(f"hard_url:domain_intel_forensics_score={forensics_score}")
        categories.append("domain_similarity" if any("benziyor" in m.lower() or "marka" in m.lower() for m in forensics_msgs) else "forensics_rule")
    if has_pw or has_cc:
        if title_brand_mismatch:
            triggers.append("dom_rule:brand_title_mismatch_v2")
            categories.append("brand_title_mismatch")
        if ext_form:
            triggers.append("dom_rule:external_form_action_with_credential_form")
            categories.append("form_action")
        if free_host:
            triggers.append("dom_rule:free_host_v2_with_credential_form")
            categories.append("forensics_rule")
        if brand_spoof:
            triggers.append("dom_rule:brand_spoof_v2_with_credential_form")
            categories.append("domain_similarity")
        if len(urgency_hits) >= 2:
            triggers.append(f"dom_rule:urgency_v2_hits={urgency_hits}")
            categories.append("urgency_heuristic")
        if has_cc and len(urgency_hits) >= 1:
            triggers.append(f"dom_rule:credit_card+urgency_v2={urgency_hits}")
            categories.append("urgency_heuristic")
    if text_prob >= 0.85:
        triggers.append(f"text_model:prob={text_prob:.3f}>=0.85")
        categories.append("text_model")
    if url_prob >= 0.96 and not has_pw:
        triggers.append(f"url_model:prob={url_prob:.3f}>=0.96_no_pw")
        categories.append("other")
    if decision.get("pred") == 1 and not categories:
        categories.append("other")

    return {
        "allowlisted_safe_domain": False,
        "url_prob": round(url_prob, 4),
        "text_prob": round(text_prob, 4),
        "forensics_score": forensics_score,
        "external_form_action": ext_form,
        "has_password_field": has_pw,
        "has_credit_card_field": has_cc,
        "title_brand_mismatch": title_brand_mismatch,
        "brand_spoof": brand_spoof,
        "free_host": free_host,
        "urgency_hits": urgency_hits,
        "triggers": triggers,
        "categories": sorted(set(categories)),
    }
