"""
Pytest verification suite for E3 Benign Addendum v2.
Covers:
  1. Unit tests for all 4 rule fixes (exact regression cases: idefix.com, proxmox.com,
     metafilter.com, meta.discourse.org, "Sign in with Google", "e-Devlet ile giris",
     "facility" vs "acil", "Limited", dashboard.render.com vs evil.onrender.com, plus
     true-positive phishing preservation!)
  2. PREREGISTRATION.md & candidates_locked.json SHA-256 lock integrity (no candidate-list
     changes after capture; every captured candidate came strictly from candidates_locked.json)
  3. Zero domain overlap between Set R-v2 and prior Set R1 + Set L (and <= 20% per sector)
  4. Strict Ed25519 verification of all bundled sampled sealed evidence cases
  5. Offline re-score reproduction of EVERY persisted Set R-v2 HTML page (v1 and v2)
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_v2"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_v2"
PRIOR_V1_RESULTS = ROOT_DIR / "research" / "results" / "e3_benign_addendum"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain
from research.e3_benign_v2.classifier_v2.rules_v2 import (
    _dom_brand_mismatch_v2,
    check_brand_spoofing_v2,
    check_free_hosting_v2,
    find_coercive_urgency_v2,
)
from research.e3_benign_v2.rescore_offline_v2 import rescore_all_heldout_v2
from src.forensics.evidence_locker import verify_case


def test_fix1_brand_title_mismatch_oauth_and_phishing():
    # Benign pages with third-party OAuth buttons in body must NOT fire
    assert _dom_brand_mismatch_v2("Log in to Wise", "Sign in with Google or Apple ID to continue", "wise.com") is False
    assert _dom_brand_mismatch_v2("Ege Universitesi Kimlik", "e-Devlet ile giris yapin", "kimlik.ege.edu.tr") is False
    assert _dom_brand_mismatch_v2("Sign In — Sign in with Google", "Continue with Microsoft", "example-saas.org") is False
    # Official PayPal page with secondary H1 mentioning Google must NOT fire
    assert _dom_brand_mismatch_v2("Log in to your PayPal account", "Sign in", "paypal.com", html_source="<html><head><title>Log in to your PayPal account</title></head><body><h1>Protected by Google</h1></body></html>") is False
    # True phishing brand claim in <title> or generic-title <h1> MUST still fire
    assert _dom_brand_mismatch_v2("PayPal Security Verification", "Confirm credentials", "secure-verify-99.xyz") is True
    assert _dom_brand_mismatch_v2("Login", "Confirm credentials", "fake-portal-01.com", html_source="<html><head><title>Login</title></head><body><h1>Microsoft Office 365 Account Sign In</h1></body></html>") is True
    assert _dom_brand_mismatch_v2("Ziraat Bankasi Internet Subesi", "Giris", "ziraat-dogrula-01.xyz") is True


def test_fix2_domain_similarity_token_boundaries():
    # Exact Set R1 substring FP regressions must NOT fire
    assert check_brand_spoofing_v2("https://www.idefix.com/login", "www.idefix.com") == 0
    assert check_brand_spoofing_v2("https://forum.proxmox.com/login/", "forum.proxmox.com") == 0
    assert check_brand_spoofing_v2("https://login.metafilter.com/", "login.metafilter.com") == 0
    assert check_brand_spoofing_v2("https://meta.discourse.org/login", "meta.discourse.org") == 0
    # True brand-spoofing phishing URLs MUST still fire
    assert check_brand_spoofing_v2("https://paypal-verify-account.com/login", "paypal-verify-account.com") == 1
    assert check_brand_spoofing_v2("https://meta-verify-support.com/login", "meta-verify-support.com") == 1
    assert check_brand_spoofing_v2("https://meta.verify-account.xyz/login", "meta.verify-account.xyz") == 1
    assert check_brand_spoofing_v2("https://ziraatbank-giris.xyz/auth", "ziraatbank-giris.xyz") == 1
    assert check_brand_spoofing_v2("https://evil.org/include/adobe/login.html", "evil.org") == 1
    assert check_brand_spoofing_v2("https://x-com.verify-login.xyz/", "x-com.verify-login.xyz") == 1


def test_fix3_urgency_word_boundaries_and_help_text():
    # "acil" must NOT match inside "facility" or "facil", and corporate "Limited" must NOT trigger
    hits_voip = find_coercive_urgency_v2("voip.ms limited facility management login portal")
    assert "acil" not in hits_voip
    assert "limited" not in hits_voip
    assert len(hits_voip) == 0
    # Benign password help text must NOT count as coercive urgency
    hits_help = find_coercive_urgency_v2("forgot your password? trouble signing in? if your account is locked contact support.")
    assert len(hits_help) < 2
    # Genuine phishing coercive urgency MUST still fire (>= 2 hits)
    hits_phish = find_coercive_urgency_v2("urgent: unauthorized login detected! your account is suspended, verify your account immediately.")
    assert len(hits_phish) >= 2
    hits_tr = find_coercive_urgency_v2("acil uyari: yetkisiz islem tespit edildi, hesabiniz askiya alindi")
    assert "acil" in hits_tr and "yetkisiz" in hits_tr


def test_fix4_free_hosting_first_party_vs_user_apps():
    # First-party Render dashboard must NOT be flagged as free hosting
    assert check_free_hosting_v2("dashboard.render.com") == 0
    assert check_free_hosting_v2("render.com") == 0
    # User-hosted apps on onrender.com and other free platforms MUST still be flagged
    assert check_free_hosting_v2("paypal-phish-app.onrender.com") == 1
    assert check_free_hosting_v2("fake-login.pages.dev") == 1
    assert check_free_hosting_v2("fake-login.vercel.app") == 1
    assert check_free_hosting_v2("fake-login.web.app") == 1


def test_preregistration_and_candidates_lock_unchanged():
    sha_lines = (CODE_DIR / "PREREGISTRATION.sha256").read_text(encoding="utf-8").splitlines()
    expected = {ln.split("  ", 1)[1].strip(): ln.split("  ", 1)[0].strip() for ln in sha_lines if "  " in ln}
    assert hashlib.sha256((CODE_DIR / "PREREGISTRATION.md").read_bytes()).hexdigest() == expected["research/e3_benign_v2/PREREGISTRATION.md"]
    assert hashlib.sha256((CODE_DIR / "candidates_locked.json").read_bytes()).hexdigest() == expected["research/e3_benign_v2/candidates_locked.json"]

    cands_doc = json.loads((CODE_DIR / "candidates_locked.json").read_text(encoding="utf-8"))
    assert len(cands_doc["sector_shares"]) >= 10
    assert cands_doc["max_sector_share"] <= 0.20

    # Verify every captured held-out page came strictly from candidates_locked.json (no post-hoc additions!)
    res_path = RESULTS_DIR / "set_r_v2_results.json"
    if res_path.is_file():
        locked_ids = {c["candidate_id"] for c in cands_doc["candidates"]}
        recs = json.loads(res_path.read_text(encoding="utf-8"))
        for r in recs:
            assert r["candidate_id"] in locked_ids, f"Unregistered candidate found: {r['candidate_id']}"


def test_zero_overlap_with_set_r1_and_set_l():
    cands_doc = json.loads((CODE_DIR / "candidates_locked.json").read_text(encoding="utf-8"))
    assert cands_doc["overlap_with_set_r1_or_set_l"] == 0
    v2_regs = {c["registrable_domain"] for c in cands_doc["candidates"]}

    prior = set()
    for fname in ("set_r_results.json", "set_r_exclusions.json", "set_l_results.json"):
        fp = PRIOR_V1_RESULTS / fname
        if fp.is_file():
            for rec in json.loads(fp.read_text(encoding="utf-8")):
                for k in ("registrable_domain", "domain"):
                    if rec.get(k):
                        try:
                            prior.add(registrable_domain(extract_host(rec[k])))
                        except Exception:
                            prior.add(str(rec[k]).lower())
    if prior:
        assert len(v2_regs & prior) == 0, f"Overlap with prior Set R1/L: {sorted(v2_regs & prior)[:10]}"


def test_sampled_sealed_cases_and_offline_rescore():
    pub_path = RESULTS_DIR / "pinned_collector_public.pem"
    sample_dir = RESULTS_DIR / "sampled_sealed_cases"
    if not (pub_path.is_file() and sample_dir.is_dir() and (RESULTS_DIR / "set_r_v2_results.json").is_file()):
        pytest.skip("Held-out Set R-v2 results/samples not present yet")

    pub_pem = pub_path.read_text(encoding="utf-8")
    cases = sorted(d for d in sample_dir.iterdir() if d.is_dir())
    assert len(cases) >= 10
    for cdir in cases:
        v = verify_case(cdir, trusted_public_key_pem=pub_pem, strict=True)
        assert v["is_valid"] is True and v["signature_valid"] is True and v["custody_anchor_valid"] is True

    res = rescore_all_heldout_v2()
    assert res["n_checked"] > 0
    assert res["v1_diffs_count"] == 0 and res["v2_diffs_count"] == 0
