"""
Pytest verification suite for E3 v3.3-benign Addendum.
Covers:
  1. PREREGISTRATION.md SHA-256 integrity
  2. Set L template-family zero leakage between template_dev and test (>= 200 pages, >= 40 families)
  3. Zero label-derived features in parse_dom_signals / evaluate_page_decision
  4. Marker absence on Set R HTML and marker-strip invariance on Set L HTML (real production models)
  5. Strict Ed25519 verification of all bundled sampled sealed evidence cases against pinned public key
  6. Offline re-score reproduction of EVERY persisted HTML page in Set L and Set R
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_addendum"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_addendum"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import parse_dom_signals
from research.e3_benign_addendum.rescore_offline import rescore_all_persisted_html
from research.e3_benign_addendum.set_l_generator import build_set_l_pages
from research.run_experiments_e1_to_e5 import (
    REAL_SYSTEM_SAFE_DOMAINS,
    _is_official_domain,
    evaluate_page_decision,
    load_production_models,
)
from src.forensics.evidence_locker import verify_case

_MARKER_ATTR_RE = re.compile(r'\s*data-lab-artifact\s*=\s*["\'][^"\']*["\']', re.IGNORECASE)


def test_preregistration_hash_intact():
    prereg = CODE_DIR / "PREREGISTRATION.md"
    sha_file = CODE_DIR / "PREREGISTRATION.sha256"
    assert prereg.is_file() and sha_file.is_file()
    actual = hashlib.sha256(prereg.read_bytes()).hexdigest()
    recorded = sha_file.read_text(encoding="utf-8").splitlines()[0].split()[0]
    assert actual == recorded


def test_set_l_zero_template_family_leakage_and_targets():
    pages = build_set_l_pages()
    dev = [p for p in pages if p.split == "template_dev"]
    test = [p for p in pages if p.split == "test"]
    dev_fams = {p.template_family for p in dev}
    test_fams = {p.template_family for p in test}

    assert len(dev_fams & test_fams) == 0, "Template family leaked between template_dev and test!"
    assert len(test) >= 200, f"Expected >= 200 Set L test pages, got {len(test)}"
    assert len(test_fams) >= 40, f"Expected >= 40 unseen test template families, got {len(test_fams)}"

    # Zero allowlisted safe domains in Set L
    for p in pages:
        assert not _is_official_domain(p.simulated_domain, REAL_SYSTEM_SAFE_DOMAINS), (
            f"Allowlisted domain leaked into Set L: {p.simulated_domain}"
        )
        assert '<input type="password"' in p.html


def test_no_label_derived_features():
    sig_eval = inspect.signature(evaluate_page_decision)
    sig_dom = inspect.signature(parse_dom_signals)
    for bad_param in ("label", "ground_truth", "y", "is_phish", "target"):
        assert bad_param not in sig_eval.parameters
        assert bad_param not in sig_dom.parameters


def test_marker_absence_set_r_and_invariance_set_l():
    if not ((RESULTS_DIR / "set_l_results.json").is_file() and (RESULTS_DIR / "set_r_results.json").is_file()):
        pytest.skip("Captured Set L / Set R results not present yet")

    set_r = json.loads((RESULTS_DIR / "set_r_results.json").read_text(encoding="utf-8"))
    for r in set_r:
        html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        assert "data-lab-artifact" not in html, f"Lab marker found in Set R HTML: {r['page_id']}"
        assert "served_phish_payload" not in html, f"served_phish_payload found in Set R HTML: {r['page_id']}"

    url_model, text_model = load_production_models()
    set_l = json.loads((RESULTS_DIR / "set_l_results.json").read_text(encoding="utf-8"))
    # Verify marker-strip & marker-injection invariance on Set L
    for r in set_l[:60]:
        html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        stripped = _MARKER_ATTR_RE.sub("", html)
        injected = stripped.replace("<body", '<body data-lab-artifact="phishing_payload"', 1)
        dom_s = parse_dom_signals(stripped, page_domain=r["domain"])
        dom_s.pop("served_phish_payload", None)
        dom_i = parse_dom_signals(injected, page_domain=r["domain"])
        dec_s = evaluate_page_decision(r["url"], r["domain"], dom_s, url_model, text_model, use_dom_nlp=True, use_forensics=True)
        dec_i = evaluate_page_decision(r["url"], r["domain"], dom_i, url_model, text_model, use_dom_nlp=True, use_forensics=True)
        assert dec_s == dec_i == r["chrome_decision"], f"Marker invariance broken on {r['page_id']}"


def test_sampled_sealed_evidence_cases_strict_ed25519():
    pub_path = RESULTS_DIR / "pinned_collector_public.pem"
    sample_dir = RESULTS_DIR / "sampled_sealed_cases"
    if not (pub_path.is_file() and sample_dir.is_dir()):
        pytest.skip("Sampled sealed cases not generated yet")

    pub_pem = pub_path.read_text(encoding="utf-8")
    cases = sorted(d for d in sample_dir.iterdir() if d.is_dir())
    assert len(cases) >= 10, f"Expected >= 10 sampled sealed cases, got {len(cases)}"
    for case_dir in cases:
        v = verify_case(case_dir, trusted_public_key_pem=pub_pem, strict=True)
        assert v["is_valid"] is True and v["signature_valid"] is True and v["custody_anchor_valid"] is True, (
            f"Strict Ed25519 verification failed on {case_dir.name}: {v}"
        )


def test_offline_rescore_reproduces_all_recorded_predictions():
    if not ((RESULTS_DIR / "set_l_results.json").is_file() and (RESULTS_DIR / "set_r_results.json").is_file()):
        pytest.skip("Captured Set L / Set R results not present yet")
    res = rescore_all_persisted_html()
    assert res["total_checked"] >= 350
    assert res["total_diffs"] == 0, f"Offline rescore diffs found: {res['diffs'][:5]}"
