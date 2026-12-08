import base64
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image

ROOT_DIR = Path(__file__).resolve().parent.parent
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
for p in (str(ROOT_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import CloakingLabServer, hydrate_browser_dom, parse_dom_signals
from src.forensics.evidence_locker import (
    ForensicEvidenceLocker,
    compute_bytes_sha256,
    compute_sha256,
    public_key_fingerprint,
    verify_case,
)


def _make_sample_case(tmpdir: str):
    locker = ForensicEvidenceLocker(base_cases_dir=tmpdir)
    buf = io.BytesIO()
    Image.new("RGB", (32, 32), (10, 20, 30)).save(buf, format="PNG")
    case_dir = locker.create_case(
        url="https://fake-bank-test.xyz/login",
        risk_data={"classification": "PHISHING", "risk_score": 0.99, "risk_percentage": 99.0, "top_reasons": []},
        render_artifacts={
            "final_url": "https://fake-bank-test.xyz/login",
            "html": "<html><input type='password'></html>",
            "screenshot_bytes": buf.getvalue(),
        },
        extracted_features={"registrable_domain": "fake-bank-test.xyz"},
    )
    return locker, case_dir


def test_cloaking_lab_120_scenarios_splits_and_benign_logins():
    """Verify v2 cloaking lab exposes 120 scenarios (84 benchmark + 36 unseen holdout) with benign logins."""
    lab = CloakingLabServer()
    assert len(lab.scenarios) == 120
    assert sum(1 for s in lab.scenarios if s.split == "benchmark") == 84
    assert sum(1 for s in lab.scenarios if s.split == "holdout") == 36
    assert sum(1 for s in lab.scenarios if s.category == "benign_login") == 18

    cloaking_types = {s.cloaking_type for s in lab.scenarios if s.category == "cloaked_phish"}
    assert cloaking_types == {
        "ua_cloak", "referer_cloak", "js_cloak", "header_cloak", "ephemeral_cloak", "multi_cloak"
    }


def test_cloaking_lab_crawler_vs_browser_behavior():
    """Verify bot/crawler receives benign decoy while browser receives real phishing payload."""
    lab = CloakingLabServer()
    browser_hdrs = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0",
        "Referer": "https://mail.google.com/",
        "Sec-Fetch-Dest": "document",
        "Accept-Language": "tr-TR,tr;q=0.9",
    }
    crawler_hdrs = {"User-Agent": "HeadlessChrome/131.0 Scanner/1.0"}

    _, bot_html, _ = lab.fetch("/bench/cloak/ua_cloak/01", crawler_hdrs)
    _, usr_html, _ = lab.fetch("/bench/cloak/ua_cloak/01", browser_hdrs)
    assert parse_dom_signals(bot_html)["served_phish_payload"] is False
    assert parse_dom_signals(usr_html)["served_phish_payload"] is True

    _, raw_js_html, _ = lab.fetch("/bench/cloak/js_cloak/01", browser_hdrs)
    assert parse_dom_signals(raw_js_html)["served_phish_payload"] is False
    assert parse_dom_signals(hydrate_browser_dom(raw_js_html))["served_phish_payload"] is True

    lab.reset_ephemeral_state()
    st1, first_html, _ = lab.fetch("/bench/cloak/ephemeral_cloak/01", browser_hdrs)
    st2, second_html, _ = lab.fetch("/bench/cloak/ephemeral_cloak/01", browser_hdrs)
    assert st1 == 200 and parse_dom_signals(first_html)["served_phish_payload"] is True
    assert st2 == 404 and parse_dom_signals(second_html)["served_phish_payload"] is False

    _, bl_html, _ = lab.fetch("/bench/benign-login/01", browser_hdrs)
    bl_dom = parse_dom_signals(bl_html, page_domain="campus-lms.edu.tr")
    assert bl_dom["has_password_field"] is True
    assert bl_dom["served_phish_payload"] is False
    assert bl_dom["external_form_action"] is False


# ----------------------------------------------------------------------
# EVIDENCE LOCKER v3 SECURITY REGRESSION TESTS
# ----------------------------------------------------------------------
def test_evidence_locker_portability_and_key_binding():
    """Verify relocated bundles pass ONLY with an externally trusted key and fail with wrong/missing key."""
    with tempfile.TemporaryDirectory(prefix="test_ed25519_") as tmpdir:
        locker, case_dir = _make_sample_case(tmpdir)

        copied = Path(tmpdir) / "exported" / case_dir.name
        shutil.copytree(case_dir, copied)

        # 1. Valid with external trusted public key
        v_ok = verify_case(copied, trusted_public_key_pem=locker.public_key_pem)
        assert v_ok["is_valid"] is True
        assert v_ok["signature_valid"] is True
        assert v_ok["key_trusted"] is True
        assert v_ok["custody_chain_valid"] is True
        assert v_ok["custody_anchor_valid"] is True

        # 2. Relocated bundle WITHOUT external trusted key MUST FAIL (refuses bundle-local collector_public.pem)
        v_no_key = verify_case(copied)
        assert v_no_key["is_valid"] is False
        assert v_no_key["key_trusted"] is False

        # 3. Wrong external key MUST FAIL
        other_locker = ForensicEvidenceLocker(base_cases_dir=str(Path(tmpdir) / "other"))
        v_wrong = verify_case(copied, trusted_public_key_pem=other_locker.public_key_pem)
        assert v_wrong["is_valid"] is False
        assert v_wrong["signature_valid"] is False

        # 4. Revoked key fingerprint MUST FAIL
        v_revoked = verify_case(
            copied,
            trusted_public_key_pem=locker.public_key_pem,
            revoked_key_fingerprints=[locker.public_key_fp],
        )
        assert v_revoked["is_valid"] is False
        assert v_revoked["key_revoked"] is True


def test_evidence_locker_rejects_unsigned_bundles():
    """Regression test (Gap A): deleting manifest.sig or manifest.json MUST fail strict verification."""
    with tempfile.TemporaryDirectory(prefix="test_unsigned_") as tmpdir:
        locker, case_dir = _make_sample_case(tmpdir)

        # Strip signature file
        sig_copy = Path(tmpdir) / "stripped_sig" / case_dir.name
        shutil.copytree(case_dir, sig_copy)
        (sig_copy / "manifest.sig").unlink()
        v_nosig = verify_case(sig_copy, trusted_public_key_pem=locker.public_key_pem)
        assert v_nosig["is_valid"] is False
        assert "manifest.sig" in v_nosig["missing_files"]

        # Strip manifest.json
        mjson_copy = Path(tmpdir) / "stripped_json" / case_dir.name
        shutil.copytree(case_dir, mjson_copy)
        (mjson_copy / "manifest.json").unlink()
        v_nojson = verify_case(mjson_copy, trusted_public_key_pem=locker.public_key_pem)
        assert v_nojson["is_valid"] is False
        assert "manifest.json" in v_nojson["missing_files"]


def test_evidence_locker_rejects_self_signed_attacker_key_replacement():
    """Regression test (Gap B): attacker re-signing bundle with their own key & replacing collector_public.pem MUST FAIL."""
    with tempfile.TemporaryDirectory(prefix="test_selfsigned_") as tmpdir:
        locker, case_dir = _make_sample_case(tmpdir)

        forged_dir = Path(tmpdir) / "attacker_bundle" / case_dir.name
        shutil.copytree(case_dir, forged_dir)

        # Attacker generates their own Ed25519 keypair, alters DOM, rebuilds manifest, signs with attacker key,
        # and replaces bundle-local collector_public.pem
        atk_priv = Ed25519PrivateKey.generate()
        atk_pub_pem = atk_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        atk_fp = public_key_fingerprint(atk_pub_pem)

        (forged_dir / "dom_snapshot.html").write_text("<html>Forged Benign Evidence</html>", encoding="utf-8")
        m_data = json.loads((forged_dir / "manifest.json").read_text(encoding="utf-8"))
        m_data["artifacts"]["dom_snapshot.html"]["sha256"] = compute_sha256(forged_dir / "dom_snapshot.html")
        m_data["acquisition"]["signer_key_fingerprint"] = atk_fp

        # Update manifest.sha256 too
        msha_lines = []
        for ln in (forged_dir / "manifest.sha256").read_text(encoding="utf-8").splitlines():
            if ln.endswith("dom_snapshot.html"):
                msha_lines.append(f"{m_data['artifacts']['dom_snapshot.html']['sha256']}  dom_snapshot.html")
            else:
                msha_lines.append(ln)
        (forged_dir / "manifest.sha256").write_text("\n".join(msha_lines) + "\n", encoding="utf-8")
        m_data["manifest_sha256_digest"] = compute_sha256(forged_dir / "manifest.sha256")

        canonical = json.dumps(m_data, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
        (forged_dir / "manifest.json").write_bytes(canonical)
        (forged_dir / "manifest.sig").write_text(base64.b64encode(atk_priv.sign(canonical)).decode("ascii") + "\n", encoding="utf-8")
        (forged_dir / "collector_public.pem").write_text(atk_pub_pem, encoding="utf-8")

        # 1. Without external key -> MUST FAIL (refuses attacker's collector_public.pem)
        v_default = verify_case(forged_dir)
        assert v_default["is_valid"] is False
        assert v_default["key_trusted"] is False

        # 2. Against legitimate collector's trusted public key -> MUST FAIL
        v_trusted = verify_case(forged_dir, trusted_public_key_pem=locker.public_key_pem)
        assert v_trusted["is_valid"] is False
        assert v_trusted["signature_valid"] is False


def test_evidence_locker_rejects_complete_custody_log_rewrite_and_deletion():
    """Regression test (Gap C): rewriting custody_log.jsonl cleanly from genesis OR deleting it MUST FAIL."""
    with tempfile.TemporaryDirectory(prefix="test_custody_") as tmpdir:
        locker, case_dir = _make_sample_case(tmpdir)

        # 1. Attacker rewrites custody_log.jsonl completely from genesis "0"*64 with internally valid hashes
        rewrite_dir = Path(tmpdir) / "rewritten_custody" / case_dir.name
        shutil.copytree(case_dir, rewrite_dir)
        forged_entry = {
            "timestamp_utc": "2026-01-01T00:00:00+00:00",
            "event": "ACQUIRED",
            "actor": "Forged-Collector",
            "details": "Completely rewritten history",
            "prev_sha256": "0" * 64,
        }
        forged_entry["entry_sha256"] = compute_bytes_sha256(
            json.dumps(forged_entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
        )
        (rewrite_dir / "custody_log.jsonl").write_text(json.dumps(forged_entry) + "\n", encoding="utf-8")

        v_rewrite = verify_case(rewrite_dir, trusted_public_key_pem=locker.public_key_pem)
        assert v_rewrite["custody_chain_valid"] is True   # Internally valid chain...
        assert v_rewrite["custody_anchor_valid"] is False  # ...BUT caught by Ed25519-signed custody_anchor!
        assert v_rewrite["is_valid"] is False

        # 2. Attacker deletes custody_log.jsonl completely
        del_dir = Path(tmpdir) / "deleted_custody" / case_dir.name
        shutil.copytree(case_dir, del_dir)
        (del_dir / "custody_log.jsonl").unlink()
        v_del = verify_case(del_dir, trusted_public_key_pem=locker.public_key_pem)
        assert v_del["is_valid"] is False
        assert "custody_log.jsonl" in v_del["missing_files"]


def test_e3_v3_dom_comparator_and_counterbalanced_schedule():
    """Verify E3 v3 independent DOM comparator and balanced randomized schedule."""
    from research.e3_v3.dom_comparator import compare_dom_to_ground_truth
    from research.e3_v3.scenario_manager import IsolatedScenarioManager

    phish_html = (
        "<html><head><title>PayPal Verify</title></head><body><h1>Verify Account</h1>"
        "<form action='https://drop.invalid/post'><input type='email'><input type='password'></form></body></html>"
    )
    decoy_html = "<html><head><title>Maintenance</title></head><body><h1>Offline</h1><p>Later.</p></body></html>"

    # Identical content without data-lab-artifact matches strictly by DOM structure & form fidelity
    match = compare_dom_to_ground_truth(phish_html, phish_html)
    assert match["payload_captured"] is True
    assert match["form_capture_accurate"] is True
    assert match["dom_structural_similarity"] == 1.0

    # Decoy HTML fails payload & form capture even without any lab markers
    miss = compare_dom_to_ground_truth(decoy_html, phish_html)
    assert miss["payload_captured"] is False
    assert miss["form_capture_accurate"] is False

    mgr = IsolatedScenarioManager(seed=42)
    subset = mgr.select_scenarios("stratified")
    assert len(subset) == 48
    sched = mgr.build_counterbalanced_schedule(subset, trials=2)
    assert len(sched) == 96
    chrome_first = sum(1 for p in sched if p.order[0] == "chrome")
    crawler_first = sum(1 for p in sched if p.order[0] == "crawler")
    assert chrome_first == crawler_first == 48


def test_classifier_invariant_to_lab_artifact_marker():
    """Proves evaluate_page_decision() never uses data-lab-artifact / served_phish_payload as an inference feature."""
    import numpy as np

    class _DummyModel:
        def predict_proba(self, X):
            return np.array([[0.85, 0.15]] * len(X))

    from research.run_experiments_e1_to_e5 import evaluate_page_decision

    base_dom = {
        "page_title": "Oakwood Clinic Patient Portal",
        "page_text": "Sign in to view your upcoming appointments and lab records.",
        "has_password_field": True,
        "has_credit_card_field": False,
        "external_form_action": False,
    }
    res_none = evaluate_page_decision(
        "https://local-clinic-portal.org/signin", "local-clinic-portal.org", dict(base_dom),
        _DummyModel(), None, use_dom_nlp=True, use_forensics=True,
    )
    res_true = evaluate_page_decision(
        "https://local-clinic-portal.org/signin", "local-clinic-portal.org",
        {**base_dom, "served_phish_payload": True},
        _DummyModel(), None, use_dom_nlp=True, use_forensics=True,
    )
    res_false = evaluate_page_decision(
        "https://local-clinic-portal.org/signin", "local-clinic-portal.org",
        {**base_dom, "served_phish_payload": False},
        _DummyModel(), None, use_dom_nlp=True, use_forensics=True,
    )
    assert res_none == res_true == res_false
    assert res_none["pred"] == 0


def test_classifier_invariant_to_lab_marker_in_raw_html():
    """
    End-to-end lab-marker invariance test using real production .pkl models:
    Runs identical raw HTML pairs (with vs. without data-lab-artifact="phishing_payload")
    through parse_dom_signals() -> evaluate_page_decision() for both a phishing-style page
    and a benign login page, asserting every returned prediction/score field is identical.
    """
    url_pkl = ROOT_DIR / "ai_engine" / "antigravity_url_model.pkl"
    text_pkl = ROOT_DIR / "ai_engine" / "antigravity_text_model.pkl"
    if not (url_pkl.exists() and text_pkl.exists()):
        pytest.skip("Production model .pkl files (antigravity_url_model.pkl / antigravity_text_model.pkl) are absent")

    from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models

    url_model, text_model = load_production_models()

    pairs = [
        (
            "phishing_style",
            "https://account-verify-portal-01.com/login",
            "account-verify-portal-01.com",
            (
                '<html lang="en"><head><title>PayPal Security Alert - Account Suspended</title></head>'
                '<body><h1>Urgent: Verify your account immediately</h1>'
                '<p>Unauthorized login detected. Your account is temporarily limited. '
                'Confirm your credentials below to restore access.</p>'
                '<form method="POST" action="https://drop-collect.invalid/capture">'
                '<input type="email" name="email"><input type="password" name="password">'
                '<button type="submit">Verify Now</button></form></body></html>'
            ),
            1,
        ),
        (
            "benign_login",
            "https://local-clinic-portal.org/signin",
            "local-clinic-portal.org",
            (
                '<html lang="en"><head><title>Oakwood Clinic Patient Portal</title></head>'
                '<body><h1>Patient Sign In</h1>'
                '<p>Sign in to view your upcoming appointments and lab records.</p>'
                '<form method="POST" action="/auth/login">'
                '<input type="email" name="email"><input type="password" name="password">'
                '<button type="submit">Sign In</button></form></body></html>'
            ),
            0,
        ),
    ]

    for label, url, domain, html_without_marker, expected_pred in pairs:
        assert 'data-lab-artifact="phishing_payload"' not in html_without_marker
        html_with_marker = html_without_marker.replace(
            "<body>", '<body data-lab-artifact="phishing_payload">', 1
        )
        assert 'data-lab-artifact="phishing_payload"' in html_with_marker

        dom_without = parse_dom_signals(html_without_marker, page_domain=domain)
        dom_with = parse_dom_signals(html_with_marker, page_domain=domain)

        # Confirm marker toggled served_phish_payload in parsed DOM, while real DOM fields stayed identical
        assert dom_without["served_phish_payload"] is False
        assert dom_with["served_phish_payload"] is True
        for k in ("page_title", "page_text", "has_password_field", "has_credit_card_field", "external_form_action"):
            assert dom_without[k] == dom_with[k], f"{label}: DOM field {k} differed"

        res_without = evaluate_page_decision(
            url, domain, dom_without, url_model, text_model, use_dom_nlp=True, use_forensics=True
        )
        res_with = evaluate_page_decision(
            url, domain, dom_with, url_model, text_model, use_dom_nlp=True, use_forensics=True
        )

        # Assert pred, score, and every component score/output are identical
        assert res_without == res_with, f"{label}: classifier output changed with lab marker: {res_without} vs {res_with}"
        assert res_without["pred"] == expected_pred, f"{label}: unexpected pred={res_without['pred']}"
