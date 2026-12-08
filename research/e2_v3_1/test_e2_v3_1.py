"""
Pytest verification suite for E2 v3.1 (Pre-Registered Real RDAP Ablation).
Covers:
  1. PREREGISTRATION.md SHA-256 integrity
  2. Split zero registrable-domain overlap, zero SLD-family overlap, and temporal cutoff
  3. Strict no-label-age-leakage verification (signature, missing outcomes, raw RDAP recomputation)
  4. Root-domain URL normalization verification for BOTH classes
  5. Pre-registered age-distribution-balance gate check (fails if shift > 0.20 or direction flips)
  6. Exact two-sided McNemar + Holm correction never rounds p to 0.0
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
CODE_DIR = ROOT_DIR / "research" / "e2_v3_1"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3_1"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import _parse_rdap, _to_utc
from research.e2_v3_1.rdap_collector import MAX_SHARE_SHIFT_PP, compute_age_balance_report
from research.e2_v3_1.run_e2_v3_1 import (
    BLOCK_A_URL_LEXICAL,
    BLOCK_B_DOMAIN_SIMILARITY,
    BLOCK_C_RDAP_AGE,
    apply_holm_correction,
    build_feature_table,
    extract_rdap_features_from_raw,
    extract_row_features,
    mcnemar_exact_two_sided,
    verify_split_integrity,
)


def test_e2_v3_1_preregistration_hash_intact():
    prereg = CODE_DIR / "PREREGISTRATION.md"
    sha_file = CODE_DIR / "PREREGISTRATION.sha256"
    assert prereg.is_file() and sha_file.is_file()
    actual = hashlib.sha256(prereg.read_bytes()).hexdigest()
    recorded = sha_file.read_text(encoding="utf-8").splitlines()[0].split()[0]
    assert actual == recorded


def test_e2_v3_1_split_zero_domain_and_family_overlap():
    if not (RESULTS_DIR / "domains_provenance.json").is_file():
        pytest.skip("E2 v3.1 dataset artifacts not present")
    df = build_feature_table(use_full_url=False)
    info = verify_split_integrity(df)
    assert info["domain_overlap_count"] == 0
    assert info["sld_family_overlap_count"] == 0
    assert info["train_max_timestamp_utc"] < info["test_min_timestamp_utc"]
    assert set(BLOCK_A_URL_LEXICAL).isdisjoint(set(BLOCK_B_DOMAIN_SIMILARITY))
    assert set(BLOCK_A_URL_LEXICAL).isdisjoint(set(BLOCK_C_RDAP_AGE))
    assert set(BLOCK_B_DOMAIN_SIMILARITY).isdisjoint(set(BLOCK_C_RDAP_AGE))


def test_e2_v3_1_root_domain_normalization():
    """Verifies EVERY sample's primary URL is strictly normalized to https://<registrable_domain>/."""
    prov_path = RESULTS_DIR / "domains_provenance.json"
    if not prov_path.is_file():
        pytest.skip("E2 v3.1 domains_provenance.json not present")
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    assert len(prov["domains"]) >= 1200
    for item in prov["domains"]:
        expected_root = f"https://{item['registrable_domain']}/"
        assert item["url"] == expected_root, f"Non-root URL: {item['url']} != {expected_root}"
        assert "?" not in item["url"] and "#" not in item["url"]


def test_e2_v3_1_no_label_age_leakage():
    sig_rdap = inspect.signature(extract_rdap_features_from_raw)
    sig_row = inspect.signature(extract_row_features)
    assert "label" not in sig_rdap.parameters and "y" not in sig_rdap.parameters
    assert "label" not in sig_row.parameters and "y" not in sig_row.parameters

    for bad_outcome in (
        "missing_registration_date", "post_feed_reregistration", "rate_limited",
        "unsupported_tld", "timeout", "not_registered", "http_error",
    ):
        feats = extract_rdap_features_from_raw({"outcome": bad_outcome, "age_at_seen_days": None})
        assert math.isnan(feats["rdap_age_days"])
        assert math.isnan(feats["rdap_log_age_days"])
        assert feats["rdap_age_missing"] == 1.0
        assert feats["rdap_age_lt_90d"] == 0.0
        assert feats["rdap_age_lt_365d"] == 0.0
        assert feats["rdap_age_gt_3yr"] == 0.0

    if not RDAP_RAW_DIR.is_dir():
        pytest.skip("rdap_raw not present")
    raw_files = sorted(RDAP_RAW_DIR.glob("*.json"))
    assert len(raw_files) >= 1200
    checked_success = 0
    for fp in raw_files:
        rec = json.loads(fp.read_text(encoding="utf-8"))
        if rec["outcome"] == "success":
            assert rec["raw_rdap_response"] is not None
            parsed = _parse_rdap(rec["raw_rdap_response"])
            reg_dt = _to_utc(parsed.get("created"))
            feed_dt = _to_utc(rec["feed_timestamp_utc"])
            assert reg_dt is not None and feed_dt is not None
            recomputed = (feed_dt - reg_dt).total_seconds() / 86400.0
            if -2.0 <= recomputed < 0.0:
                recomputed = 0.0
            assert abs(recomputed - float(rec["age_at_seen_days"])) < 1e-2, (
                f"age_at_seen mismatch in {fp.name}: {rec['age_at_seen_days']} vs {recomputed}"
            )
            checked_success += 1
        else:
            assert rec["age_at_seen_days"] is None, f"Non-success {fp.name} has non-null age_at_seen_days"
    assert checked_success > 0


def test_e2_v3_1_age_distribution_balance_gate():
    """Fails if train/test age-by-label shift exceeds the threshold fixed in PREREGISTRATION.md (0.20)."""
    prov_path = RESULTS_DIR / "domains_provenance.json"
    if not (prov_path.is_file() and RDAP_RAW_DIR.is_dir()):
        pytest.skip("E2 v3.1 artifacts not present")
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    results_by_reg = {}
    for d in prov["domains"]:
        reg = d["registrable_domain"]
        fp = RDAP_RAW_DIR / (reg.replace("/", "_").replace(":", "_") + ".json")
        results_by_reg[reg] = json.loads(fp.read_text(encoding="utf-8"))

    report = compute_age_balance_report(prov["domains"], results_by_reg)
    gate = report["preregistered_balance_gate"]
    assert gate["max_share_shift_threshold"] == MAX_SHARE_SHIFT_PP == 0.20
    assert gate["all_gates_passed"] is True, f"Age-balance gate failed: {json.dumps(gate['checks'], indent=2)}"


def test_e2_v3_1_holm_mcnemar_never_zero():
    y_true = [1] * 100
    pred_a = [1] * 100
    pred_b = [0] * 100
    d = apply_holm_correction({"extreme": mcnemar_exact_two_sided(y_true, pred_a, pred_b)})
    assert d["extreme"]["p_value"] > 0.0
    assert d["extreme"]["p_value_holm"] > 0.0
    assert "e-" in d["extreme"]["p_value_str"]

    metrics_path = RESULTS_DIR / "metrics.json"
    if metrics_path.is_file():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        for ev in metrics["evaluations"].values():
            for mc in ev["mcnemar_exact_tests_holm"].values():
                assert mc["p_value"] > 0.0 and mc["p_value_holm"] > 0.0
                assert mc["p_value_str"] not in ("0", "0.0", "0.000000")
                assert mc["p_value_holm_str"] not in ("0", "0.0", "0.000000")
