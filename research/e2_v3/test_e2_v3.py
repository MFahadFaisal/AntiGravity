"""
Pytest verification suite for E2 v3 (Real Live RDAP Infrastructure Forensics).
Covers:
  1. Temporal / cohort split zero domain overlap & zero SLD-family overlap
  2. Strict no-label-age-leakage verification (code signature, missing-RDAP behavior,
     and raw RDAP JSON eventDate recalculation audit)
  3. Complete raw RDAP persistence & outcome accounting
  4. Exact two-sided McNemar scientific notation (never rounds p to 0.0)
"""

from __future__ import annotations

import inspect
import json
import math
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import _parse_rdap, _to_utc
from research.e2_v3.run_e2_v3 import (
    BLOCK_A_URL_LEXICAL,
    BLOCK_B_DOMAIN_SIMILARITY,
    BLOCK_C_RDAP_AGE,
    extract_rdap_features_from_raw,
    extract_row_features,
    mcnemar_exact_two_sided,
    verify_split_integrity,
    build_feature_table,
)


def test_e2_v3_split_zero_domain_and_family_overlap():
    """Verifies strict zero registrable-domain overlap, zero SLD-family overlap, and temporal cutoff."""
    if not (RESULTS_DIR / "domains_provenance.json").is_file():
        pytest.skip("E2 v3 dataset artifacts not present")
    df = build_feature_table()
    info = verify_split_integrity(df)
    assert info["domain_overlap_count"] == 0
    assert info["sld_family_overlap_count"] == 0
    assert info["train_n"] > 0 and info["test_n"] > 0
    assert info["train_max_timestamp_utc"] < info["test_min_timestamp_utc"]

    # Confirm strict disjointness of the 3 feature blocks
    assert set(BLOCK_A_URL_LEXICAL).isdisjoint(set(BLOCK_B_DOMAIN_SIMILARITY))
    assert set(BLOCK_A_URL_LEXICAL).isdisjoint(set(BLOCK_C_RDAP_AGE))
    assert set(BLOCK_B_DOMAIN_SIMILARITY).isdisjoint(set(BLOCK_C_RDAP_AGE))


def test_e2_v3_no_label_age_leakage():
    """
    Proves that:
      1. extract_rdap_features_from_raw() and extract_row_features() do not accept a class label.
      2. Missing/failed RDAP outcomes ALWAYS produce NaN age + rdap_age_missing=1.0 (never imputed from class).
      3. Every 'success' record in rdap_raw/*.json derives age_days strictly from its persisted raw RDAP JSON
         eventDate and query_utc (zero synthetic/label-assigned ages).
    """
    sig_rdap = inspect.signature(extract_rdap_features_from_raw)
    sig_row = inspect.signature(extract_row_features)
    assert "label" not in sig_rdap.parameters and "y" not in sig_rdap.parameters
    assert "label" not in sig_row.parameters and "y" not in sig_row.parameters

    # Verify missing/failed outcomes never invent an age
    for bad_outcome in ("missing_registration_date", "rate_limited", "unsupported_tld", "timeout", "not_registered", "http_error"):
        feats = extract_rdap_features_from_raw({"outcome": bad_outcome, "age_days": None})
        assert math.isnan(feats["rdap_age_days"])
        assert math.isnan(feats["rdap_log_age_days"])
        assert feats["rdap_age_missing"] == 1.0
        assert feats["rdap_age_lt_90d"] == 0.0
        assert feats["rdap_age_lt_365d"] == 0.0
        assert feats["rdap_age_gt_3yr"] == 0.0

    # Independently recompute age_days from raw_rdap_response JSON across all persisted files
    if not RDAP_RAW_DIR.is_dir():
        pytest.skip("rdap_raw directory not present")
    raw_files = sorted(RDAP_RAW_DIR.glob("*.json"))
    assert len(raw_files) > 0
    checked_success = 0
    for fp in raw_files:
        rec = json.loads(fp.read_text(encoding="utf-8"))
        if rec["outcome"] == "success":
            assert rec["raw_rdap_response"] is not None, f"Missing raw RDAP body in {fp.name}"
            parsed = _parse_rdap(rec["raw_rdap_response"])
            reg_dt = _to_utc(parsed.get("created"))
            q_dt = _to_utc(rec["query_utc"])
            assert reg_dt is not None and q_dt is not None, f"Unparseable dates in {fp.name}"
            recomputed_age = (q_dt - reg_dt).total_seconds() / 86400.0
            if recomputed_age < 0.0 and recomputed_age > -2.0:
                recomputed_age = 0.0
            assert abs(recomputed_age - float(rec["age_days"])) < 1e-2, (
                f"Age mismatch in {fp.name}: stored={rec['age_days']} vs recomputed={recomputed_age}"
            )
            checked_success += 1
        else:
            assert rec["age_days"] is None, f"Non-success record {fp.name} has non-null age_days!"
    assert checked_success > 0


def test_e2_v3_rdap_raw_completeness_and_outcome_accounting():
    """Verifies every domain in domains_provenance.json has a persisted rdap_raw file and exact outcome totals."""
    prov_path = RESULTS_DIR / "domains_provenance.json"
    summary_path = RESULTS_DIR / "rdap_summary.json"
    if not (prov_path.is_file() and summary_path.is_file()):
        pytest.skip("E2 v3 provenance/summary artifacts not present")

    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    domains = prov["domains"]
    assert len(domains) == summary["total_domains_queried"]

    # Every single domain must have a persisted raw RDAP file
    for item in domains:
        fname = item["registrable_domain"].replace("/", "_").replace(":", "_") + ".json"
        assert (RDAP_RAW_DIR / fname).is_file(), f"Missing rdap_raw/{fname}"

    assert sum(summary["outcomes_overall"].values()) == len(domains)
    for outc, cnt in summary["outcomes_overall"].items():
        by_cls = summary["outcomes_by_class"]["legitimate"].get(outc, 0) + summary["outcomes_by_class"]["phishing"].get(outc, 0)
        assert by_cls == cnt, f"Class sum mismatch for outcome {outc}"


def test_e2_v3_mcnemar_scientific_notation_never_zero():
    """Verifies exact two-sided McNemar never rounds small p-values to 0.0 and metrics.json has valid p-values."""
    # Extreme 100 vs 0 discordant pairs
    y_true = [1] * 100
    pred_a = [0] * 100
    pred_b = [1] * 100
    res = mcnemar_exact_two_sided(y_true, pred_a, pred_b)
    assert res["discordant_pairs"] == 100
    assert res["p_value"] > 0.0
    assert res["p_value_str"] != "0.0" and "e-" in res["p_value_str"]

    metrics_path = RESULTS_DIR / "metrics.json"
    if metrics_path.is_file():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        for regime_data in metrics["evaluations"].values():
            for mc in regime_data["mcnemar_exact_tests"].values():
                assert mc["p_value"] > 0.0
                assert mc["p_value_str"] not in ("0", "0.0", "0.000000")
