#!/usr/bin/env python3
"""
E2 v3 — PARTS 3, 4, 5: Temporal Cohort Split, 4-Model RDAP Ablation & Statistics
=================================================================================
Reads ONLY immutable acquisition outputs:
  - research/results/e2_v3/domains_provenance.json
  - research/results/e2_v3/rdap_raw/<domain>.json
  - research/results/e2_v3/rdap_summary.json

Pre-registered protocol (fixed BEFORE running):
  - PRIMARY evaluation: `all_rows_missing_as_state`
      Missing RDAP registration age is kept as an explicit model input state
      (`rdap_age_missing=1`, continuous age fields imputed via train-only
      SimpleImputer(strategy="median") inside sklearn Pipeline).
  - SECONDARY evaluation: `complete_case_rdap_observed_only`
      Excludes rows without an observed RDAP registration date.
  - Temporal / cohort split (NOT random):
      Train: feed_timestamp_utc < 2026-09-01T00:00:00+00:00
      Test:  feed_timestamp_utc >= 2026-09-01T00:00:00+00:00
      Zero registrable_domain overlap AND zero SLD-family overlap enforced.
  - Four strictly separate models (same RandomForestClassifier family, same
    12-config hyperparameter grid, fixed seed=42, tuned on Train ONLY via
    cohort-grouped StratifiedGroupKFold):
      A. URL lexical features only (30 features)
      B. A + domain lexical similarity (36 features)
      C. A + real RDAP registration age (36 features)
      D. A + B + C (42 features)
  - Exact two-sided McNemar tests (A vs C, B vs D, A vs D, C vs D) in scientific
    notation (never p = 0.0), 95% Wilson CIs, RDAP-age shuffle control (C & D),
    and misleading-age subgroup table (recent legit <= 365d vs old phish > 1095d).

Outputs:
  - research/results/e2_v3/metrics.json
  - research/results/e2_v3/E2_V3_REPORT.md
"""

from __future__ import annotations

import itertools
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import BRAND_DOMAINS, lexical_signals
from feature_extractor import FEATURE_NAMES, extract_features_dict

# ---------------------------------------------------------------------------
# PRE-REGISTERED PROTOCOL CONSTANTS (FIXED BEFORE RUNNING)
# ---------------------------------------------------------------------------
PRIMARY_EVALUATION_MODE = "all_rows_missing_as_state"
SECONDARY_EVALUATION_MODE = "complete_case_rdap_observed_only"
RANDOM_SEED = 42
N_SHUFFLE_REPEATS = 5

# Block A: Pure URL lexical features (exclude brand similarity features so A and B are strictly disjoint)
DOMAIN_SIM_FROM_EXTRACTOR = ("brand_spoofing", "min_brand_edit_dist")
BLOCK_A_URL_LEXICAL: List[str] = [f for f in FEATURE_NAMES if f not in DOMAIN_SIM_FROM_EXTRACTOR]

# Block B: Domain lexical similarity features
BLOCK_B_DOMAIN_SIMILARITY: List[str] = [
    "brand_spoofing",
    "min_brand_edit_dist",
    "domain_intel_lexical_score",
    "domain_intel_signal_count",
    "domain_intel_typosquat_flag",
    "min_norm_brand_lev",
]

# Block C: Real RDAP registration age features (computed strictly from persisted raw RDAP JSON)
BLOCK_C_RDAP_AGE: List[str] = [
    "rdap_age_days",
    "rdap_log_age_days",
    "rdap_age_missing",
    "rdap_age_lt_90d",
    "rdap_age_lt_365d",
    "rdap_age_gt_3yr",
]

MODEL_FEATURE_SETS: Dict[str, List[str]] = {
    "A_url_lexical": BLOCK_A_URL_LEXICAL,
    "B_url_plus_domain_sim": BLOCK_A_URL_LEXICAL + BLOCK_B_DOMAIN_SIMILARITY,
    "C_url_plus_rdap_age": BLOCK_A_URL_LEXICAL + BLOCK_C_RDAP_AGE,
    "D_full_url_sim_rdap": BLOCK_A_URL_LEXICAL + BLOCK_B_DOMAIN_SIMILARITY + BLOCK_C_RDAP_AGE,
}

# Fixed identical hyperparameter search grid (12 configs) across all 4 models
HYPERPARAM_GRID: List[Dict[str, Any]] = [
    {"n_estimators": ne, "max_depth": md, "min_samples_leaf": msl}
    for ne, md, msl in itertools.product([100, 200], [6, 12, None], [1, 3])
]


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _min_normalized_brand_lev(registrable: str) -> float:
    sld = (registrable or "").lower().split(".")[0]
    if not sld:
        return 1.0
    best = 1.0
    for bdom in BRAND_DOMAINS:
        bsld = bdom.lower().split(".")[0]
        if not bsld:
            continue
        if registrable.lower() == bdom.lower():
            return 0.0
        dist = _levenshtein(sld, bsld)
        norm = dist / max(len(sld), len(bsld))
        if norm < best:
            best = norm
    return round(float(best), 4)


def wilson_ci(successes: int, n: int, z: float = 1.959963984540054) -> List[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = successes / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def mcnemar_exact_two_sided(y_true: List[int], pred_a: List[int], pred_b: List[int]) -> Dict[str, Any]:
    """Exact two-sided binomial McNemar's test. Never rounds small p-values to 0.0."""
    b = sum(1 for yt, pa, pb in zip(y_true, pred_a, pred_b) if (pa == yt) and (pb != yt))
    c = sum(1 for yt, pa, pb in zip(y_true, pred_a, pred_b) if (pa != yt) and (pb == yt))
    n = b + c
    if n == 0:
        return {
            "a_only_correct": 0,
            "b_only_correct": 0,
            "discordant_pairs": 0,
            "p_value": 1.0,
            "p_value_str": "1.000000",
        }
    k = min(b, c)
    # Exact binomial sum in integer arithmetic to avoid float underflow
    num = sum(math.comb(n, i) for i in range(0, k + 1))
    p_val = min(1.0, 2.0 * (num / (2 ** n)))
    if p_val == 0.0:
        # Log-space fallback for extraordinarily large discordant pairs
        log2_p = math.log2(2.0 * num) - n
        p_val = 2.0 ** log2_p if log2_p > -1020 else float("1e-308")
        p_str = f"2^({log2_p:.1f})" if log2_p <= -1020 else f"{p_val:.2e}"
    else:
        p_str = f"{p_val:.2e}" if p_val < 1e-4 else f"{p_val:.6f}"
    return {
        "a_only_correct": int(b),
        "b_only_correct": int(c),
        "discordant_pairs": int(n),
        "p_value": float(p_val),
        "p_value_str": p_str,
    }


def extract_rdap_features_from_raw(rdap_record: Dict[str, Any]) -> Dict[str, float]:
    """
    Pure function extracting Block C RDAP age features strictly from a persisted
    raw RDAP JSON record. Accepts NO class label parameter by design.
    """
    outcome = rdap_record.get("outcome")
    raw_age = rdap_record.get("age_days")
    if outcome == "success" and raw_age is not None:
        age = max(0.0, float(raw_age))
        return {
            "rdap_age_days": age,
            "rdap_log_age_days": math.log1p(age),
            "rdap_age_missing": 0.0,
            "rdap_age_lt_90d": 1.0 if age < 90.0 else 0.0,
            "rdap_age_lt_365d": 1.0 if age <= 365.0 else 0.0,
            "rdap_age_gt_3yr": 1.0 if age > 1095.0 else 0.0,
        }
    return {
        "rdap_age_days": float("nan"),
        "rdap_log_age_days": float("nan"),
        "rdap_age_missing": 1.0,
        "rdap_age_lt_90d": 0.0,
        "rdap_age_lt_365d": 0.0,
        "rdap_age_gt_3yr": 0.0,
    }


def extract_row_features(url: str, host: str, registrable: str, rdap_record: Dict[str, Any]) -> Dict[str, float]:
    """Extracts Blocks A, B, and C without ever receiving the class label."""
    fdict = extract_features_dict(url)
    row: Dict[str, float] = {k: float(fdict[k]) for k in BLOCK_A_URL_LEXICAL}

    # Block B: domain lexical similarity
    sigs = lexical_signals(host, registrable)
    typo_flag = 1.0 if any(
        any(tok in (s.text or "").lower() for tok in ("benziyor", "taklit", "impersonat", "typosquat", "marka"))
        for s in sigs
    ) else 0.0
    row["brand_spoofing"] = float(fdict["brand_spoofing"])
    row["min_brand_edit_dist"] = float(fdict["min_brand_edit_dist"])
    row["domain_intel_lexical_score"] = float(min(100, sum(s.points for s in sigs)))
    row["domain_intel_signal_count"] = float(len(sigs))
    row["domain_intel_typosquat_flag"] = typo_flag
    row["min_norm_brand_lev"] = _min_normalized_brand_lev(registrable)

    # Block C: real RDAP age
    row.update(extract_rdap_features_from_raw(rdap_record))
    return row


def _safe_filename(registrable: str) -> str:
    return registrable.replace("/", "_").replace(":", "_") + ".json"


def build_feature_table() -> pd.DataFrame:
    prov = json.loads((RESULTS_DIR / "domains_provenance.json").read_text(encoding="utf-8"))
    rows: List[Dict[str, Any]] = []
    for item in prov["domains"]:
        reg = item["registrable_domain"]
        raw_path = RDAP_RAW_DIR / _safe_filename(reg)
        if not raw_path.is_file():
            raise FileNotFoundError(f"Missing raw RDAP file for {reg}: {raw_path}")
        rdap_rec = json.loads(raw_path.read_text(encoding="utf-8"))

        feats = extract_row_features(item["url"], item["host"], reg, rdap_rec)
        feats["registrable_domain"] = reg
        feats["sld_family"] = item["sld_family"]
        feats["source"] = item["source"]
        feats["feed_timestamp_utc"] = item["feed_timestamp_utc"]
        feats["first_seen_month"] = item["first_seen_month"]
        feats["cohort_split"] = item["cohort_split"]
        feats["label"] = int(item["label"])
        feats["rdap_outcome"] = rdap_rec["outcome"]
        feats["rdap_registration_date_utc"] = rdap_rec.get("registration_date_utc")
        rows.append(feats)
    return pd.DataFrame(rows)


def verify_split_integrity(df: pd.DataFrame) -> Dict[str, Any]:
    train_df = df[df["cohort_split"] == "train"]
    test_df = df[df["cohort_split"] == "test"]
    tr_regs = set(train_df["registrable_domain"])
    te_regs = set(test_df["registrable_domain"])
    tr_fams = set(train_df["sld_family"])
    te_fams = set(test_df["sld_family"])

    dom_overlap = sorted(tr_regs & te_regs)
    fam_overlap = sorted(tr_fams & te_fams)
    assert len(dom_overlap) == 0, f"Domain overlap between train and test: {dom_overlap}"
    assert len(fam_overlap) == 0, f"SLD family overlap between train and test: {fam_overlap}"

    tr_max_ts = str(train_df["feed_timestamp_utc"].max())
    te_min_ts = str(test_df["feed_timestamp_utc"].min())
    assert tr_max_ts < te_min_ts, f"Temporal violation: train max {tr_max_ts} >= test min {te_min_ts}"

    return {
        "train_n": int(len(train_df)),
        "test_n": int(len(test_df)),
        "train_phishing_n": int((train_df["label"] == 1).sum()),
        "train_legitimate_n": int((train_df["label"] == 0).sum()),
        "test_phishing_n": int((test_df["label"] == 1).sum()),
        "test_legitimate_n": int((test_df["label"] == 0).sum()),
        "train_max_timestamp_utc": tr_max_ts,
        "test_min_timestamp_utc": te_min_ts,
        "domain_overlap_count": 0,
        "sld_family_overlap_count": 0,
        "train_cohorts_first_seen_month": sorted(train_df["first_seen_month"].unique().tolist()),
        "test_cohorts_first_seen_month": sorted(test_df["first_seen_month"].unique().tolist()),
    }


def _tune_and_fit_model(
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    seed: int = RANDOM_SEED,
) -> Tuple[Pipeline, Dict[str, Any], float]:
    """Tunes RandomForest on Train ONLY using StratifiedGroupKFold by first_seen_month cohort."""
    n_unique_groups = len(set(groups_train.tolist()))
    n_splits = min(5, max(2, n_unique_groups))
    cv = StratifiedGroupKFold(n_splits=n_splits)

    best_params = HYPERPARAM_GRID[0]
    best_cv_f1 = -1.0

    for params in HYPERPARAM_GRID:
        fold_f1s: List[float] = []
        for tr_idx, va_idx in cv.split(X_train, y_train, groups=groups_train):
            y_tr, y_va = y_train[tr_idx], y_train[va_idx]
            if len(set(y_tr.tolist())) < 2 or len(set(y_va.tolist())) < 2:
                continue
            pipe = Pipeline(
                [
                    ("imputer", SimpleImputer(strategy="median")),
                    (
                        "clf",
                        RandomForestClassifier(
                            n_estimators=params["n_estimators"],
                            max_depth=params["max_depth"],
                            min_samples_leaf=params["min_samples_leaf"],
                            random_state=seed,
                            n_jobs=1,
                        ),
                    ),
                ]
            )
            pipe.fit(X_train.iloc[tr_idx], y_tr)
            preds = pipe.predict(X_train.iloc[va_idx])
            fold_f1s.append(float(f1_score(y_va, preds, zero_division=0)))
        mean_f1 = float(np.mean(fold_f1s)) if fold_f1s else 0.0
        if mean_f1 > best_cv_f1:
            best_cv_f1 = mean_f1
            best_params = params

    final_pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=best_params["n_estimators"],
                    max_depth=best_params["max_depth"],
                    min_samples_leaf=best_params["min_samples_leaf"],
                    random_state=seed,
                    n_jobs=1,
                ),
            ),
        ]
    )
    final_pipe.fit(X_train, y_train)
    return final_pipe, best_params, round(best_cv_f1, 4)


def compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    total = int(tn + fp + fn + tp)
    pos = int(tp + fn)
    neg = int(tn + fp)
    pred_pos = int(tp + fp)

    acc = float(accuracy_score(y_true, y_pred))
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    rec = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    fpr = (fp / neg) if neg > 0 else 0.0
    bal_acc = float(balanced_accuracy_score(y_true, y_pred))
    mcc = float(matthews_corrcoef(y_true, y_pred))

    out: Dict[str, Any] = {
        "n": total,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "accuracy": round(acc, 4),
        "accuracy_ci95": wilson_ci(int(tp + tn), total),
        "precision": round(prec, 4),
        "precision_ci95": wilson_ci(int(tp), pred_pos) if pred_pos > 0 else [0.0, 0.0],
        "recall": round(rec, 4),
        "recall_ci95": wilson_ci(int(tp), pos),
        "f1": round(f1, 4),
        "fpr": round(float(fpr), 4),
        "fpr_ci95": wilson_ci(int(fp), neg),
        "balanced_accuracy": round(bal_acc, 4),
        "mcc": round(mcc, 4),
    }
    if len(set(y_true.tolist())) > 1:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_prob)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, y_prob)), 4)
    return out


def evaluate_regime(df: pd.DataFrame, regime_name: str) -> Dict[str, Any]:
    train_df = df[df["cohort_split"] == "train"].reset_index(drop=True)
    test_df = df[df["cohort_split"] == "test"].reset_index(drop=True)

    y_train = train_df["label"].to_numpy(dtype=int)
    y_test = test_df["label"].to_numpy(dtype=int)
    groups_train = train_df["first_seen_month"].to_numpy()

    model_results: Dict[str, Any] = {}
    preds_by_model: Dict[str, List[int]] = {}
    probs_by_model: Dict[str, np.ndarray] = {}

    for mname, feat_cols in MODEL_FEATURE_SETS.items():
        pipe, best_params, best_cv_f1 = _tune_and_fit_model(
            train_df[feat_cols], y_train, groups_train, seed=RANDOM_SEED
        )
        y_pred = pipe.predict(test_df[feat_cols])
        y_prob = pipe.predict_proba(test_df[feat_cols])[:, 1]
        preds_by_model[mname] = y_pred.tolist()
        probs_by_model[mname] = y_prob

        m_metrics = compute_classification_metrics(y_test, y_pred, y_prob)
        m_metrics["n_features"] = len(feat_cols)
        m_metrics["best_hyperparams_train_cv"] = best_params
        m_metrics["train_cohort_cv_f1"] = best_cv_f1
        model_results[mname] = m_metrics

    # Exact two-sided McNemar comparisons: A vs C, B vs D, A vs D, C vs D
    y_test_list = y_test.tolist()
    mcnemar_pairs = {
        "A_vs_C": mcnemar_exact_two_sided(y_test_list, preds_by_model["A_url_lexical"], preds_by_model["C_url_plus_rdap_age"]),
        "B_vs_D": mcnemar_exact_two_sided(y_test_list, preds_by_model["B_url_plus_domain_sim"], preds_by_model["D_full_url_sim_rdap"]),
        "A_vs_D": mcnemar_exact_two_sided(y_test_list, preds_by_model["A_url_lexical"], preds_by_model["D_full_url_sim_rdap"]),
        "C_vs_D": mcnemar_exact_two_sided(y_test_list, preds_by_model["C_url_plus_rdap_age"], preds_by_model["D_full_url_sim_rdap"]),
    }

    # RDAP-age shuffle control for Model C and Model D
    shuffle_control: Dict[str, Any] = {}
    for mname in ("C_url_plus_rdap_age", "D_full_url_sim_rdap"):
        feat_cols = MODEL_FEATURE_SETS[mname]
        shuf_accs, shuf_f1s, shuf_recs, shuf_fprs, shuf_aucs = [], [], [], [], []
        seed42_metrics = None
        seed42_mcnemar = None
        for idx, s in enumerate([RANDOM_SEED] + list(range(100, 100 + N_SHUFFLE_REPEATS - 1))):
            rng = np.random.default_rng(s)
            tr_shuf = train_df[feat_cols].copy()
            te_shuf = test_df[feat_cols].copy()
            perm_tr = rng.permutation(len(tr_shuf))
            perm_te = rng.permutation(len(te_shuf))
            for col in BLOCK_C_RDAP_AGE:
                tr_shuf[col] = tr_shuf[col].to_numpy()[perm_tr]
                te_shuf[col] = te_shuf[col].to_numpy()[perm_te]

            pipe_s, _, _ = _tune_and_fit_model(tr_shuf, y_train, groups_train, seed=RANDOM_SEED)
            p_s = pipe_s.predict(te_shuf)
            pr_s = pipe_s.predict_proba(te_shuf)[:, 1]
            ms = compute_classification_metrics(y_test, p_s, pr_s)
            shuf_accs.append(ms["accuracy"])
            shuf_f1s.append(ms["f1"])
            shuf_recs.append(ms["recall"])
            shuf_fprs.append(ms["fpr"])
            shuf_aucs.append(ms.get("roc_auc", 0.0))
            if idx == 0:
                seed42_metrics = ms
                seed42_mcnemar = mcnemar_exact_two_sided(y_test_list, p_s.tolist(), preds_by_model[mname])

        real_m = model_results[mname]
        shuffle_control[mname] = {
            "n_shuffles": N_SHUFFLE_REPEATS,
            "real_accuracy": real_m["accuracy"],
            "real_f1": real_m["f1"],
            "real_fpr": real_m["fpr"],
            "shuffled_accuracy_mean": round(float(np.mean(shuf_accs)), 4),
            "shuffled_accuracy_std": round(float(np.std(shuf_accs)), 4),
            "shuffled_f1_mean": round(float(np.mean(shuf_f1s)), 4),
            "shuffled_f1_std": round(float(np.std(shuf_f1s)), 4),
            "shuffled_recall_mean": round(float(np.mean(shuf_recs)), 4),
            "shuffled_fpr_mean": round(float(np.mean(shuf_fprs)), 4),
            "shuffled_roc_auc_mean": round(float(np.mean(shuf_aucs)), 4),
            "delta_accuracy_real_minus_shuffled": round(real_m["accuracy"] - float(np.mean(shuf_accs)), 4),
            "delta_f1_real_minus_shuffled": round(real_m["f1"] - float(np.mean(shuf_f1s)), 4),
            "seed42_shuffled_metrics": seed42_metrics,
            "mcnemar_shuffled_vs_real_seed42": seed42_mcnemar,
        }

    # Subgroup Table on Test Set (specifically cases where RDAP age would mislead!)
    subgroups: Dict[str, Any] = {}
    obs_mask = test_df["rdap_age_missing"] == 0.0
    age_series = test_df["rdap_age_days"]

    subgroup_defs = {
        "recent_legitimate_le_365d": (test_df["label"] == 0) & obs_mask & (age_series <= 365.0),
        "old_phishing_gt_3yr": (test_df["label"] == 1) & obs_mask & (age_series > 1095.0),
        "established_legitimate_gt_365d": (test_df["label"] == 0) & obs_mask & (age_series > 365.0),
        "young_phishing_le_3yr": (test_df["label"] == 1) & obs_mask & (age_series <= 1095.0),
        "missing_rdap_all": test_df["rdap_age_missing"] == 1.0,
    }
    for sg_name, mask in subgroup_defs.items():
        idxs = np.where(mask.to_numpy())[0]
        sg_n = int(len(idxs))
        sg_entry: Dict[str, Any] = {"n": sg_n, "per_model": {}}
        for mname in MODEL_FEATURE_SETS:
            if sg_n == 0:
                sg_entry["per_model"][mname] = {"n": 0}
                continue
            yt_sg = y_test[idxs]
            yp_sg = np.array(preds_by_model[mname])[idxs]
            correct = int(np.sum(yt_sg == yp_sg))
            if sg_name.startswith("recent_legitimate") or sg_name.startswith("established_legitimate"):
                fp_sg = int(np.sum(yp_sg == 1))
                sg_entry["per_model"][mname] = {
                    "fp": fp_sg,
                    "tn": sg_n - fp_sg,
                    "fpr": round(fp_sg / sg_n, 4),
                    "fpr_ci95": wilson_ci(fp_sg, sg_n),
                    "accuracy": round(correct / sg_n, 4),
                }
            elif sg_name.startswith("old_phishing") or sg_name.startswith("young_phishing"):
                tp_sg = int(np.sum(yp_sg == 1))
                fn_sg = sg_n - tp_sg
                sg_entry["per_model"][mname] = {
                    "tp": tp_sg,
                    "fn": fn_sg,
                    "recall": round(tp_sg / sg_n, 4),
                    "recall_ci95": wilson_ci(tp_sg, sg_n),
                    "fnr": round(fn_sg / sg_n, 4),
                }
            else:
                sg_entry["per_model"][mname] = {
                    "correct": correct,
                    "accuracy": round(correct / sg_n, 4),
                    "accuracy_ci95": wilson_ci(correct, sg_n),
                }
        subgroups[sg_name] = sg_entry

    return {
        "regime": regime_name,
        "train_n": int(len(train_df)),
        "test_n": int(len(test_df)),
        "models": model_results,
        "mcnemar_exact_tests": mcnemar_pairs,
        "rdap_age_shuffle_control": shuffle_control,
        "test_subgroups": subgroups,
    }


def _render_report(metrics: Dict[str, Any]) -> str:
    cw = metrics["collection_window"]
    rd = metrics["rdap_summary"]
    sp = metrics["split_integrity"]
    comp = rd["achieved_age_composition_observed_rdap"]
    prim = metrics["evaluations"][PRIMARY_EVALUATION_MODE]
    sec = metrics["evaluations"][SECONDARY_EVALUATION_MODE]

    lines = [
        "# E2 v3 Report — Real Live RDAP Infrastructure Forensics (4-Model Ablation)",
        "",
        f"**Generated UTC:** `{metrics['generated_utc']}`  ",
        f"**Fixed Domain Collection Window:** `{cw['window_start_utc']}` → `{cw['window_end_utc']}`  ",
        f"**Live RDAP Query Window:** `{rd['rdap_query_window']['start_utc']}` → `{rd['rdap_query_window']['end_utc']}` (`{rd['rdap_query_window']['elapsed_sec']}s`)  ",
        f"**Pre-Registered Primary Regime:** `{PRIMARY_EVALUATION_MODE}` (missing RDAP kept as explicit input state `rdap_age_missing` + train-only median imputation)  ",
        f"**Secondary Regime (Sensitivity Analysis):** `{SECONDARY_EVALUATION_MODE}` (rows without observed RDAP registration date excluded)  ",
        f"**Temporal Cohort Cutoff:** `{cw['temporal_cutoff_utc']}` (`Train`: `n = {sp['train_n']}` before cutoff; `Test`: `n = {sp['test_n']}` on/after cutoff; `0` domain overlap; `0` SLD-family overlap).",
        "",
        "---",
        "",
        "## 1. Real-World Dataset Provenance & Achieved Age Composition",
        "- **Phishing (`label = 1`):** PhishTank Verified Online Feed (`online-valid.csv`, exact `submission_time` timestamps). Train (`< 2026-09-01`): `n = " + str(sp["train_phishing_n"]) + "`; Test (`>= 2026-09-01`): `n = " + str(sp["test_phishing_n"]) + "`.",
        "- **Legitimate (`label = 0`):** Tranco historical list (`334VL`, `2026-06-01`, Train) + newly-entering domains in Tranco latest list (`Y82ZG`, `2026-12-05`, absent from `334VL`, Test) + Hacker News `Show HN` launches (`hn.algolia.com`, exact `created_at` timestamps, verified absent from PhishTank/OpenPhish and live HTTPS 200–399 with valid TLS). Train: `n = " + str(sp["train_legitimate_n"]) + "`; Test: `n = " + str(sp["test_legitimate_n"]) + "`.",
        f"- **Achieved Legitimate Recently Registered Share (`<= 12 months` among RDAP-observed):** **`{comp['legitimate_registered_within_12m_n']}/{comp['legitimate_observed_n']}` (`{comp['legitimate_registered_within_12m_share']*100:.2f}%`)** (target `>= 25%`; Test set: `{comp['test_set_legitimate_within_12m_n']}/{comp['test_set_legitimate_observed_n']}`).",
        f"- **Achieved Phishing Old/Compromised Share (`> 3 years` among RDAP-observed):** **`{comp['phishing_older_than_3yr_n']}/{comp['phishing_observed_n']}` (`{comp['phishing_older_than_3yr_share']*100:.2f}%`)** (target `>= 25%`; Test set: `{comp['test_set_phishing_older_than_3yr_n']}/{comp['test_set_phishing_observed_n']}`).",
        "- **Zero Label-Derived Ages:** Every `age_days` value is computed strictly as `(query_utc - registration_date_utc)` from persisted raw RDAP JSON files in `research/results/e2_v3/rdap_raw/`.",
        "",
        "---",
        "",
        "## 2. Live RDAP Query Outcome Accounting (`n = " + str(rd["total_domains_queried"]) + "` Domains)",
        f"Total backoff retries executed: **`{rd['total_retries']}`** across **`{rd['domains_with_retries']}`** domains.",
        "",
        "| RDAP Outcome | Overall | Legitimate (`label=0`) | Phishing (`label=1`) |",
        "| :--- | :---: | :---: | :---: |",
    ]
    all_outcomes = sorted(
        set(rd["outcomes_overall"].keys())
        | {"success", "missing_registration_date", "rate_limited", "unsupported_tld", "timeout", "not_registered", "http_error"}
    )
    for outc in all_outcomes:
        ov_c = rd["outcomes_overall"].get(outc, 0)
        lg_c = rd["outcomes_by_class"]["legitimate"].get(outc, 0)
        ph_c = rd["outcomes_by_class"]["phishing"].get(outc, 0)
        lines.append(f"| `{outc}` | {ov_c} | {lg_c} | {ph_c} |")

    def _model_table(reg_data: Dict[str, Any], title: str) -> List[str]:
        out = [
            "",
            "---",
            "",
            f"## {title} (`Train n = {reg_data['train_n']}`, `Test n = {reg_data['test_n']}`)",
            "| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for mname, md in reg_data["models"].items():
            cm = md["confusion_matrix"]
            out.append(
                f"| `{mname}` | {md['n_features']} | {md['accuracy']*100:.2f}% `{md['accuracy_ci95']}` | "
                f"{md['precision']*100:.2f}% `{md['precision_ci95']}` | "
                f"{md['recall']*100:.2f}% `{md['recall_ci95']}` | "
                f"{md['f1']:.4f} | {md['fpr']*100:.2f}% `{md['fpr_ci95']}` | "
                f"{md.get('roc_auc', 0.0):.4f} | `{cm['tn']}/{cm['fp']}/{cm['fn']}/{cm['tp']}` |"
            )
        out += [
            "",
            "### Exact Two-Sided McNemar Comparisons",
            "| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant Pairs (`n`) | Exact Two-Sided `p` |",
            "| :--- | :---: | :---: | :---: | :---: |",
        ]
        for pair_name, mc in reg_data["mcnemar_exact_tests"].items():
            out.append(
                f"| `{pair_name}` | {mc['a_only_correct']} | {mc['b_only_correct']} | {mc['discordant_pairs']} | `{mc['p_value_str']}` |"
            )
        return out

    lines += _model_table(prim, "3. Primary Evaluation — All Rows Kept (Missing RDAP as Explicit Input State)")
    lines += _model_table(sec, "4. Secondary Evaluation — Complete-Case Sensitivity Analysis (Missing RDAP Excluded)")

    # Shuffle control section
    lines += [
        "",
        "---",
        "",
        f"## 5. RDAP-Age Shuffle Control (Primary Regime, `{N_SHUFFLE_REPEATS}` Shuffles)",
        "Randomly permuting Block C (RDAP age features) across rows independently in Train and Test tests whether any gain from adding RDAP age comes from genuine domain-age association rather than added dimensionality/noise:",
        "",
        "| Model | Real Acc | Shuffled Acc (Mean ± Std) | Δ Acc (Real − Shuf) | Real F1 | Shuffled F1 (Mean ± Std) | Δ F1 | McNemar (Shuf vs Real, seed=42) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mname, sc in prim["rdap_age_shuffle_control"].items():
        mc = sc["mcnemar_shuffled_vs_real_seed42"]
        lines.append(
            f"| `{mname}` | {sc['real_accuracy']*100:.2f}% | {sc['shuffled_accuracy_mean']*100:.2f}% ± {sc['shuffled_accuracy_std']*100:.2f}% | "
            f"{sc['delta_accuracy_real_minus_shuffled']*100:+.2f} pp | {sc['real_f1']:.4f} | "
            f"{sc['shuffled_f1_mean']:.4f} ± {sc['shuffled_f1_std']:.4f} | {sc['delta_f1_real_minus_shuffled']:+.4f} | "
            f"`p = {mc['p_value_str']}` (`n={mc['discordant_pairs']}`) |"
        )

    # Misleading-age subgroup table
    sg_rl = prim["test_subgroups"]["recent_legitimate_le_365d"]
    sg_op = prim["test_subgroups"]["old_phishing_gt_3yr"]
    sg_el = prim["test_subgroups"]["established_legitimate_gt_365d"]
    sg_yp = prim["test_subgroups"]["young_phishing_le_3yr"]
    sg_ms = prim["test_subgroups"]["missing_rdap_all"]

    lines += [
        "",
        "---",
        "",
        "## 6. Adversarial / Misleading-Age Subgroup Breakdown (Primary Test Set)",
        "Evaluates the exact failure modes where domain registration age points in the **wrong** direction — recently registered legitimate domains (`<= 12 months`) and old compromised phishing domains (`> 3 years`):",
        "",
        f"| Model | Recent Legit `<= 365d` FPR (`n={sg_rl['n']}`) | Old Phish `> 3yr` Recall (`n={sg_op['n']}`) | Est. Legit `> 365d` FPR (`n={sg_el['n']}`) | Young Phish `<= 3yr` Recall (`n={sg_yp['n']}`) | Missing-RDAP Acc (`n={sg_ms['n']}`) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mname in MODEL_FEATURE_SETS:
        rl = sg_rl["per_model"][mname]
        op = sg_op["per_model"][mname]
        el = sg_el["per_model"][mname]
        yp = sg_yp["per_model"][mname]
        ms = sg_ms["per_model"][mname]
        rl_str = f"{rl['fpr']*100:.1f}% ({rl['fp']}/{sg_rl['n']}) `{rl['fpr_ci95']}`" if sg_rl["n"] else "N/A"
        op_str = f"{op['recall']*100:.1f}% ({op['tp']}/{sg_op['n']}) `{op['recall_ci95']}`" if sg_op["n"] else "N/A"
        el_str = f"{el['fpr']*100:.1f}% ({el['fp']}/{sg_el['n']})" if sg_el["n"] else "N/A"
        yp_str = f"{yp['recall']*100:.1f}% ({yp['tp']}/{sg_yp['n']})" if sg_yp["n"] else "N/A"
        ms_str = f"{ms['accuracy']*100:.1f}% ({ms['correct']}/{sg_ms['n']})" if sg_ms["n"] else "N/A"
        lines.append(f"| `{mname}` | {rl_str} | {op_str} | {el_str} | {yp_str} | {ms_str} |")

    lines += [
        "",
        "---",
        "",
        "## 7. Methodological Limitations & Threats to Validity",
        "- **Feed & URL-Structure Bias:** Tranco provides root domain names (`https://<domain>/`) without deep URL paths, whereas PhishTank supplies full landing URLs (often containing paths, query parameters, and tokens) and Show HN supplies mixed root and path URLs. Consequently, **Model A (URL lexical)** captures path-presence differences between feeds in addition to purely malicious lexical cues; this makes **Model A** a strong baseline and highlights why incremental gains from RDAP age (`C vs A`, `D vs B`) must be interpreted alongside the subgroup and shuffle-control analyses.",
        "- **Source Composition Bias:** Show HN skews toward developer/startup launches (heavy `.ai`, `.dev`, `.io`, `.com` representation) and PhishTank skews toward user-submitted phishing campaigns that remain online through verification; neither represents a uniform random sample of global web traffic.",
        "- **RDAP Privacy Redaction & TLD Coverage:** Several ccTLDs (e.g., `.de`, `.eu`, `.ru`, `.io` rate limits, or registries lacking IANA RDAP endpoints) either omit `registration` event dates under GDPR/registry policy (`missing_registration_date`), lack RDAP servers (`unsupported_tld`), or throttle automated clients (`rate_limited`). Treating missing RDAP as an explicit input state in the primary regime prevents survivorship bias, while the complete-case sensitivity table quantifies impact on observed-RDAP domains only.",
        "- **Point-in-Time Age Measurement:** RDAP registration ages are measured as of the fixed live query UTC window (`2026-12-06`), not retroactively at each PhishTank `submission_time` or Show HN `created_at` (though all timestamps fall within 2026, so age drift within the year is bounded by `< 11 months` and identical across classes).",
        "- **Subgroup Sample Sizes:** Subgroup Wilson 95% CIs reflect finite test-set subgroup counts and should not be extrapolated as population-wide error rates without larger multi-month longitudinal crawls.",
    ]
    return "\n".join(lines) + "\n"


def run_e2_v3() -> Dict[str, Any]:
    prov = json.loads((RESULTS_DIR / "domains_provenance.json").read_text(encoding="utf-8"))
    rdap_summary = json.loads((RESULTS_DIR / "rdap_summary.json").read_text(encoding="utf-8"))

    df = build_feature_table()
    split_info = verify_split_integrity(df)

    # Primary regime: ALL rows kept (missing RDAP as explicit state)
    eval_primary = evaluate_regime(df, PRIMARY_EVALUATION_MODE)

    # Secondary regime: Complete-case (exclude rows without observed RDAP registration date)
    df_complete = df[df["rdap_age_missing"] == 0.0].reset_index(drop=True)
    eval_secondary = evaluate_regime(df_complete, SECONDARY_EVALUATION_MODE)

    metrics: Dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E2_v3_real_rdap_4model_ablation",
        "primary_evaluation_mode": PRIMARY_EVALUATION_MODE,
        "secondary_evaluation_mode": SECONDARY_EVALUATION_MODE,
        "classifier_config": {
            "family": "RandomForestClassifier + SimpleImputer(strategy='median') Pipeline",
            "random_seed": RANDOM_SEED,
            "hyperparameter_grid_size": len(HYPERPARAM_GRID),
            "cv_strategy": "StratifiedGroupKFold grouped by first_seen_month cohort (Train ONLY)",
            "scoring": "f1",
            "feature_blocks": {
                "Block_A_url_lexical": BLOCK_A_URL_LEXICAL,
                "Block_B_domain_lexical_similarity": BLOCK_B_DOMAIN_SIMILARITY,
                "Block_C_rdap_registration_age": BLOCK_C_RDAP_AGE,
            },
        },
        "collection_window": prov["collection_window"],
        "sources": prov["sources"],
        "rdap_summary": rdap_summary,
        "split_integrity": split_info,
        "evaluations": {
            PRIMARY_EVALUATION_MODE: eval_primary,
            SECONDARY_EVALUATION_MODE: eval_secondary,
        },
    }

    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "E2_V3_REPORT.md").write_text(_render_report(metrics), encoding="utf-8")
    print(f"[✓] Saved {RESULTS_DIR / 'metrics.json'} and {RESULTS_DIR / 'E2_V3_REPORT.md'}")
    for mname, md in eval_primary["models"].items():
        print(
            f"    [Primary] {mname:24s} | Acc={md['accuracy']*100:5.2f}% | F1={md['f1']:.4f} | "
            f"Rec={md['recall']*100:5.2f}% | FPR={md['fpr']*100:5.2f}% | AUC={md.get('roc_auc', 0):.4f}"
        )
    return metrics


if __name__ == "__main__":
    run_e2_v3()
