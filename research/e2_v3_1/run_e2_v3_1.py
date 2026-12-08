#!/usr/bin/env python3
"""
E2 v3.1 — PARTS 3 & 4: Pre-Registered 4-Model RDAP Ablation, Holm-McNemar,
Power Analysis, 20-Shuffle Control & Misleading-Age Subgroups
==========================================================================
Reads ONLY frozen acquisition outputs under research/results/e2_v3_1/:
  - domains_provenance.json
  - rdap_raw/<domain>.json
  - rdap_summary.json

Implements PREREGISTRATION.md strictly:
  - Primary URL representation: root-domain URLs ONLY (`https://<registrable_domain>/`)
  - Secondary URL sensitivity: raw unnormalized feed URLs (`url_raw`)
  - Primary RDAP age metric: `age_at_seen_days = (feed_timestamp_utc - registration_date_utc) / 86400`
  - Primary missing-RDAP regime: `all_rows_missing_as_state` (missing flag + train-only median imputation)
  - Secondary missing-RDAP regime: `complete_case_rdap_observed_only`
  - Four strictly disjoint feature models (A, B, C, D), same RandomForestClassifier family,
    same 12-config grid, fixed seed=42, tuned on Train ONLY via bi-weekly cohort StratifiedGroupKFold.
  - Exact two-sided McNemar for C vs A, D vs B, D vs A, D vs C: unadjusted + Holm-Bonferroni
    adjusted (m=4) in scientific notation (never p=0.0), plus minimum-detectable-effect power note.
  - 20-repeat RDAP-age shuffle control for C and D.
  - Subgroup breakdown: recent legitimate (<=365d) FPR, old phishing (>3yr) Recall, missing-RDAP Accuracy.

Outputs:
  - research/results/e2_v3_1/metrics.json
  - research/results/e2_v3_1/E2_V3_1_REPORT.md
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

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
CODE_DIR = ROOT_DIR / "research" / "e2_v3_1"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3_1"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import BRAND_DOMAINS, lexical_signals
from feature_extractor import FEATURE_NAMES, extract_features_dict

# Pre-registered constants (PREREGISTRATION.md)
PRIMARY_REGIME = "root_domain_all_rows_missing_as_state"
SECONDARY_COMPLETE_CASE_REGIME = "root_domain_complete_case_rdap_observed"
SECONDARY_FULL_URL_REGIME = "full_url_all_rows_missing_as_state"
RANDOM_SEED = 42
N_SHUFFLE_REPEATS = 20

DOMAIN_SIM_FROM_EXTRACTOR = ("brand_spoofing", "min_brand_edit_dist")
BLOCK_A_URL_LEXICAL: List[str] = [f for f in FEATURE_NAMES if f not in DOMAIN_SIM_FROM_EXTRACTOR]
BLOCK_B_DOMAIN_SIMILARITY: List[str] = [
    "brand_spoofing",
    "min_brand_edit_dist",
    "domain_intel_lexical_score",
    "domain_intel_signal_count",
    "domain_intel_typosquat_flag",
    "min_norm_brand_lev",
]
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


def _fmt_p(p_val: float) -> str:
    if p_val <= 0.0:
        return "1.00e-308"
    if p_val < 1e-4:
        return f"{p_val:.2e}"
    return f"{p_val:.6f}"


def _exact_binom_two_sided(k: int, n: int) -> float:
    if n <= 0:
        return 1.0
    tail_k = min(k, n - k)
    num = sum(math.comb(n, i) for i in range(0, tail_k + 1))
    p_val = min(1.0, 2.0 * (num / (2 ** n)))
    if p_val == 0.0:
        log2_p = math.log2(2.0 * num) - n
        p_val = 2.0 ** log2_p if log2_p > -1020 else 1e-308
    return float(p_val)


def mcnemar_power_note(n_discordant: int, n_test: int, alpha: float = 0.05) -> Dict[str, Any]:
    """
    Computes exact minimum detectable effect for an exact two-sided McNemar test
    given observed discordant pairs `n_discordant` out of `n_test` test observations.
    """
    if n_discordant == 0 or n_test <= 0:
        return {
            "discordant_pairs": int(n_discordant),
            "detectable_at_alpha_0_05": False,
            "min_wins_for_p_lt_0_05": None,
            "min_net_correct_diff_for_p_lt_0_05": None,
            "min_detectable_acc_diff_pp_at_alpha_0_05": None,
            "min_acc_diff_pp_for_80pct_power": None,
        }

    # Find smallest k_high > n/2 such that exact two-sided p < alpha
    k_crit = None
    for k in range((n_discordant // 2) + 1, n_discordant + 1):
        if _exact_binom_two_sided(k, n_discordant) < alpha:
            k_crit = k
            break

    if k_crit is None:
        return {
            "discordant_pairs": int(n_discordant),
            "detectable_at_alpha_0_05": False,
            "min_wins_for_p_lt_0_05": None,
            "min_net_correct_diff_for_p_lt_0_05": None,
            "min_detectable_acc_diff_pp_at_alpha_0_05": None,
            "min_acc_diff_pp_for_80pct_power": None,
        }

    net_crit = 2 * k_crit - n_discordant
    mde_pp = round((net_crit / n_test) * 100.0, 2)

    # Exact binomial power curve: smallest true discordant win-prob p_true > 0.5 with P(X >= k_crit) >= 0.80
    p_80 = None
    for step in range(501, 1000):
        p_t = step / 1000.0
        power = sum(
            math.comb(n_discordant, i) * (p_t ** i) * ((1.0 - p_t) ** (n_discordant - i))
            for i in range(k_crit, n_discordant + 1)
        )
        if power >= 0.80:
            p_80 = p_t
            break
    mde_80_pp = round((((2.0 * p_80 - 1.0) * n_discordant) / n_test) * 100.0, 2) if p_80 is not None else None

    return {
        "discordant_pairs": int(n_discordant),
        "detectable_at_alpha_0_05": True,
        "min_wins_for_p_lt_0_05": int(k_crit),
        "min_net_correct_diff_for_p_lt_0_05": int(net_crit),
        "min_detectable_acc_diff_pp_at_alpha_0_05": mde_pp,
        "min_acc_diff_pp_for_80pct_power": mde_80_pp,
    }


def mcnemar_exact_two_sided(
    y_true: List[int],
    pred_first: List[int],
    pred_second: List[int],
) -> Dict[str, Any]:
    """
    Exact two-sided McNemar test comparing `pred_first` (target model) vs `pred_second` (baseline).
    `first_only_correct` = target right & baseline wrong; `second_only_correct` = baseline right & target wrong.
    """
    a = sum(1 for yt, p1, p2 in zip(y_true, pred_first, pred_second) if (p1 == yt) and (p2 != yt))
    b = sum(1 for yt, p1, p2 in zip(y_true, pred_first, pred_second) if (p1 != yt) and (p2 == yt))
    n = a + b
    p_val = _exact_binom_two_sided(min(a, b), n)
    return {
        "first_only_correct": int(a),
        "second_only_correct": int(b),
        "discordant_pairs": int(n),
        "p_value": float(p_val),
        "p_value_str": _fmt_p(p_val),
        "power_note": mcnemar_power_note(n, len(y_true)),
    }


def apply_holm_correction(mcnemar_dict: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Applies Holm-Bonferroni step-down family-wise correction across all paired comparisons."""
    keys = list(mcnemar_dict.keys())
    m = len(keys)
    order = sorted(keys, key=lambda k: mcnemar_dict[k]["p_value"])
    running_max = 0.0
    adjusted: Dict[str, float] = {}
    for rank, k in enumerate(order):
        raw_p = mcnemar_dict[k]["p_value"]
        adj_p = min(1.0, raw_p * (m - rank))
        running_max = max(running_max, adj_p)
        adjusted[k] = running_max
    for k in keys:
        mcnemar_dict[k]["p_value_holm"] = float(adjusted[k])
        mcnemar_dict[k]["p_value_holm_str"] = _fmt_p(adjusted[k])
        mcnemar_dict[k]["significant_holm_0_05"] = bool(adjusted[k] < 0.05)
    return mcnemar_dict


def extract_rdap_features_from_raw(rdap_record: Dict[str, Any]) -> Dict[str, float]:
    """
    Pure function extracting Block C RDAP age features strictly from `age_at_seen_days`
    in a persisted raw RDAP JSON record. Accepts NO class label parameter by design.
    """
    outcome = rdap_record.get("outcome")
    raw_age = rdap_record.get("age_at_seen_days")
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
    """Extracts disjoint Blocks A, B, and C without ever receiving the class label."""
    fdict = extract_features_dict(url)
    row: Dict[str, float] = {k: float(fdict[k]) for k in BLOCK_A_URL_LEXICAL}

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

    row.update(extract_rdap_features_from_raw(rdap_record))
    return row


def _safe_filename(registrable: str) -> str:
    return registrable.replace("/", "_").replace(":", "_") + ".json"


def build_feature_table(use_full_url: bool = False) -> pd.DataFrame:
    prov = json.loads((RESULTS_DIR / "domains_provenance.json").read_text(encoding="utf-8"))
    rows: List[Dict[str, Any]] = []
    for item in prov["domains"]:
        reg = item["registrable_domain"]
        raw_path = RDAP_RAW_DIR / _safe_filename(reg)
        if not raw_path.is_file():
            raise FileNotFoundError(f"Missing raw RDAP file for {reg}: {raw_path}")
        rdap_rec = json.loads(raw_path.read_text(encoding="utf-8"))

        if use_full_url:
            eval_url = item["url_raw"]
            eval_host = item["host"]
        else:
            eval_url = item["url"]  # Strict root-domain normalization: https://<registrable_domain>/
            eval_host = reg
            assert eval_url == f"https://{reg}/", f"Non-root URL in primary mode: {eval_url}"

        feats = extract_row_features(eval_url, eval_host, reg, rdap_rec)
        feats["registrable_domain"] = reg
        feats["sld_family"] = item["sld_family"]
        feats["source"] = item["source"]
        feats["feed_timestamp_utc"] = item["feed_timestamp_utc"]
        feats["first_seen_cohort"] = item["first_seen_cohort"]
        feats["cohort_split"] = item["cohort_split"]
        feats["label"] = int(item["label"])
        feats["rdap_outcome"] = rdap_rec["outcome"]
        feats["age_at_query_days"] = rdap_rec.get("age_at_query_days")
        rows.append(feats)
    return pd.DataFrame(rows)


def verify_split_integrity(df: pd.DataFrame) -> Dict[str, Any]:
    train_df = df[df["cohort_split"] == "train"]
    test_df = df[df["cohort_split"] == "test"]
    tr_regs = set(train_df["registrable_domain"])
    te_regs = set(test_df["registrable_domain"])
    tr_fams = set(train_df["sld_family"])
    te_fams = set(test_df["sld_family"])
    assert len(tr_regs & te_regs) == 0, "Domain overlap detected"
    assert len(tr_fams & te_fams) == 0, "SLD family overlap detected"
    tr_max_ts = str(train_df["feed_timestamp_utc"].max())
    te_min_ts = str(test_df["feed_timestamp_utc"].min())
    assert tr_max_ts < te_min_ts, f"Temporal violation: {tr_max_ts} >= {te_min_ts}"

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
        "train_biweekly_cohorts": sorted(train_df["first_seen_cohort"].unique().tolist()),
        "test_biweekly_cohorts": sorted(test_df["first_seen_cohort"].unique().tolist()),
    }


def _build_pipe(params: Dict[str, Any], seed: int = RANDOM_SEED) -> Pipeline:
    return Pipeline(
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


def _tune_and_fit_model(
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    seed: int = RANDOM_SEED,
) -> Tuple[Pipeline, Dict[str, Any], float]:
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
            pipe = _build_pipe(params, seed=seed)
            pipe.fit(X_train.iloc[tr_idx], y_tr)
            preds = pipe.predict(X_train.iloc[va_idx])
            fold_f1s.append(float(f1_score(y_va, preds, zero_division=0)))
        mean_f1 = float(np.mean(fold_f1s)) if fold_f1s else 0.0
        if mean_f1 > best_cv_f1:
            best_cv_f1 = mean_f1
            best_params = params

    final_pipe = _build_pipe(best_params, seed=seed)
    final_pipe.fit(X_train, y_train)
    return final_pipe, best_params, round(best_cv_f1, 4)


def compute_classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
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
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
    }
    if len(set(y_true.tolist())) > 1:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_prob)), 4)
        out["pr_auc"] = round(float(average_precision_score(y_true, y_prob)), 4)
    return out


def evaluate_regime(df: pd.DataFrame, regime_name: str, run_shuffles: bool = True) -> Dict[str, Any]:
    train_df = df[df["cohort_split"] == "train"].reset_index(drop=True)
    test_df = df[df["cohort_split"] == "test"].reset_index(drop=True)

    y_train = train_df["label"].to_numpy(dtype=int)
    y_test = test_df["label"].to_numpy(dtype=int)
    groups_train = train_df["first_seen_cohort"].to_numpy()

    model_results: Dict[str, Any] = {}
    preds_by_model: Dict[str, List[int]] = {}
    best_params_by_model: Dict[str, Dict[str, Any]] = {}

    for mname, feat_cols in MODEL_FEATURE_SETS.items():
        pipe, best_params, best_cv_f1 = _tune_and_fit_model(
            train_df[feat_cols], y_train, groups_train, seed=RANDOM_SEED
        )
        y_pred = pipe.predict(test_df[feat_cols])
        y_prob = pipe.predict_proba(test_df[feat_cols])[:, 1]
        preds_by_model[mname] = y_pred.tolist()
        best_params_by_model[mname] = best_params

        m_metrics = compute_classification_metrics(y_test, y_pred, y_prob)
        m_metrics["n_features"] = len(feat_cols)
        m_metrics["best_hyperparams_train_cv"] = best_params
        m_metrics["train_cohort_cv_f1"] = best_cv_f1
        model_results[mname] = m_metrics

    # Exact two-sided McNemar comparisons: C vs A, D vs B, D vs A, D vs C (with Holm m=4 adjustment)
    y_test_list = y_test.tolist()
    mcnemar_pairs = apply_holm_correction(
        {
            "C_vs_A": mcnemar_exact_two_sided(y_test_list, preds_by_model["C_url_plus_rdap_age"], preds_by_model["A_url_lexical"]),
            "D_vs_B": mcnemar_exact_two_sided(y_test_list, preds_by_model["D_full_url_sim_rdap"], preds_by_model["B_url_plus_domain_sim"]),
            "D_vs_A": mcnemar_exact_two_sided(y_test_list, preds_by_model["D_full_url_sim_rdap"], preds_by_model["A_url_lexical"]),
            "D_vs_C": mcnemar_exact_two_sided(y_test_list, preds_by_model["D_full_url_sim_rdap"], preds_by_model["C_url_plus_rdap_age"]),
        }
    )

    # 20-repeat RDAP-age shuffle control for C and D (isolating pure age-association effect using fixed tuned hyperparams)
    shuffle_control: Dict[str, Any] = {}
    if run_shuffles:
        shuffle_seeds = [RANDOM_SEED] + list(range(100, 100 + N_SHUFFLE_REPEATS - 1))
        for mname in ("C_url_plus_rdap_age", "D_full_url_sim_rdap"):
            feat_cols = MODEL_FEATURE_SETS[mname]
            shuf_accs, shuf_f1s, shuf_recs, shuf_fprs, shuf_aucs = [], [], [], [], []
            seed42_mcnemar = None
            for idx, s in enumerate(shuffle_seeds):
                rng = np.random.default_rng(s)
                tr_shuf = train_df[feat_cols].copy()
                te_shuf = test_df[feat_cols].copy()
                perm_tr = rng.permutation(len(tr_shuf))
                perm_te = rng.permutation(len(te_shuf))
                for col in BLOCK_C_RDAP_AGE:
                    tr_shuf[col] = tr_shuf[col].to_numpy()[perm_tr]
                    te_shuf[col] = te_shuf[col].to_numpy()[perm_te]

                pipe_s = _build_pipe(best_params_by_model[mname], seed=RANDOM_SEED)
                pipe_s.fit(tr_shuf, y_train)
                p_s = pipe_s.predict(te_shuf)
                pr_s = pipe_s.predict_proba(te_shuf)[:, 1]
                ms = compute_classification_metrics(y_test, p_s, pr_s)
                shuf_accs.append(ms["accuracy"])
                shuf_f1s.append(ms["f1"])
                shuf_recs.append(ms["recall"])
                shuf_fprs.append(ms["fpr"])
                shuf_aucs.append(ms.get("roc_auc", 0.0))
                if idx == 0:
                    seed42_mcnemar = mcnemar_exact_two_sided(y_test_list, preds_by_model[mname], p_s.tolist())

            real_m = model_results[mname]
            shuffle_control[mname] = {
                "n_shuffles": N_SHUFFLE_REPEATS,
                "hyperparams_held_fixed_to_real_train_cv": best_params_by_model[mname],
                "real_accuracy": real_m["accuracy"],
                "real_f1": real_m["f1"],
                "real_roc_auc": real_m.get("roc_auc"),
                "shuffled_accuracy_mean": round(float(np.mean(shuf_accs)), 4),
                "shuffled_accuracy_std": round(float(np.std(shuf_accs)), 4),
                "shuffled_f1_mean": round(float(np.mean(shuf_f1s)), 4),
                "shuffled_f1_std": round(float(np.std(shuf_f1s)), 4),
                "shuffled_recall_mean": round(float(np.mean(shuf_recs)), 4),
                "shuffled_fpr_mean": round(float(np.mean(shuf_fprs)), 4),
                "shuffled_roc_auc_mean": round(float(np.mean(shuf_aucs)), 4),
                "shuffled_roc_auc_std": round(float(np.std(shuf_aucs)), 4),
                "delta_accuracy_real_minus_shuffled": round(real_m["accuracy"] - float(np.mean(shuf_accs)), 4),
                "delta_f1_real_minus_shuffled": round(real_m["f1"] - float(np.mean(shuf_f1s)), 4),
                "delta_roc_auc_real_minus_shuffled": round((real_m.get("roc_auc") or 0.0) - float(np.mean(shuf_aucs)), 4),
                "mcnemar_real_vs_shuffled_seed42": seed42_mcnemar,
            }

    # Misleading-age subgroup breakdown on Test set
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
        "mcnemar_exact_tests_holm": mcnemar_pairs,
        "rdap_age_shuffle_control": shuffle_control,
        "test_subgroups": subgroups,
    }


def _render_report(metrics: Dict[str, Any]) -> str:
    cw = metrics["collection_window"]
    rd = metrics["rdap_summary"]
    ab = rd["age_distribution_and_balance"]
    gate = ab["preregistered_balance_gate"]
    sp = metrics["split_integrity"]
    prim = metrics["evaluations"][PRIMARY_REGIME]
    sec_cc = metrics["evaluations"][SECONDARY_COMPLETE_CASE_REGIME]
    sec_full = metrics["evaluations"][SECONDARY_FULL_URL_REGIME]

    lines = [
        "# E2 v3.1 Report — Pre-Registered Real Live RDAP Infrastructure Forensics (4-Model Ablation)",
        "",
        f"**Generated UTC:** `{metrics['generated_utc']}`  ",
        f"**Pre-Registration Lock:** `research/e2_v3_1/PREREGISTRATION.md` (`SHA-256: {metrics['preregistration_sha256']}`)  ",
        f"**Fixed Domain Collection Window:** `{cw['window_start_utc']}` → `{cw['window_end_utc']}`  ",
        f"**Live RDAP Query Window:** `{rd['rdap_query_window']['start_utc']}` → `{rd['rdap_query_window']['end_utc']}` (`{rd['rdap_query_window']['elapsed_sec']}s`)  ",
        f"**Primary URL Representation:** Root-domain normalized (`https://<registrable_domain>/` for BOTH classes)  ",
        f"**Primary Age Feature:** `age_at_seen_days = (feed_timestamp_utc - registration_date_utc) / 86400`  ",
        f"**Primary Regime:** `{PRIMARY_REGIME}` (missing RDAP kept as explicit state `rdap_age_missing=1` + train-only median imputation)  ",
        f"**Temporal Cutoff:** `{cw['temporal_cutoff_utc']}` (`Train`: `n = {sp['train_n']}`; `Test`: `n = {sp['test_n']}`; `0` domain overlap; `0` SLD-family overlap).",
        "",
        "---",
        "",
        "## 1. Differences from E2 v3 (Fixes Applied)",
        "1. **External Pre-Registration Lock:** Locked `PREREGISTRATION.md` + `PREREGISTRATION.sha256` with UTC timestamp BEFORE any data collection.",
        "2. **Eliminated Feed-Structure / Path Confounding:** Normalized EVERY URL in BOTH classes to `https://<registrable_domain>/` in the primary evaluation (with raw full-URL sensitivity reported separately in Section 5).",
        "3. **Eliminated Train/Test Source & Age-Shift Confounding:** Used the **exact same sources** in both Train and Test (`PhishTank` for phishing; 50% `Tranco Top-100k x HN Story` + 50% HTTPS-verified `Show HN` for legitimate) within a tight temporal window (`2026-10-01` → `2026-12-06`, cutoff `2026-11-18`), enforced by a pre-registered age-distribution-balance gate.",
        "4. **Point-of-Sighting Age (`age_at_seen`):** Switched primary age feature from `age_at_query` to `age_at_seen = feed_timestamp - registration_date` with an explicit post-feed re-registration guard (`> 2 days` treated as missing).",
        "5. **Increased Statistical Power + Holm Correction + Power Note:** Scaled from `n = 500` (`Test = 200`) to `n = " + str(sp["train_n"] + sp["test_n"]) + "` (`Test = " + str(sp["test_n"]) + "`), added Holm-Bonferroni correction (`m = 4`), explicit minimum-detectable-effect power notes, and `20`-repeat RDAP-age shuffle controls.",
        "",
        "---",
        "",
        "## 2. Pre-Modeling Age Distribution (`age_at_seen_days`) & Balance Gate",
        f"**Pre-Registered Age-Balance Gate (`|Δ share| <= 0.20` and consistent median direction):** **`{'PASSED' if gate['all_gates_passed'] else 'FAILED'}`**",
        "",
        "| Class × Source × Split | Observed `n` | Median `age_at_seen` (d) | Share `<= 365d` | Share `> 1095d` |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for k, v in ab["by_class_source_split_seen"].items():
        sh_y = f"{v['share_le_365d']*100:.1f}% ({v['n_le_365d']})" if v["share_le_365d"] is not None else "N/A"
        sh_o = f"{v['share_gt_1095d']*100:.1f}% ({v['n_gt_1095d']})" if v["share_gt_1095d"] is not None else "N/A"
        lines.append(f"| `{k}` | {v['n_observed']} | {v['median_days']} | {sh_y} | {sh_o} |")

    lines += [
        "",
        "| Class × Split (Combined) | Observed `n` | Median `age_at_seen` (d) | Median `age_at_query` (d) | Share `<= 365d` | Share `> 1095d` |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for k, v in ab["by_class_split_seen"].items():
        vq = ab["by_class_split_query"].get(k, {})
        sh_y = f"{v['share_le_365d']*100:.1f}%" if v["share_le_365d"] is not None else "N/A"
        sh_o = f"{v['share_gt_1095d']*100:.1f}%" if v["share_gt_1095d"] is not None else "N/A"
        lines.append(f"| `{k}` | {v['n_observed']} | {v['median_days']} | {vq.get('median_days')} | {sh_y} | {sh_o} |")

    lines += [
        "",
        "---",
        "",
        f"## 3. Live RDAP Query Outcome Accounting (`n = {rd['total_domains_queried']}` Domains)",
        f"Total backoff retries executed: **`{rd['total_retries']}`** across **`{rd['domains_with_retries']}`** domains.",
        "",
        "| RDAP Outcome | Overall | Legit Train | Legit Test | Phish Train | Phish Test |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    all_outc = sorted(
        set(rd["outcomes_overall"].keys())
        | {"success", "missing_registration_date", "post_feed_reregistration", "rate_limited", "unsupported_tld", "timeout", "not_registered", "http_error"}
    )
    obcs = rd["outcomes_by_class_split"]
    for outc in all_outc:
        lines.append(
            f"| `{outc}` | {rd['outcomes_overall'].get(outc, 0)} | "
            f"{obcs.get('legitimate|train', {}).get(outc, 0)} | "
            f"{obcs.get('legitimate|test', {}).get(outc, 0)} | "
            f"{obcs.get('phishing|train', {}).get(outc, 0)} | "
            f"{obcs.get('phishing|test', {}).get(outc, 0)} |"
        )

    def _section_for_regime(reg_data: Dict[str, Any], heading: str) -> List[str]:
        out = [
            "",
            "---",
            "",
            f"## {heading} (`Train n = {reg_data['train_n']}`, `Test n = {reg_data['test_n']}`)",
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
            "### Exact Two-Sided McNemar Tests (Unadjusted + Holm-Bonferroni `m = 4`) & Power Notes",
            "| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant (`n`) | Unadjusted `p` | Holm-Adjusted `p` | Min Detectable ΔAcc (`α=0.05` / `80% power`) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
        for cname, mc in reg_data["mcnemar_exact_tests_holm"].items():
            pn = mc["power_note"]
            mde_str = (
                f"{pn['min_detectable_acc_diff_pp_at_alpha_0_05']} pp / {pn['min_acc_diff_pp_for_80pct_power']} pp"
                if pn["detectable_at_alpha_0_05"]
                else "underpowered (n < 6)"
            )
            out.append(
                f"| `{cname}` | {mc['first_only_correct']} | {mc['second_only_correct']} | {mc['discordant_pairs']} | "
                f"`{mc['p_value_str']}` | `{mc['p_value_holm_str']}` | {mde_str} |"
            )
        return out

    lines += _section_for_regime(prim, "4. Primary Evaluation — Root-Domain URLs, All Rows Kept (Missing RDAP as State)")
    lines += _section_for_regime(sec_cc, "5A. Secondary Sensitivity — Root-Domain URLs, Complete-Case (Missing RDAP Excluded)")
    lines += _section_for_regime(sec_full, "5B. Secondary Sensitivity — Full Unnormalized Feed URLs, All Rows Kept")

    # 20-repeat shuffle control
    lines += [
        "",
        "---",
        "",
        f"## 6. RDAP-Age Shuffle Control (Primary Regime, `{N_SHUFFLE_REPEATS}` Shuffles)",
        "| Model | Real Acc | Shuffled Acc (Mean ± Std) | Δ Acc | Real F1 | Shuffled F1 (Mean ± Std) | Real AUC | Shuffled AUC (Mean ± Std) | McNemar Real vs Shuf (seed=42) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mname, sc in prim["rdap_age_shuffle_control"].items():
        mc = sc["mcnemar_real_vs_shuffled_seed42"]
        lines.append(
            f"| `{mname}` | {sc['real_accuracy']*100:.2f}% | {sc['shuffled_accuracy_mean']*100:.2f}% ± {sc['shuffled_accuracy_std']*100:.2f}% | "
            f"{sc['delta_accuracy_real_minus_shuffled']*100:+.2f} pp | {sc['real_f1']:.4f} | "
            f"{sc['shuffled_f1_mean']:.4f} ± {sc['shuffled_f1_std']:.4f} | {sc['real_roc_auc']:.4f} | "
            f"{sc['shuffled_roc_auc_mean']:.4f} ± {sc['shuffled_roc_auc_std']:.4f} | "
            f"`p = {mc['p_value_str']}` (`a={mc['first_only_correct']}, b={mc['second_only_correct']}, n={mc['discordant_pairs']}`) |"
        )

    # Misleading-age subgroups
    sg_rl = prim["test_subgroups"]["recent_legitimate_le_365d"]
    sg_op = prim["test_subgroups"]["old_phishing_gt_3yr"]
    sg_el = prim["test_subgroups"]["established_legitimate_gt_365d"]
    sg_yp = prim["test_subgroups"]["young_phishing_le_3yr"]
    sg_ms = prim["test_subgroups"]["missing_rdap_all"]

    lines += [
        "",
        "---",
        "",
        "## 7. Adversarial / Misleading-Age Subgroup Breakdown (Primary Test Set)",
        f"| Model | Recent Legit `<= 365d` FPR (`n={sg_rl['n']}`) | Old Phish `> 3yr` Recall (`n={sg_op['n']}`) | Est. Legit `> 365d` FPR (`n={sg_el['n']}`) | Young Phish `<= 3yr` Recall (`n={sg_yp['n']}`) | Missing-RDAP Acc (`n={sg_ms['n']}`) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mname in MODEL_FEATURE_SETS:
        rl = sg_rl["per_model"][mname]
        op = sg_op["per_model"][mname]
        el = sg_el["per_model"][mname]
        yp = sg_yp["per_model"][mname]
        ms = sg_ms["per_model"][mname]
        rl_s = f"{rl['fpr']*100:.1f}% ({rl['fp']}/{sg_rl['n']}) `{rl['fpr_ci95']}`" if sg_rl["n"] else "N/A"
        op_s = f"{op['recall']*100:.1f}% ({op['tp']}/{sg_op['n']}) `{op['recall_ci95']}`" if sg_op["n"] else "N/A"
        el_s = f"{el['fpr']*100:.1f}% ({el['fp']}/{sg_el['n']})" if sg_el["n"] else "N/A"
        yp_s = f"{yp['recall']*100:.1f}% ({yp['tp']}/{sg_yp['n']})" if sg_yp["n"] else "N/A"
        ms_s = f"{ms['accuracy']*100:.1f}% ({ms['correct']}/{sg_ms['n']}) `{ms['accuracy_ci95']}`" if sg_ms["n"] else "N/A"
        lines.append(f"| `{mname}` | {rl_s} | {op_s} | {el_s} | {yp_s} | {ms_s} |")

    lines += [
        "",
        "---",
        "",
        "## 8. Honest Interpretation, Power Boundaries & Limitations",
        "- **Statistical Interpretation Discipline:** Any comparison with Holm-adjusted `p >= 0.05` is interpreted as **not statistically distinguishable from zero at this sample size and discordant-pair count** (bounded by the reported 95% Wilson CIs and minimum-detectable-effect power column), never as proof of zero effect.",
        "- **Feed & Source Bias:** PhishTank reflects user-submitted phishing sites that remain online through community verification; `Tranco × HN Story` and `Show HN` reflect developer/technology-oriented web domains. Root-domain normalization eliminates URL path/query structural leakage between feeds, while the full-URL sensitivity table (Section 5B) quantifies how much additional signal comes from full paths.",
        "- **RDAP Coverage & Redaction:** Non-RDAP ccTLDs (`unsupported_tld`), taken-down phishing domains (`not_registered`), post-feed re-registrations (`post_feed_reregistration`), and registry rate limits (`rate_limited`) create incomplete RDAP coverage; comparing Section 4 (all rows kept with missingness flag) vs. Section 5A (complete-case) isolates whether gains come from observed domain ages or from missingness patterns.",
    ]
    return "\n".join(lines) + "\n"


def run_e2_v3_1(enforce_balance_gate: bool = True) -> Dict[str, Any]:
    prereg_path = CODE_DIR / "PREREGISTRATION.md"
    prereg_sha_path = CODE_DIR / "PREREGISTRATION.sha256"
    actual_prereg_sha = hashlib.sha256(prereg_path.read_bytes()).hexdigest()
    recorded_prereg_sha = prereg_sha_path.read_text(encoding="utf-8").splitlines()[0].split()[0]
    assert actual_prereg_sha == recorded_prereg_sha, "PREREGISTRATION.md hash mismatch!"

    prov = json.loads((RESULTS_DIR / "domains_provenance.json").read_text(encoding="utf-8"))
    rdap_summary = json.loads((RESULTS_DIR / "rdap_summary.json").read_text(encoding="utf-8"))

    gate = rdap_summary["age_distribution_and_balance"]["preregistered_balance_gate"]
    if enforce_balance_gate and not gate["all_gates_passed"]:
        raise RuntimeError(
            f"Pre-registered age-distribution-balance gate FAILED before modeling! Checks: {json.dumps(gate['checks'], indent=2)}"
        )

    df_root = build_feature_table(use_full_url=False)
    split_info = verify_split_integrity(df_root)

    eval_primary = evaluate_regime(df_root, PRIMARY_REGIME, run_shuffles=True)

    df_complete = df_root[df_root["rdap_age_missing"] == 0.0].reset_index(drop=True)
    eval_complete = evaluate_regime(df_complete, SECONDARY_COMPLETE_CASE_REGIME, run_shuffles=False)

    df_full_url = build_feature_table(use_full_url=True)
    eval_full_url = evaluate_regime(df_full_url, SECONDARY_FULL_URL_REGIME, run_shuffles=False)

    metrics: Dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "experiment": "E2_v3_1_preregistered_real_rdap_4model_ablation",
        "preregistration_sha256": actual_prereg_sha,
        "primary_evaluation_mode": PRIMARY_REGIME,
        "secondary_complete_case_mode": SECONDARY_COMPLETE_CASE_REGIME,
        "secondary_full_url_mode": SECONDARY_FULL_URL_REGIME,
        "classifier_config": {
            "family": "RandomForestClassifier + SimpleImputer(strategy='median') Pipeline",
            "random_seed": RANDOM_SEED,
            "hyperparameter_grid_size": len(HYPERPARAM_GRID),
            "cv_strategy": "StratifiedGroupKFold grouped by biweekly first_seen_cohort (Train ONLY)",
            "scoring": "f1",
            "multiple_comparison_correction": "Holm-Bonferroni (m=4)",
            "shuffle_control_repeats": N_SHUFFLE_REPEATS,
            "feature_blocks": {
                "Block_A_url_lexical": BLOCK_A_URL_LEXICAL,
                "Block_B_domain_lexical_similarity": BLOCK_B_DOMAIN_SIMILARITY,
                "Block_C_rdap_registration_age_at_seen": BLOCK_C_RDAP_AGE,
            },
        },
        "collection_window": prov["collection_window"],
        "sources": prov["sources"],
        "rdap_summary": rdap_summary,
        "split_integrity": split_info,
        "evaluations": {
            PRIMARY_REGIME: eval_primary,
            SECONDARY_COMPLETE_CASE_REGIME: eval_complete,
            SECONDARY_FULL_URL_REGIME: eval_full_url,
        },
    }

    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "E2_V3_1_REPORT.md").write_text(_render_report(metrics), encoding="utf-8")

    print(f"[✓] Saved {RESULTS_DIR / 'metrics.json'} and {RESULTS_DIR / 'E2_V3_1_REPORT.md'}")
    for mname, md in eval_primary["models"].items():
        print(
            f"    [Primary Root] {mname:24s} | Acc={md['accuracy']*100:5.2f}% | F1={md['f1']:.4f} | "
            f"Rec={md['recall']*100:5.2f}% | FPR={md['fpr']*100:5.2f}% | AUC={md.get('roc_auc', 0):.4f}"
        )
    print("    [Primary Holm-McNemar]:")
    for k, mc in eval_primary["mcnemar_exact_tests_holm"].items():
        print(
            f"      {k}: a={mc['first_only_correct']}, b={mc['second_only_correct']}, n={mc['discordant_pairs']} | "
            f"raw p={mc['p_value_str']} | Holm p={mc['p_value_holm_str']}"
        )
    return metrics


if __name__ == "__main__":
    run_e2_v3_1()
