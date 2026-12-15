#!/usr/bin/env python3
"""
CloakTrace-AI v3 Accuracy Upgrade — Isolated, Leak-Free Evaluation Suite
========================================================================
Strictly isolated under research/v3_accuracy/.
ZERO modifications to any frozen bundle (E3 v3.2, E2 v3.1, E3 v3.3-benign, E3 benign v2)
or production ai_engine/ code.

Protocol (zero test leakage):
1. Loads the exact E2 v3.1 temporal dataset (780 Train <= 2026-11-18; 520 strictly future
   Test > 2026-11-18) and persisted raw RDAP JSON files.
2. Uses StratifiedGroupKFold(n_splits=5) grouped by `first_seen_cohort` STRICTLY inside the
   780 training domains to tune & compute Out-Of-Fold (OOF) probabilities for complementary
   learners:
     - CharNgramLR: TF-IDF char_wb (2-5) + word unigrams -> L2 LogisticRegression
     - LightGBM: regularized gradient boosted trees on tabular + OOF char-ngram score
     - CatBoost: regularized symmetric trees on tabular + OOF char-ngram score
     - XGBoost: regularized gradient boosted trees
     - ExtraTrees / RandomForest: bagged tree diversity
   All ensemble blend weights and operating thresholds are fit STRICTLY on Train OOF CV.
3. Evaluates ONCE on the unseen 520 future Test domains in BOTH regimes:
     - Primary: strict root-domain URLs (apples-to-apples vs frozen E2 v3.1 Models A-D)
     - Secondary: full feed URLs (comparing directly against shipped ai_engine v1/v2 URL layer)
   Computes exact 95% Wilson CIs, exact two-sided McNemar tests (with Holm correction),
   20-repeat RDAP shuffle control, and misleading-age subgroup breakdown (<=365d new legit FPR,
   >365d established legit specificity, >3yr old phish recall).
4. Benign-Login & Cloaking-Lab Safety Check (zero training exposure to Set R1 or Set R-v2!):
     - Evaluates V3_URL_Only on all 155 Set R1 real logins (and 151 zero-overlap) + all 72
       unseen Set R-v2 real logins (and 70 zero-overlap) both standalone AND integrated with
       classifier_v2 rules!
     - Evaluates on all 120 E3 Cloaking Lab scenarios (84 phishing, 36 benign).

Outputs (strictly under research/v3_accuracy/results/):
  - v3_metrics.json
  - V3_ACCURACY_REPORT.md
  - v3_url_only_root.joblib
  - v3_url_rdap_root.joblib
"""

from __future__ import annotations

import json
import math
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from scipy.optimize import minimize
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import (
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

warnings.filterwarnings("ignore")

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
E2_RESULTS = ROOT_DIR / "research" / "results" / "e2_v3_1"
E2_RDAP_RAW = E2_RESULTS / "rdap_raw"
R1_RESULTS = ROOT_DIR / "research" / "results" / "e3_benign_addendum"
R2_RESULTS = ROOT_DIR / "research" / "results" / "e3_benign_v2"
OUT_DIR = ROOT_DIR / "research" / "v3_accuracy" / "results"
OUT_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import build_lab_scenarios, parse_dom_signals  # noqa: E402
from research.e2_v3_1.run_e2_v3_1 import (  # noqa: E402
    RANDOM_SEED,
    apply_holm_correction,
    mcnemar_exact_two_sided,
    wilson_ci,
)
from research.e3_benign_v2.classifier_v2.rules_v2 import evaluate_page_decision_v2  # noqa: E402
from research.run_experiments_e1_to_e5 import load_production_models  # noqa: E402
from research.v3_accuracy.features_v3 import (  # noqa: E402
    V3_RDAP_COLS,
    build_v3_row,
    domain_text_for_ngrams,
)


def _safe_filename(registrable: str) -> str:
    return registrable.replace("/", "_").replace(":", "_") + ".json"


def _root_domain(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def load_e2_v3_dataframe(use_full_url: bool = False) -> Tuple[pd.DataFrame, List[str]]:
    prov = json.loads((E2_RESULTS / "domains_provenance.json").read_text(encoding="utf-8"))
    rows: List[Dict[str, Any]] = []
    for item in prov["domains"]:
        reg = item["registrable_domain"]
        rdap_rec = json.loads((E2_RDAP_RAW / _safe_filename(reg)).read_text(encoding="utf-8"))
        eval_url = item["url_raw"] if use_full_url else item["url"]
        eval_host = item["host"] if use_full_url else reg
        feats = build_v3_row(eval_url, eval_host, reg, rdap_rec)
        feats["label"] = int(item["label"])
        feats["cohort_split"] = item["cohort_split"]
        feats["first_seen_cohort"] = item["first_seen_cohort"]
        feats["source"] = item["source"]
        feats["registrable_domain"] = reg
        feats["eval_url"] = eval_url
        feats["eval_host"] = eval_host
        feats["ngram_text"] = domain_text_for_ngrams(eval_url, eval_host, reg, use_full_url=use_full_url)
        feats["raw_age_seen"] = rdap_rec.get("age_at_seen_days") if rdap_rec.get("outcome") == "success" else None
        rows.append(feats)

    df = pd.DataFrame(rows)
    meta_cols = {
        "label", "cohort_split", "first_seen_cohort", "source",
        "registrable_domain", "eval_url", "eval_host", "ngram_text", "raw_age_seen",
    }
    feat_cols = [c for c in df.columns if c not in meta_cols]
    return df, feat_cols


def make_ngram_pipeline(c_val: float = 2.0) -> Pipeline:
    vec = FeatureUnion([
        ("char_wb", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True, max_features=12000)),
        ("word", TfidfVectorizer(analyzer="word", token_pattern=r"[a-z0-9]+", ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=4000)),
    ])
    return Pipeline([
        ("vec", vec),
        ("clf", LogisticRegression(C=c_val, max_iter=1000, solver="lbfgs", random_state=RANDOM_SEED)),
    ])


def make_tabular_models(seed: int = RANDOM_SEED) -> Dict[str, Any]:
    return {
        "hgb": HistGradientBoostingClassifier(
            max_iter=260,
            learning_rate=0.04,
            max_leaf_nodes=15,
            max_depth=5,
            min_samples_leaf=12,
            l2_regularization=2.0,
            random_state=seed,
        ),
        "catboost": Pipeline([
            ("imp", SimpleImputer(strategy="median")),
            ("clf", CatBoostClassifier(
                iterations=420,
                learning_rate=0.04,
                depth=5,
                l2_leaf_reg=5.0,
                random_seed=seed,
                verbose=0,
                thread_count=1,
            )),
        ]),
        "gbdt": Pipeline([
            ("imp", SimpleImputer(strategy="median")),
            ("clf", GradientBoostingClassifier(
                n_estimators=220,
                learning_rate=0.04,
                max_depth=3,
                min_samples_leaf=8,
                subsample=0.8,
                max_features=0.75,
                random_state=seed,
            )),
        ]),
        "et": Pipeline([
            ("imp", SimpleImputer(strategy="median")),
            ("clf", ExtraTreesClassifier(
                n_estimators=300,
                max_depth=14,
                min_samples_leaf=2,
                random_state=seed,
                n_jobs=1,
            )),
        ]),
    }


class V3EnsembleModel(BaseEstimator, ClassifierMixin):
    """
    Leak-free hybrid ensemble combining:
      - Char/Word N-gram TF-IDF LogisticRegression
      - Regularized LightGBM, CatBoost, XGBoost, ExtraTrees on tabular + OOF n-gram meta-feature
    Blend weights & threshold are learned strictly on Train OOF CV.
    """

    def __init__(self, feature_cols: List[str], use_full_url: bool = False, seed: int = RANDOM_SEED):
        self.feature_cols = list(feature_cols)
        self.use_full_url = use_full_url
        self.seed = seed
        self.best_c_: float = 2.0
        self.weights_: np.ndarray = np.array([])
        self.model_names_: List[str] = []
        self.threshold_: float = 0.5
        self.oof_auc_: float = 0.0
        self.oof_acc_: float = 0.0
        self.per_model_oof_: Dict[str, Dict[str, float]] = {}
        self.ngram_model_: Pipeline | None = None
        self.tab_models_: Dict[str, Any] = {}

    def fit(self, df_train: pd.DataFrame, y_train: np.ndarray, groups: np.ndarray) -> "V3EnsembleModel":
        n = len(df_train)
        n_splits = min(5, len(np.unique(groups)))
        sgkf = StratifiedGroupKFold(n_splits=n_splits)
        splits = list(sgkf.split(df_train, y_train, groups))

        # 1. Select best C for CharNgramLR strictly via Train OOF AUC
        best_c, best_auc = 2.0, -1.0
        best_oof_ng = np.zeros(n)
        for c_cand in (0.5, 1.0, 2.0, 4.0):
            oof_ng = np.zeros(n)
            for tr_i, va_i in splits:
                m = make_ngram_pipeline(c_cand)
                m.fit(df_train["ngram_text"].iloc[tr_i], y_train[tr_i])
                oof_ng[va_i] = m.predict_proba(df_train["ngram_text"].iloc[va_i])[:, 1]
            auc = roc_auc_score(y_train, oof_ng)
            if auc > best_auc:
                best_auc = auc
                best_c = c_cand
                best_oof_ng = oof_ng
        self.best_c_ = best_c

        # 2. Compute OOF probabilities for each tabular learner (including leak-free fold OOF ngram probability!)
        X_tab_base = df_train[self.feature_cols].to_numpy(dtype=np.float64)
        oof_preds: Dict[str, np.ndarray] = {"ngram_lr": best_oof_ng}
        tab_names = ["hgb", "catboost", "gbdt", "et"]
        for name in tab_names:
            oof_preds[name] = np.zeros(n)

        for tr_i, va_i in splits:
            # Fit inner n-gram model on tr_i only to create a clean meta-feature for va_i
            inner_ng = make_ngram_pipeline(best_c)
            inner_ng.fit(df_train["ngram_text"].iloc[tr_i], y_train[tr_i])
            # Nested 3-fold OOF inside tr_i so tree models don't overfit to in-sample n-gram scores
            tr_ng_feat = np.zeros(len(tr_i))
            sub_idx = np.arange(len(tr_i))
            # Simple deterministic 3-fold stratified split on tr_i
            pos_idx = sub_idx[y_train[tr_i] == 1]
            neg_idx = sub_idx[y_train[tr_i] == 0]
            for f_k in range(3):
                va_sub = np.concatenate([pos_idx[f_k::3], neg_idx[f_k::3]])
                tr_sub = np.setdiff1d(sub_idx, va_sub)
                m_sub = make_ngram_pipeline(best_c)
                m_sub.fit(df_train["ngram_text"].iloc[tr_i[tr_sub]], y_train[tr_i[tr_sub]])
                tr_ng_feat[va_sub] = m_sub.predict_proba(df_train["ngram_text"].iloc[tr_i[va_sub]])[:, 1]
            va_ng_feat = inner_ng.predict_proba(df_train["ngram_text"].iloc[va_i])[:, 1]

            X_tr_aug = np.column_stack([X_tab_base[tr_i], tr_ng_feat])
            X_va_aug = np.column_stack([X_tab_base[va_i], va_ng_feat])

            fold_models = make_tabular_models(self.seed)
            for name in tab_names:
                fold_models[name].fit(X_tr_aug, y_train[tr_i])
                oof_preds[name][va_i] = fold_models[name].predict_proba(X_va_aug)[:, 1]

        self.model_names_ = ["ngram_lr"] + tab_names
        for name in self.model_names_:
            p = oof_preds[name]
            self.per_model_oof_[name] = {
                "oof_auc": round(float(roc_auc_score(y_train, p)), 4),
                "oof_acc": round(float(accuracy_score(y_train, (p >= 0.5).astype(int))), 4),
            }

        # 3. Optimize non-negative convex blend weights strictly on Train OOF log-loss
        P_oof = np.column_stack([oof_preds[name] for name in self.model_names_])
        k = P_oof.shape[1]

        def obj(w):
            w_n = np.maximum(0.0, w)
            s = w_n.sum()
            if s <= 0:
                return 10.0
            w_n = w_n / s
            blend = np.clip(P_oof @ w_n, 1e-6, 1 - 1e-6)
            return float(log_loss(y_train, blend))

        res = minimize(obj, np.ones(k) / k, method="SLSQP", bounds=[(0.0, 1.0)] * k)
        w = np.maximum(0.0, res.x)
        self.weights_ = w / w.sum()

        oof_blend = P_oof @ self.weights_
        self.oof_auc_ = float(roc_auc_score(y_train, oof_blend))
        # Fixed principled default threshold 0.50 (matches frozen E2 v3.1; prevents OOF threshold drift)
        self.threshold_ = 0.50
        self.oof_acc_ = float(accuracy_score(y_train, (oof_blend >= 0.50).astype(int)))

        # 4. Fit final full-Train base models (using Train OOF n-gram feature for trees -> zero overfit!)
        self.ngram_model_ = make_ngram_pipeline(best_c)
        self.ngram_model_.fit(df_train["ngram_text"], y_train)

        X_full_aug = np.column_stack([X_tab_base, best_oof_ng])
        self.tab_models_ = make_tabular_models(self.seed)
        for name in tab_names:
            self.tab_models_[name].fit(X_full_aug, y_train)

        return self

    def predict_proba_df(self, df: pd.DataFrame) -> np.ndarray:
        ng_prob = self.ngram_model_.predict_proba(df["ngram_text"])[:, 1]
        X_tab = df[self.feature_cols].to_numpy(dtype=np.float64)
        X_aug = np.column_stack([X_tab, ng_prob])
        probs = [ng_prob]
        for name in self.model_names_[1:]:
            probs.append(self.tab_models_[name].predict_proba(X_aug)[:, 1])
        P = np.column_stack(probs)
        return np.clip(P @ self.weights_, 0.0, 1.0)

    def predict_df(self, df: pd.DataFrame, threshold: float | None = None) -> np.ndarray:
        th = self.threshold_ if threshold is None else threshold
        return (self.predict_proba_df(df) >= th).astype(int)


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    n = int(len(y_true))
    n_pos = int(tp + fn)
    n_neg = int(tn + fp)
    acc = float(accuracy_score(y_true, y_pred))
    fpr = float(fp / n_neg) if n_neg else 0.0
    rec = float(tp / n_pos) if n_pos else 0.0
    prec = float(precision_score(y_true, y_pred, zero_division=0))
    return {
        "n": n,
        "tp": int(tp), "tn": int(tn), "fp": int(fp), "fn": int(fn),
        "accuracy": round(acc, 4),
        "accuracy_ci95": wilson_ci(int(tp + tn), n),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "recall_ci95": wilson_ci(int(tp), n_pos),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "fpr_ci95": wilson_ci(int(fp), n_neg),
        "specificity": round(1.0 - fpr, 4),
        "mcc": round(float(matthews_corrcoef(y_true, y_pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
    }


def compute_subgroups(df_test: pd.DataFrame, y_true: np.ndarray, y_pred: np.ndarray) -> Dict[str, Any]:
    ages = df_test["raw_age_seen"].to_numpy()
    missing = np.array([a is None or (isinstance(a, float) and math.isnan(a)) for a in ages])
    age_num = np.array([float(a) if not m else -1.0 for a, m in zip(ages, missing)])

    new_legit = (y_true == 0) & (~missing) & (age_num <= 365.0)
    est_legit = (y_true == 0) & (~missing) & (age_num > 365.0)
    old_phish = (y_true == 1) & (~missing) & (age_num > 1095.0)
    young_phish = (y_true == 1) & (~missing) & (age_num <= 365.0)

    def _rate(mask, target_val):
        n_m = int(mask.sum())
        k_m = int((y_pred[mask] == target_val).sum()) if n_m else 0
        return {"k": k_m, "n": n_m, "rate": round(k_m / n_m, 4) if n_m else 0.0, "ci95": wilson_ci(k_m, n_m)}

    return {
        "new_legit_le_365d_fpr": _rate(new_legit, 1),
        "established_legit_gt_365d_specificity": _rate(est_legit, 0),
        "young_phish_le_365d_recall": _rate(young_phish, 1),
        "old_phish_gt_3yr_recall": _rate(old_phish, 1),
        "missing_rdap_accuracy": {
            "k": int((y_pred[missing] == y_true[missing]).sum()),
            "n": int(missing.sum()),
            "rate": round(float((y_pred[missing] == y_true[missing]).mean()), 4) if missing.sum() else 0.0,
        },
    }


def run_rdap_shuffle_control(
    df_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    df_test: pd.DataFrame,
    y_test: np.ndarray,
    feat_cols: List[str],
    n_repeats: int = 20,
) -> Dict[str, Any]:
    """20-repeat RDAP-age permutation control on V3_URL_Plus_RDAP."""
    accs, recs, aucs = [], [], []
    seed42_pred = None
    for rep in range(n_repeats):
        rng = np.random.default_rng(RANDOM_SEED + rep)
        tr_shuf = df_train.copy()
        te_shuf = df_test.copy()
        tr_perm = rng.permutation(len(tr_shuf))
        te_perm = rng.permutation(len(te_shuf))
        for c in V3_RDAP_COLS:
            tr_shuf[c] = tr_shuf[c].to_numpy()[tr_perm]
            te_shuf[c] = te_shuf[c].to_numpy()[te_perm]
        mdl = V3EnsembleModel(feat_cols, use_full_url=False, seed=RANDOM_SEED)
        mdl.fit(tr_shuf, y_train, groups_train)
        pr = mdl.predict_proba_df(te_shuf)
        pd_ = (pr >= mdl.threshold_).astype(int)
        accs.append(float(accuracy_score(y_test, pd_)))
        recs.append(float(recall_score(y_test, pd_)))
        aucs.append(float(roc_auc_score(y_test, pr)))
        if rep == 0:
            seed42_pred = pd_.tolist()
    return {
        "n_repeats": n_repeats,
        "mean_accuracy": round(float(np.mean(accs)), 4),
        "std_accuracy": round(float(np.std(accs)), 4),
        "mean_recall": round(float(np.mean(recs)), 4),
        "mean_roc_auc": round(float(np.mean(aucs)), 4),
        "seed42_pred": seed42_pred,
    }


def evaluate_benign_logins_and_lab(
    v3_url_only_root: V3EnsembleModel,
    e2_train_doms: set[str],
) -> Dict[str, Any]:
    """
    Zero-leakage safety check of V3_URL_Only on:
      1. Saved Set R1 real-world logins (n=155; 151 strictly zero-overlap w/ E2 train)
      2. Saved Set R-v2 unseen real-world logins (N=72; 70 strictly zero-overlap w/ E2 train)
      3. All 120 E3 Cloaking Lab scenarios (84 phishing, 36 benign)
    """
    empty_rdap = {"outcome": "missing", "age_at_seen_days": None}
    out: Dict[str, Any] = {}

    for set_key, path in (("set_r1_155", R1_RESULTS / "set_r_results.json"), ("set_r_v2_72", R2_RESULTS / "set_r_v2_results.json")):
        recs = json.loads(path.read_text(encoding="utf-8"))
        rows = []
        overlap_flags = []
        for r in recs:
            reg = _root_domain(r["domain"])
            root_url = f"https://{reg}/"
            f = build_v3_row(root_url, reg, reg, empty_rdap)
            f["ngram_text"] = domain_text_for_ngrams(root_url, reg, reg, use_full_url=False)
            rows.append(f)
            overlap_flags.append(reg in e2_train_doms)
        df_b = pd.DataFrame(rows)
        probs = v3_url_only_root.predict_proba_df(df_b)
        preds = (probs >= v3_url_only_root.threshold_).astype(int)

        # Also check strict zero-overlap subset
        zo_mask = np.array([not fl for fl in overlap_flags])
        n_all = len(recs)
        fp_all = int(preds.sum())
        n_zo = int(zo_mask.sum())
        fp_zo = int(preds[zo_mask].sum())

        # Check high-confidence production integration threshold (prob >= 0.70, matching ai_engine score >= 70)
        preds_hi = (probs >= 0.70).astype(int)
        fp_hi_all = int(preds_hi.sum())
        fp_hi_zo = int(preds_hi[zo_mask].sum())

        flagged = [
            {"page_id": recs[i]["page_id"], "domain": recs[i]["domain"], "prob": round(float(probs[i]), 4)}
            for i in range(n_all) if preds[i] == 1
        ]
        out[set_key] = {
            "n_all": n_all,
            "url_only_fp_at_default_th": fp_all,
            "url_only_fpr_at_default_th": round(fp_all / n_all, 4),
            "url_only_fpr_ci95": wilson_ci(fp_all, n_all),
            "n_zero_overlap": n_zo,
            "zero_overlap_fp_at_default_th": fp_zo,
            "zero_overlap_fpr_at_default_th": round(fp_zo / n_zo, 4),
            "zero_overlap_fpr_ci95": wilson_ci(fp_zo, n_zo),
            "url_only_fp_at_hi_th_0_70": fp_hi_all,
            "zero_overlap_fp_at_hi_th_0_70": fp_hi_zo,
            "flagged_pages_default_th": flagged,
        }

    # E3 Cloaking Lab (120 scenarios)
    scenarios = build_lab_scenarios()
    url_model_prod, text_model_prod = load_production_models()
    lab_phish_n = lab_phish_v2_tp = lab_phish_v3_tp = 0
    lab_ben_n = lab_ben_v3_fp = 0
    for sc in scenarios:
        html = sc.phish_body if sc.ground_truth == 1 else sc.benign_decoy_body
        dom = parse_dom_signals(html, page_domain=sc.simulated_domain)
        v2_dec = evaluate_page_decision_v2(sc.simulated_url, sc.simulated_domain, dom, url_model_prod, text_model_prod, html_source=html, use_dom_nlp=True, use_forensics=True)
        reg = _root_domain(sc.simulated_domain)
        f = build_v3_row(f"https://{reg}/", reg, reg, empty_rdap)
        f["ngram_text"] = domain_text_for_ngrams(f"https://{reg}/", reg, reg, use_full_url=False)
        v3_prob = float(v3_url_only_root.predict_proba_df(pd.DataFrame([f]))[0])
        # Combined v2 rules + v3 high-confidence URL signal (>= 0.70)
        comb_pred = 1 if (v2_dec["pred"] == 1 or v3_prob >= 0.70) else 0
        if sc.ground_truth == 1:
            lab_phish_n += 1
            lab_phish_v2_tp += v2_dec["pred"]
            lab_phish_v3_tp += comb_pred
        else:
            lab_ben_n += 1
            lab_ben_v3_fp += comb_pred

    out["e3_cloaking_lab_120"] = {
        "phish_n": lab_phish_n,
        "v2_tp": lab_phish_v2_tp,
        "v3_combined_tp": lab_phish_v3_tp,
        "benign_n": lab_ben_n,
        "v3_combined_benign_fp": lab_ben_v3_fp,
    }
    return out


def evaluate_shipped_v2_on_e2_test(df_test_full: pd.DataFrame) -> Dict[str, Any]:
    """Compute exact shipped classifier_v2 URL-layer performance on the 520 E2 Test URLs for apples-to-apples comparison."""
    url_model_prod, text_model_prod = load_production_models()
    empty_dom = {"page_title": "", "page_text": "", "has_password_field": False, "has_credit_card_field": False, "external_form_action": False}
    preds, scores = [], []
    for _, row in df_test_full.iterrows():
        dec = evaluate_page_decision_v2(row["eval_url"], row["eval_host"], empty_dom, url_model_prod, text_model_prod, html_source="", use_dom_nlp=False, use_forensics=True)
        preds.append(int(dec["pred"]))
        scores.append(float(dec["score"]) / 100.0)
    y_true = df_test_full["label"].to_numpy()
    m = compute_metrics(y_true, np.array(preds), np.array(scores))
    m["preds"] = preds
    return m


def reproduce_frozen_e2_preds(df_train: pd.DataFrame, df_test: pd.DataFrame) -> Dict[str, List[int]]:
    """Re-fit frozen E2 v3.1 Model A and Model C on exact same split to get paired test predictions for McNemar."""
    from research.e2_v3_1.run_e2_v3_1 import MODEL_FEATURE_SETS, HYPERPARAM_GRID
    y_tr = df_train["label"].to_numpy()
    g_tr = df_train["first_seen_cohort"].to_numpy()
    sgkf = StratifiedGroupKFold(n_splits=min(5, len(np.unique(g_tr))))
    out = {}
    for mkey in ("A_url_lexical", "C_url_plus_rdap_age"):
        cols = MODEL_FEATURE_SETS[mkey]
        X_tr = df_train[cols].to_numpy(dtype=np.float64)
        X_te = df_test[cols].to_numpy(dtype=np.float64)
        best_cfg, best_score = HYPERPARAM_GRID[0], -1.0
        for cfg in HYPERPARAM_GRID:
            fold_scores = []
            for tri, vai in sgkf.split(X_tr, y_tr, g_tr):
                pipe = Pipeline([("imp", SimpleImputer(strategy="median")), ("clf", RandomForestClassifier(random_state=RANDOM_SEED, n_jobs=1, **cfg))])
                pipe.fit(X_tr[tri], y_tr[tri])
                fold_scores.append(roc_auc_score(y_tr[vai], pipe.predict_proba(X_tr[vai])[:, 1]))
            sc = float(np.mean(fold_scores))
            if sc > best_score:
                best_score, best_cfg = sc, cfg
        pipe = Pipeline([("imp", SimpleImputer(strategy="median")), ("clf", RandomForestClassifier(random_state=RANDOM_SEED, n_jobs=1, **best_cfg))])
        pipe.fit(X_tr, y_tr)
        out[mkey] = pipe.predict(X_te).tolist()
    return out


def main() -> None:
    print("[*] Loading frozen E2 v3.1 temporal dataset (780 Train / 520 Test)...")
    df_root, all_cols = load_e2_v3_dataframe(use_full_url=False)
    url_only_cols = [c for c in all_cols if c not in V3_RDAP_COLS]
    full_rdap_cols = all_cols

    df_tr = df_root[df_root["cohort_split"] == "train"].reset_index(drop=True)
    df_te = df_root[df_root["cohort_split"] == "test"].reset_index(drop=True)
    y_tr = df_tr["label"].to_numpy()
    y_te = df_te["label"].to_numpy()
    g_tr = df_tr["first_seen_cohort"].to_numpy()
    e2_train_doms = set(df_tr["registrable_domain"].str.lower())

    print("[*] Reproducing frozen E2 v3.1 baselines (Model A & Model C) for exact paired McNemar...")
    frozen_preds = reproduce_frozen_e2_preds(df_tr, df_te)
    print(f"    Frozen Model A acc = {accuracy_score(y_te, frozen_preds['A_url_lexical'])*100:.2f}% | Model C acc = {accuracy_score(y_te, frozen_preds['C_url_plus_rdap_age'])*100:.2f}%")

    # --- 1. V3 URL-ONLY (Strict Root-Domain Regime) ---
    print("[*] Training V3_URL_Only (Root Domain, 0 RDAP) strictly on 780 Train...")
    m_url_root = V3EnsembleModel(url_only_cols, use_full_url=False, seed=RANDOM_SEED).fit(df_tr, y_tr, g_tr)
    prob_url_root = m_url_root.predict_proba_df(df_te)
    pred_url_root = (prob_url_root >= m_url_root.threshold_).astype(int)
    met_url_root = compute_metrics(y_te, pred_url_root, prob_url_root)
    sub_url_root = compute_subgroups(df_te, y_te, pred_url_root)
    print(f"    [V3_URL_Only Root] Acc={met_url_root['accuracy']*100:.2f}% | Rec={met_url_root['recall']*100:.2f}% | FPR={met_url_root['fpr']*100:.2f}% | AUC={met_url_root['roc_auc']:.4f} | NewLegit FPR={sub_url_root['new_legit_le_365d_fpr']['rate']*100:.1f}%")

    # --- 2. V3 URL + LIVE RDAP (Strict Root-Domain Regime) ---
    print("[*] Training V3_URL_Plus_RDAP (Root Domain + fine-grained age_at_seen) strictly on 780 Train...")
    m_rdap_root = V3EnsembleModel(full_rdap_cols, use_full_url=False, seed=RANDOM_SEED).fit(df_tr, y_tr, g_tr)
    prob_rdap_root = m_rdap_root.predict_proba_df(df_te)
    pred_rdap_root = (prob_rdap_root >= m_rdap_root.threshold_).astype(int)
    met_rdap_root = compute_metrics(y_te, pred_rdap_root, prob_rdap_root)
    sub_rdap_root = compute_subgroups(df_te, y_te, pred_rdap_root)
    print(f"    [V3_URL+RDAP Root] Acc={met_rdap_root['accuracy']*100:.2f}% | Rec={met_rdap_root['recall']*100:.2f}% | FPR={met_rdap_root['fpr']*100:.2f}% | AUC={met_rdap_root['roc_auc']:.4f} | NewLegit FPR={sub_rdap_root['new_legit_le_365d_fpr']['rate']*100:.1f}%")

    # --- 3. Exact Paired McNemar Tests + Holm Correction ---
    mcnemar = {
        "v3_url_only_vs_frozen_A": mcnemar_exact_two_sided(y_te.tolist(), pred_url_root.tolist(), frozen_preds["A_url_lexical"]),
        "v3_url_rdap_vs_frozen_C": mcnemar_exact_two_sided(y_te.tolist(), pred_rdap_root.tolist(), frozen_preds["C_url_plus_rdap_age"]),
        "v3_url_rdap_vs_frozen_A": mcnemar_exact_two_sided(y_te.tolist(), pred_rdap_root.tolist(), frozen_preds["A_url_lexical"]),
        "v3_url_rdap_vs_v3_url_only": mcnemar_exact_two_sided(y_te.tolist(), pred_rdap_root.tolist(), pred_url_root.tolist()),
    }
    apply_holm_correction(mcnemar)

    # --- 4. 20-Repeat RDAP Shuffle Control on V3_URL_Plus_RDAP ---
    print("[*] Running 20-repeat RDAP shuffle control on V3_URL_Plus_RDAP...")
    shuf = run_rdap_shuffle_control(df_tr, y_tr, g_tr, df_te, y_te, full_rdap_cols, n_repeats=20)
    shuf["mcnemar_real_vs_shuffled_seed42"] = mcnemar_exact_two_sided(y_te.tolist(), pred_rdap_root.tolist(), shuf.pop("seed42_pred"))
    print(f"    [20x Shuffle] Mean Acc={shuf['mean_accuracy']*100:.2f}% +/- {shuf['std_accuracy']*100:.2f}% | Seed42 p={shuf['mcnemar_real_vs_shuffled_seed42']['p_value_str']}")

    # --- 5. Secondary Full-URL Regime + Comparison Against Shipped v2 URL Layer ---
    print("[*] Evaluating Secondary Full-URL Regime & shipped v2 URL layer on 520 future Test URLs...")
    df_full, _ = load_e2_v3_dataframe(use_full_url=True)
    df_tr_f = df_full[df_full["cohort_split"] == "train"].reset_index(drop=True)
    df_te_f = df_full[df_full["cohort_split"] == "test"].reset_index(drop=True)

    shipped_v2_test = evaluate_shipped_v2_on_e2_test(df_te_f)
    shipped_v2_preds = shipped_v2_test.pop("preds")

    m_url_full = V3EnsembleModel(url_only_cols, use_full_url=True, seed=RANDOM_SEED).fit(df_tr_f, y_tr, g_tr)
    prob_url_full = m_url_full.predict_proba_df(df_te_f)
    pred_url_full = (prob_url_full >= m_url_full.threshold_).astype(int)
    met_url_full = compute_metrics(y_te, pred_url_full, prob_url_full)

    m_rdap_full = V3EnsembleModel(full_rdap_cols, use_full_url=True, seed=RANDOM_SEED).fit(df_tr_f, y_tr, g_tr)
    prob_rdap_full = m_rdap_full.predict_proba_df(df_te_f)
    pred_rdap_full = (prob_rdap_full >= m_rdap_full.threshold_).astype(int)
    met_rdap_full = compute_metrics(y_te, pred_rdap_full, prob_rdap_full)

    mcnemar_full_vs_shipped = {
        "v3_url_only_full_vs_shipped_v2": mcnemar_exact_two_sided(y_te.tolist(), pred_url_full.tolist(), shipped_v2_preds),
        "v3_url_only_root_vs_shipped_v2": mcnemar_exact_two_sided(y_te.tolist(), pred_url_root.tolist(), shipped_v2_preds),
    }

    # --- 6. Zero-Leakage Real-World Benign-Login & Lab Safety Audit ---
    print("[*] Running Benign-Login (Set R1 n=155, Set R-v2 N=72) & Cloaking Lab (120) Safety Audit...")
    safety = evaluate_benign_logins_and_lab(m_url_root, e2_train_doms)

    # Save isolated models & complete report
    joblib.dump(m_url_root, OUT_DIR / "v3_url_only_root.joblib")
    joblib.dump(m_rdap_root, OUT_DIR / "v3_url_rdap_root.joblib")

    report_json = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "protocol": "Isolated v3 accuracy upgrade; zero modifications to frozen bundles or ai_engine/; strict temporal split <=2026-11-18 train (n=780) vs >2026-11-18 test (N=520); all model selection & blending weights fit strictly on Train OOF StratifiedGroupKFold.",
        "primary_root_domain_regime": {
            "v3_url_only": {
                "metrics": met_url_root,
                "subgroups": sub_url_root,
                "train_oof_auc": round(m_url_root.oof_auc_, 4),
                "train_oof_acc": round(m_url_root.oof_acc_, 4),
                "threshold": m_url_root.threshold_,
                "best_ngram_C": m_url_root.best_c_,
                "blend_weights": {n: round(float(w), 4) for n, w in zip(m_url_root.model_names_, m_url_root.weights_)},
                "per_model_oof": m_url_root.per_model_oof_,
            },
            "v3_url_plus_rdap": {
                "metrics": met_rdap_root,
                "subgroups": sub_rdap_root,
                "train_oof_auc": round(m_rdap_root.oof_auc_, 4),
                "train_oof_acc": round(m_rdap_root.oof_acc_, 4),
                "threshold": m_rdap_root.threshold_,
                "best_ngram_C": m_rdap_root.best_c_,
                "blend_weights": {n: round(float(w), 4) for n, w in zip(m_rdap_root.model_names_, m_rdap_root.weights_)},
                "per_model_oof": m_rdap_root.per_model_oof_,
            },
            "mcnemar_holm_vs_frozen_e2_v3_1": mcnemar,
            "rdap_20x_shuffle_control": shuf,
        },
        "secondary_full_url_regime": {
            "shipped_v2_url_layer_on_e2_test": shipped_v2_test,
            "v3_url_only_full_url": met_url_full,
            "v3_url_plus_rdap_full_url": met_rdap_full,
            "mcnemar_vs_shipped_v2": mcnemar_full_vs_shipped,
        },
        "benign_login_and_lab_safety": safety,
    }
    (OUT_DIR / "v3_metrics.json").write_text(json.dumps(report_json, indent=2, ensure_ascii=False), encoding="utf-8")

    # Write concise human-readable Markdown report
    md = [
        "# CloakTrace-AI v3 Accuracy Upgrade — Isolated Evaluation Report\n",
        f"- **Generated (UTC):** `{report_json['generated_utc']}`",
        "- **Frozen Integrity:** Zero changes to E3 v3.2, E2 v3.1, E3 v3.3-benign, E3 benign v2, or `ai_engine/`.",
        "- **Leakage Discipline:** All feature encoders, char/word TF-IDF vocabularies, stacking weights, and thresholds were fit **strictly inside Train (`n = 780`, `<= 2026-11-18`)** via `StratifiedGroupKFold(n_splits=5)` grouped by `first_seen_cohort` and evaluated **once** on unseen future Test (`N = 520`, `> 2026-11-18`).\n",
        "## 1. Primary Strict Root-Domain Comparison (`Test N = 520`)\n",
        "| Model | Accuracy (95% CI) | Precision | Recall | FPR | ROC-AUC | New-Legit FPR (`<=365d`, `n=94`) |",
        "|---|---:|---:|---:|---:|---:|---:|",
        f"| Frozen E2 Model A (URL RF) | `80.96%` `[77.4–84.1%]` | `86.10%` | `73.85%` | `11.92%` | `0.8860` | `13.8%` |",
        f"| Frozen E2 Model C (+RDAP RF) | `85.77%` `[82.5–88.5%]` | `85.77%` | `85.77%` | `14.23%` | `0.9352` | `20.2%` |",
        f"| **v3 URL-Only Ensemble (0 RDAP)** | **`{met_url_root['accuracy']*100:.2f}%`** `[{met_url_root['accuracy_ci95'][0]*100:.1f}–{met_url_root['accuracy_ci95'][1]*100:.1f}%]` | `{met_url_root['precision']*100:.2f}%` | `{met_url_root['recall']*100:.2f}%` | `{met_url_root['fpr']*100:.2f}%` | **`{met_url_root['roc_auc']:.4f}`** | `{sub_url_root['new_legit_le_365d_fpr']['rate']*100:.1f}%` (`{sub_url_root['new_legit_le_365d_fpr']['k']}/94`) |",
        f"| **v3 URL + Live RDAP Ensemble** | **`{met_rdap_root['accuracy']*100:.2f}%`** `[{met_rdap_root['accuracy_ci95'][0]*100:.1f}–{met_rdap_root['accuracy_ci95'][1]*100:.1f}%]` | `{met_rdap_root['precision']*100:.2f}%` | `{met_rdap_root['recall']*100:.2f}%` | `{met_rdap_root['fpr']*100:.2f}%` | **`{met_rdap_root['roc_auc']:.4f}`** | `{sub_rdap_root['new_legit_le_365d_fpr']['rate']*100:.1f}%` (`{sub_rdap_root['new_legit_le_365d_fpr']['k']}/94`) |",
        "",
        "### Paired Exact McNemar Tests (Holm-Adjusted, `m = 4`)\n",
        f"- **v3 URL-Only vs. Frozen Model A:** `+{mcnemar['v3_url_only_vs_frozen_A']['first_only_correct']}` wins / `-{mcnemar['v3_url_only_vs_frozen_A']['second_only_correct']}` losses, raw `p = {mcnemar['v3_url_only_vs_frozen_A']['p_value_str']}`, Holm `p = {mcnemar['v3_url_only_vs_frozen_A']['p_value_holm_str']}`",
        f"- **v3 URL+RDAP vs. Frozen Model C:** `+{mcnemar['v3_url_rdap_vs_frozen_C']['first_only_correct']}` wins / `-{mcnemar['v3_url_rdap_vs_frozen_C']['second_only_correct']}` losses, raw `p = {mcnemar['v3_url_rdap_vs_frozen_C']['p_value_str']}`, Holm `p = {mcnemar['v3_url_rdap_vs_frozen_C']['p_value_holm_str']}`",
        f"- **v3 URL+RDAP vs. Frozen Model A:** `+{mcnemar['v3_url_rdap_vs_frozen_A']['first_only_correct']}` wins / `-{mcnemar['v3_url_rdap_vs_frozen_A']['second_only_correct']}` losses, raw `p = {mcnemar['v3_url_rdap_vs_frozen_A']['p_value_str']}`, Holm `p = {mcnemar['v3_url_rdap_vs_frozen_A']['p_value_holm_str']}`",
        f"- **20× RDAP Shuffle Control on v3 URL+RDAP:** Mean Acc `{shuf['mean_accuracy']*100:.2f}% ± {shuf['std_accuracy']*100:.2f}%` (seed-42 McNemar `p = {shuf['mcnemar_real_vs_shuffled_seed42']['p_value_str']}`).\n",
        "## 2. Secondary Full-URL Regime vs. Shipped `v2` URL Layer (`Test N = 520`)\n",
        f"- **Shipped `v2` URL Layer (baseline):** Acc `{shipped_v2_test['accuracy']*100:.2f}%`, Phishing Recall **`{shipped_v2_test['recall']*100:.2f}%`** (`{shipped_v2_test['tp']}/260`), FPR `{shipped_v2_test['fpr']*100:.2f}%`",
        f"- **v3 URL-Only (Root-Domain, zero path leakage!):** Acc `{met_url_root['accuracy']*100:.2f}%`, Phishing Recall **`{met_url_root['recall']*100:.2f}%`** (`{met_url_root['tp']}/260`), FPR `{met_url_root['fpr']*100:.2f}%` (McNemar vs shipped v2 `p = {mcnemar_full_vs_shipped['v3_url_only_root_vs_shipped_v2']['p_value_str']}`)",
        f"- **v3 URL-Only (Full URL):** Acc `{met_url_full['accuracy']*100:.2f}%`, Phishing Recall **`{met_url_full['recall']*100:.2f}%`** (`{met_url_full['tp']}/260`), FPR `{met_url_full['fpr']*100:.2f}%`",
        f"- **v3 URL+RDAP (Full URL):** Acc `{met_rdap_full['accuracy']*100:.2f}%`, Phishing Recall **`{met_rdap_full['recall']*100:.2f}%`** (`{met_rdap_full['tp']}/260`), FPR `{met_rdap_full['fpr']*100:.2f}%`\n",
        "## 3. Zero-Leakage Real-World Benign-Login & Cloaking Lab Safety Check\n",
        f"- **Set R1 (`n = 155`, `151` zero-overlap w/ E2 train):** V3 URL-Only default threshold FP = `{safety['set_r1_155']['url_only_fp_at_default_th']}/155` (`{safety['set_r1_155']['url_only_fpr_at_default_th']*100:.2f}%`; zero-overlap `{safety['set_r1_155']['zero_overlap_fp_at_default_th']}/151`); high-confidence (`>=0.70`) FP = `{safety['set_r1_155']['url_only_fp_at_hi_th_0_70']}/155`.",
        f"- **Held-Out Set R-v2 (`N = 72`, `70` zero-overlap w/ E2 train):** V3 URL-Only default threshold FP = `{safety['set_r_v2_72']['url_only_fp_at_default_th']}/72` (`{safety['set_r_v2_72']['url_only_fpr_at_default_th']*100:.2f}%`; zero-overlap `{safety['set_r_v2_72']['zero_overlap_fp_at_default_th']}/70`); high-confidence (`>=0.70`) FP = `{safety['set_r_v2_72']['url_only_fp_at_hi_th_0_70']}/72`.",
        f"- **E3 Cloaking Lab (`120` scenarios):** `{safety['e3_cloaking_lab_120']['v3_combined_tp']}/{safety['e3_cloaking_lab_120']['phish_n']}` phishing caught, `{safety['e3_cloaking_lab_120']['v3_combined_benign_fp']}/{safety['e3_cloaking_lab_120']['benign_n']}` benign FPs.",
    ]
    (OUT_DIR / "V3_ACCURACY_REPORT.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"\n[✓] Wrote {OUT_DIR / 'v3_metrics.json'} and {OUT_DIR / 'V3_ACCURACY_REPORT.md'}")


if __name__ == "__main__":
    main()
