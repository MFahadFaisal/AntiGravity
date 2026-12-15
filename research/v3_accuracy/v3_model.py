"""
Standalone, cross-process importable V3.1 Hybrid Phishing Ensemble.
Importable by both research/v3_accuracy/train_v3_1.py and ai_engine/main.py
(no __main__ pickle dependency; zero changes to frozen bundles or ai_engine/*.pkl).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from scipy.optimize import minimize
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.ensemble import (
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, log_loss, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline

RANDOM_SEED = 42


def _extract_tld(reg: str) -> str:
    parts = (reg or "").lower().strip(".").split(".")
    return parts[-1] if len(parts) >= 2 else ""


def _fit_tld_prior(tlds: List[str], y: np.ndarray, m_smooth: float = 8.0) -> Dict[str, float]:
    """Bayesian m-smoothed TLD phishing rate fit STRICTLY on training fold labels."""
    prior = float(np.mean(y))
    pos_counts: Dict[str, float] = {}
    tot_counts: Dict[str, float] = {}
    for t, lab in zip(tlds, y):
        tot_counts[t] = tot_counts.get(t, 0.0) + 1.0
        pos_counts[t] = pos_counts.get(t, 0.0) + float(lab)
    table = {
        t: (pos_counts[t] + m_smooth * prior) / (tot_counts[t] + m_smooth)
        for t in tot_counts
    }
    table["__DEFAULT__"] = prior
    return table


def _apply_tld_prior(tlds: List[str], table: Dict[str, float]) -> np.ndarray:
    default = table["__DEFAULT__"]
    return np.array([table.get(t, default) for t in tlds], dtype=np.float64)


def make_ngram_pipeline(c_val: float = 3.0) -> Pipeline:
    vec = FeatureUnion([
        ("char_wb", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 6), min_df=2, sublinear_tf=True, max_features=18000)),
        ("word", TfidfVectorizer(analyzer="word", token_pattern=r"[a-z0-9]+", ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=5000)),
    ])
    return Pipeline([
        ("vec", vec),
        ("clf", LogisticRegression(C=c_val, max_iter=1000, solver="lbfgs", random_state=RANDOM_SEED)),
    ])


def make_tabular_models(seed: int = RANDOM_SEED) -> Dict[str, Any]:
    return {
        "hgb": HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.035,
            max_leaf_nodes=15,
            max_depth=5,
            min_samples_leaf=10,
            l2_regularization=2.0,
            random_state=seed,
        ),
        "catboost": Pipeline([
            ("imp", SimpleImputer(strategy="median")),
            ("clf", CatBoostClassifier(
                iterations=500,
                learning_rate=0.035,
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
                n_estimators=260,
                learning_rate=0.035,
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
                n_estimators=350,
                max_depth=16,
                min_samples_leaf=2,
                random_state=seed,
                n_jobs=1,
            )),
        ]),
    }


class V31EnsembleModel(BaseEstimator, ClassifierMixin):
    """
    Leak-free v3.1 Ensemble:
      - Multi-scale Char/Word N-gram TF-IDF (2-6 char_wb + 1-2 word) -> LogisticRegression
      - Fold-safe Bayesian m-smoothed TLD prior feature
      - CatBoost + HistGradientBoosting + GradientBoosting + ExtraTrees
      - Convex OOF log-loss blend + Platt/Logistic probability calibration on Train OOF
    """

    def __init__(self, feature_cols: List[str], use_full_url: bool = False, seed: int = RANDOM_SEED):
        self.feature_cols = list(feature_cols)
        self.use_full_url = use_full_url
        self.seed = seed
        self.best_c_: float = 3.0
        self.weights_: np.ndarray = np.array([])
        self.model_names_: List[str] = []
        self.threshold_: float = 0.50
        self.oof_auc_: float = 0.0
        self.oof_acc_: float = 0.0
        self.per_model_oof_: Dict[str, Dict[str, float]] = {}
        self.ngram_model_: Pipeline | None = None
        self.tld_table_: Dict[str, float] = {}
        self.tab_models_: Dict[str, Any] = {}
        self.calibrator_: LogisticRegression | None = None

    def fit(self, df_train: pd.DataFrame, y_train: np.ndarray, groups: np.ndarray) -> "V31EnsembleModel":
        n = len(df_train)
        n_splits = min(5, len(np.unique(groups)))
        sgkf = StratifiedGroupKFold(n_splits=n_splits)
        splits = list(sgkf.split(df_train, y_train, groups))
        tlds_all = [_extract_tld(r) for r in df_train["registrable_domain"].tolist()]

        # 1. Tune Char/Word N-gram C strictly on Train OOF AUC
        best_c, best_auc = 3.0, -1.0
        best_oof_ng = np.zeros(n)
        for c_cand in (1.0, 2.0, 4.0, 6.0):
            oof_ng = np.zeros(n)
            for tr_i, va_i in splits:
                m = make_ngram_pipeline(c_cand)
                m.fit(df_train["ngram_text"].iloc[tr_i], y_train[tr_i])
                oof_ng[va_i] = m.predict_proba(df_train["ngram_text"].iloc[va_i])[:, 1]
            auc = roc_auc_score(y_train, oof_ng)
            if auc > best_auc:
                best_auc, best_c, best_oof_ng = auc, c_cand, oof_ng
        self.best_c_ = best_c

        # 2. Leak-free OOF TLD prior + nested OOF n-gram feature for tabular learners
        X_tab_base = df_train[self.feature_cols].to_numpy(dtype=np.float64)
        oof_tld = np.zeros(n)
        oof_preds: Dict[str, np.ndarray] = {"ngram_lr": best_oof_ng}
        tab_names = ["hgb", "catboost", "gbdt", "et"]
        for name in tab_names:
            oof_preds[name] = np.zeros(n)

        for tr_i, va_i in splits:
            # Outer fold TLD prior
            tld_tbl = _fit_tld_prior([tlds_all[i] for i in tr_i], y_train[tr_i])
            va_tld_feat = _apply_tld_prior([tlds_all[i] for i in va_i], tld_tbl)
            oof_tld[va_i] = va_tld_feat

            # Nested 3-fold OOF inside tr_i for both n-gram and TLD prior
            tr_ng_feat = np.zeros(len(tr_i))
            tr_tld_feat = np.zeros(len(tr_i))
            sub_idx = np.arange(len(tr_i))
            pos_idx = sub_idx[y_train[tr_i] == 1]
            neg_idx = sub_idx[y_train[tr_i] == 0]
            for f_k in range(3):
                va_sub = np.concatenate([pos_idx[f_k::3], neg_idx[f_k::3]])
                tr_sub = np.setdiff1d(sub_idx, va_sub)
                m_sub = make_ngram_pipeline(best_c)
                m_sub.fit(df_train["ngram_text"].iloc[tr_i[tr_sub]], y_train[tr_i[tr_sub]])
                tr_ng_feat[va_sub] = m_sub.predict_proba(df_train["ngram_text"].iloc[tr_i[va_sub]])[:, 1]
                sub_tbl = _fit_tld_prior([tlds_all[tr_i[j]] for j in tr_sub], y_train[tr_i[tr_sub]])
                tr_tld_feat[va_sub] = _apply_tld_prior([tlds_all[tr_i[j]] for j in va_sub], sub_tbl)

            inner_ng = make_ngram_pipeline(best_c)
            inner_ng.fit(df_train["ngram_text"].iloc[tr_i], y_train[tr_i])
            va_ng_feat = inner_ng.predict_proba(df_train["ngram_text"].iloc[va_i])[:, 1]

            X_tr_aug = np.column_stack([X_tab_base[tr_i], tr_ng_feat, tr_tld_feat])
            X_va_aug = np.column_stack([X_tab_base[va_i], va_ng_feat, va_tld_feat])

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

        # 3. Convex OOF log-loss blend + Platt calibration on Train OOF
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

        oof_raw = np.clip(P_oof @ self.weights_, 1e-5, 1.0 - 1e-5)
        oof_logit = np.log(oof_raw / (1.0 - oof_raw)).reshape(-1, 1)
        self.calibrator_ = LogisticRegression(C=10.0, solver="lbfgs")
        self.calibrator_.fit(oof_logit, y_train)
        oof_cal = self.calibrator_.predict_proba(oof_logit)[:, 1]

        self.oof_auc_ = float(roc_auc_score(y_train, oof_cal))
        self.threshold_ = 0.50
        self.oof_acc_ = float(accuracy_score(y_train, (oof_cal >= 0.50).astype(int)))

        # 4. Fit full-Train final models (using OOF meta-features for tree learners -> zero overfit!)
        self.ngram_model_ = make_ngram_pipeline(best_c)
        self.ngram_model_.fit(df_train["ngram_text"], y_train)
        self.tld_table_ = _fit_tld_prior(tlds_all, y_train)

        X_full_aug = np.column_stack([X_tab_base, best_oof_ng, oof_tld])
        self.tab_models_ = make_tabular_models(self.seed)
        for name in tab_names:
            self.tab_models_[name].fit(X_full_aug, y_train)

        return self

    def predict_proba_df(self, df: pd.DataFrame) -> np.ndarray:
        ng_prob = self.ngram_model_.predict_proba(df["ngram_text"])[:, 1]
        tlds = [_extract_tld(r) for r in df["registrable_domain"].tolist()]
        tld_feat = _apply_tld_prior(tlds, self.tld_table_)
        X_tab = df[self.feature_cols].to_numpy(dtype=np.float64)
        X_aug = np.column_stack([X_tab, ng_prob, tld_feat])
        probs = [ng_prob]
        for name in self.model_names_[1:]:
            probs.append(self.tab_models_[name].predict_proba(X_aug)[:, 1])
        raw = np.clip(np.column_stack(probs) @ self.weights_, 1e-5, 1.0 - 1e-5)
        logit = np.log(raw / (1.0 - raw)).reshape(-1, 1)
        return self.calibrator_.predict_proba(logit)[:, 1]
