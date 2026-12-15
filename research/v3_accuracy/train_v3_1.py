#!/usr/bin/env python3
"""
Train & evaluate V3.1 calibrated ensemble (Bayesian TLD prior + 2-6 char_wb TF-IDF +
CatBoost + HistGradientBoosting + GBDT + ExtraTrees + Platt calibration) inside .venv
so the saved models load natively in BOTH .venv (live SOC server) AND system Python!
"""

from __future__ import annotations

import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
OUT_DIR = ROOT_DIR / "research" / "v3_accuracy" / "results"
OUT_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.v3_accuracy.features_v3 import V3_RDAP_COLS, build_v3_row, domain_text_for_ngrams  # noqa: E402
from research.v3_accuracy.run_v3_accuracy import (  # noqa: E402
    compute_metrics,
    compute_subgroups,
    load_e2_v3_dataframe,
)
from research.v3_accuracy.v3_model import RANDOM_SEED, V31EnsembleModel  # noqa: E402


def main() -> None:
    df_root, all_cols = load_e2_v3_dataframe(use_full_url=False)
    url_cols = [c for c in all_cols if c not in V3_RDAP_COLS]
    df_tr = df_root[df_root["cohort_split"] == "train"].reset_index(drop=True)
    df_te = df_root[df_root["cohort_split"] == "test"].reset_index(drop=True)
    y_tr = df_tr["label"].to_numpy()
    y_te = df_te["label"].to_numpy()
    g_tr = df_tr["first_seen_cohort"].to_numpy()

    print("[*] Training V3.1 URL-Only (Root Domain)...")
    m_url = V31EnsembleModel(url_cols, use_full_url=False, seed=RANDOM_SEED).fit(df_tr, y_tr, g_tr)
    p_url = m_url.predict_proba_df(df_te)
    met_url = compute_metrics(y_te, (p_url >= 0.50).astype(int), p_url)
    sub_url = compute_subgroups(df_te, y_te, (p_url >= 0.50).astype(int))
    met_url_70 = compute_metrics(y_te, (p_url >= 0.70).astype(int), p_url)
    sub_url_70 = compute_subgroups(df_te, y_te, (p_url >= 0.70).astype(int))
    print(f"    [V3.1 URL-Only th=0.50] Acc={met_url['accuracy']*100:.2f}% | Prec={met_url['precision']*100:.2f}% | Rec={met_url['recall']*100:.2f}% | FPR={met_url['fpr']*100:.2f}% | AUC={met_url['roc_auc']:.4f} | NewLegitFPR={sub_url['new_legit_le_365d_fpr']['rate']*100:.1f}%")
    print(f"    [V3.1 URL-Only th=0.70] Acc={met_url_70['accuracy']*100:.2f}% | Prec={met_url_70['precision']*100:.2f}% | Rec={met_url_70['recall']*100:.2f}% | FPR={met_url_70['fpr']*100:.2f}% | NewLegitFPR={sub_url_70['new_legit_le_365d_fpr']['rate']*100:.1f}%")

    print("[*] Training V3.1 URL + Live RDAP (Root Domain)...")
    m_rdap = V31EnsembleModel(all_cols, use_full_url=False, seed=RANDOM_SEED).fit(df_tr, y_tr, g_tr)
    p_rdap = m_rdap.predict_proba_df(df_te)
    met_rdap = compute_metrics(y_te, (p_rdap >= 0.50).astype(int), p_rdap)
    sub_rdap = compute_subgroups(df_te, y_te, (p_rdap >= 0.50).astype(int))
    met_rdap_70 = compute_metrics(y_te, (p_rdap >= 0.70).astype(int), p_rdap)
    sub_rdap_70 = compute_subgroups(df_te, y_te, (p_rdap >= 0.70).astype(int))
    print(f"    [V3.1 URL+RDAP th=0.50] Acc={met_rdap['accuracy']*100:.2f}% | Prec={met_rdap['precision']*100:.2f}% | Rec={met_rdap['recall']*100:.2f}% | FPR={met_rdap['fpr']*100:.2f}% | AUC={met_rdap['roc_auc']:.4f} | NewLegitFPR={sub_rdap['new_legit_le_365d_fpr']['rate']*100:.1f}%")
    print(f"    [V3.1 URL+RDAP th=0.70] Acc={met_rdap_70['accuracy']*100:.2f}% | Prec={met_rdap_70['precision']*100:.2f}% | Rec={met_rdap_70['recall']*100:.2f}% | FPR={met_rdap_70['fpr']*100:.2f}% | NewLegitFPR={sub_rdap_70['new_legit_le_365d_fpr']['rate']*100:.1f}%")

    # Full-URL check
    df_full, _ = load_e2_v3_dataframe(use_full_url=True)
    df_tr_f = df_full[df_full["cohort_split"] == "train"].reset_index(drop=True)
    df_te_f = df_full[df_full["cohort_split"] == "test"].reset_index(drop=True)
    m_rdap_f = V31EnsembleModel(all_cols, use_full_url=True, seed=RANDOM_SEED).fit(df_tr_f, y_tr, g_tr)
    p_rf = m_rdap_f.predict_proba_df(df_te_f)
    met_rf = compute_metrics(y_te, (p_rf >= 0.50).astype(int), p_rf)
    print(f"    [V3.1 URL+RDAP FullURL] Acc={met_rf['accuracy']*100:.2f}% | Rec={met_rf['recall']*100:.2f}% | FPR={met_rf['fpr']*100:.2f}% | AUC={met_rf['roc_auc']:.4f}")

    # Check Set R1 & Set R-v2 benign-login FPR at th=0.70
    empty_rdap = {"outcome": "missing", "age_at_seen_days": None}
    benign_check = {}
    for key, pth in (("set_r1_155", ROOT_DIR / "research/results/e3_benign_addendum/set_r_results.json"),
                     ("set_r_v2_72", ROOT_DIR / "research/results/e3_benign_v2/set_r_v2_results.json")):
        recs = json.loads(pth.read_text(encoding="utf-8"))
        rows = []
        for r in recs:
            parts = r["domain"].lower().strip(".").split(".")
            reg = ".".join(parts[-2:]) if len(parts) >= 2 else r["domain"].lower()
            f = build_v3_row(f"https://{reg}/", reg, reg, empty_rdap)
            f["registrable_domain"] = reg
            f["ngram_text"] = domain_text_for_ngrams(f"https://{reg}/", reg, reg, use_full_url=False)
            rows.append(f)
        pr = m_url.predict_proba_df(pd.DataFrame(rows))
        fp50 = int((pr >= 0.50).sum())
        fp70 = int((pr >= 0.70).sum())
        fp75 = int((pr >= 0.75).sum())
        benign_check[key] = {"n": len(recs), "fp_050": fp50, "fp_070": fp70, "fp_075": fp75}
        print(f"    [Benign {key}] FP@0.50={fp50}/{len(recs)} | FP@0.70={fp70}/{len(recs)} | FP@0.75={fp75}/{len(recs)}")

    # Save portable models
    joblib.dump(m_url, OUT_DIR / "v3_1_url_only.joblib")
    joblib.dump(m_rdap, OUT_DIR / "v3_1_url_rdap.joblib")

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "v3_1_url_only_root_050": met_url,
        "v3_1_url_only_root_070": met_url_70,
        "v3_1_url_rdap_root_050": met_rdap,
        "v3_1_url_rdap_root_070": met_rdap_70,
        "v3_1_url_rdap_full_050": met_rf,
        "benign_login_check": benign_check,
    }
    (OUT_DIR / "v3_1_metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[✓] Saved v3.1 models & metrics under {OUT_DIR}")


if __name__ == "__main__":
    main()
