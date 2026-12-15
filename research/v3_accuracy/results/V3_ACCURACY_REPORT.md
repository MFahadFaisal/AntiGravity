# CloakTrace-AI v3 Accuracy Upgrade — Isolated Evaluation Report

- **Generated (UTC):** `2026-12-14T13:39:43.691408+00:00`
- **Frozen Integrity:** Zero changes to E3 v3.2, E2 v3.1, E3 v3.3-benign, E3 benign v2, or `ai_engine/`.
- **Leakage Discipline:** All feature encoders, char/word TF-IDF vocabularies, stacking weights, and thresholds were fit **strictly inside Train (`n = 780`, `<= 2026-11-18`)** via `StratifiedGroupKFold(n_splits=5)` grouped by `first_seen_cohort` and evaluated **once** on unseen future Test (`N = 520`, `> 2026-11-18`).

## 1. Primary Strict Root-Domain Comparison (`Test N = 520`)

| Model | Accuracy (95% CI) | Precision | Recall | FPR | ROC-AUC | New-Legit FPR (`<=365d`, `n=94`) |
|---|---:|---:|---:|---:|---:|---:|
| Frozen E2 Model A (URL RF) | `80.96%` `[77.4–84.1%]` | `86.10%` | `73.85%` | `11.92%` | `0.8860` | `13.8%` |
| Frozen E2 Model C (+RDAP RF) | `85.77%` `[82.5–88.5%]` | `85.77%` | `85.77%` | `14.23%` | `0.9352` | `20.2%` |
| **v3 URL-Only Ensemble (0 RDAP)** | **`88.27%`** `[85.2–90.8%]` | `90.61%` | `85.38%` | `8.85%` | **`0.9463`** | `11.7%` (`11/94`) |
| **v3 URL + Live RDAP Ensemble** | **`89.42%`** `[86.5–91.8%]` | `87.00%` | `92.69%` | `13.85%` | **`0.9620`** | `21.3%` (`20/94`) |

### Paired Exact McNemar Tests (Holm-Adjusted, `m = 4`)

- **v3 URL-Only vs. Frozen Model A:** `+55` wins / `-17` losses, raw `p = 8.14e-06`, Holm `p = 3.22e-05`
- **v3 URL+RDAP vs. Frozen Model C:** `+41` wins / `-19` losses, raw `p = 0.006218`, Holm `p = 0.012435`
- **v3 URL+RDAP vs. Frozen Model A:** `+70` wins / `-26` losses, raw `p = 8.05e-06`, Holm `p = 3.22e-05`
- **20× RDAP Shuffle Control on v3 URL+RDAP:** Mean Acc `87.63% ± 0.70%` (seed-42 McNemar `p = 0.153860`).

## 2. Secondary Full-URL Regime vs. Shipped `v2` URL Layer (`Test N = 520`)

- **Shipped `v2` URL Layer (baseline):** Acc `71.54%`, Phishing Recall **`55.38%`** (`144/260`), FPR `12.31%`
- **v3 URL-Only (Root-Domain, zero path leakage!):** Acc `88.27%`, Phishing Recall **`85.38%`** (`222/260`), FPR `8.85%` (McNemar vs shipped v2 `p = 3.96e-14`)
- **v3 URL-Only (Full URL):** Acc `90.77%`, Phishing Recall **`91.15%`** (`237/260`), FPR `9.62%`
- **v3 URL+RDAP (Full URL):** Acc `92.31%`, Phishing Recall **`93.08%`** (`242/260`), FPR `8.46%`

## 3. Zero-Leakage Real-World Benign-Login & Cloaking Lab Safety Check

- **Set R1 (`n = 155`, `151` zero-overlap w/ E2 train):** V3 URL-Only default threshold FP = `31/155` (`20.00%`; zero-overlap `31/151`); high-confidence (`>=0.70`) FP = `6/155`.
- **Held-Out Set R-v2 (`N = 72`, `70` zero-overlap w/ E2 train):** V3 URL-Only default threshold FP = `12/72` (`16.67%`; zero-overlap `12/70`); high-confidence (`>=0.70`) FP = `1/72`.
- **E3 Cloaking Lab (`120` scenarios):** `84/84` phishing caught, `1/36` benign FPs.
