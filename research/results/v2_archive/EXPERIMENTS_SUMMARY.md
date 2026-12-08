# CloakTrace-AI — Audit-Grade Experimental Evaluation (v2, E1–E5)

**Generated (UTC):** `2026-12-06T10:17:26.735130+00:00`  
**Environment:** `Darwin 27.0.0` (arm64, 8 CPUs) · Python `3.14.6` · scikit-learn `1.9.0` · ONNX Runtime `1.31.1`  
**Central Scientific Claim:** *Browser-side observation, combined with multimodal detection and cryptographically verifiable evidence preservation, can improve the detection and forensic capture of phishing content concealed from conventional server-side crawlers.*

---

## Audit 0. Data Leakage & Dataset Integrity Audit
- **Dataset Inspected:** `modern_phishing_dataset_2026.csv` (`77,209` rows, `20,997` unique domains, `4` cross-class domains, top-10 domain share = `15.1%`).
- **Top Feature–Label Correlations:** `{'max_char_repeat_count': 0.8435, 'num_query_params': 0.8214, 'query_entropy': 0.8168, 'num_special_chars': 0.8067, 'path_length': 0.7426}`.
- Domain repetition risk: 77,209 URLs come from only 20,997 unique domains (top-10 benign domains account for 15.1% of all rows). Random train/test splits leak repeated domains across folds.
- Synthetic shortcut correlations: [('max_char_repeat_count', 0.8435), ('num_query_params', 0.8214), ('query_entropy', 0.8168)] exhibit >0.80 linear correlation due to templated benign query generation in build_large_scale_dataset.py.
- Mitigation applied in E1: deduplicate to 1 URL per unique domain + 5-fold StratifiedGroupKFold grouped by registrable domain, AND evaluate independently on the public UCI ML Phishing Dataset (11,055 samples).

---

## E1. Leakage-Free Baselines, Independent UCI Benchmark & 120-Page Modality Ablation

### E1-A. Domain-Deduplicated 5-Fold `StratifiedGroupKFold` (Zero Domain Overlap; n=20,960 unique hosts, overlap=0)
| Model | Accuracy (Mean ± Std) | Precision | Recall | F1 (Mean ± Std) | ROC-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| LogisticRegression | 99.92±0.04% | 99.94% | 99.98% | 0.9996±0.0002 | 0.9965 | 11.21% |
| RandomForest (12-D Basic) | 99.82±0.06% | 99.83% | 99.99% | 0.9991±0.0003 | 0.9825 | 32.86% |
| RandomForest (Full) | 99.93±0.05% | 99.93% | 100.00% | 0.9996±0.0002 | 1.0000 | 13.98% |
| HistGradientBoosting | 99.79±0.13% | 99.91% | 99.88% | 0.9990±0.0006 | 0.9892 | 17.75% |
| CatBoost | 99.94±0.05% | 99.94% | 100.00% | 0.9997±0.0002 | 0.9991 | 12.16% |

### E1-B. Independent Public Benchmark: UCI ML Phishing Dataset (n=11,055, 5-Fold Stratified CV)
| Model | Accuracy (Mean ± Std) | Precision | Recall | F1 (Mean ± Std) | ROC-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| LogisticRegression | 92.72±0.49% | 92.92% | 90.46% | 0.9167±0.0062 | 0.9788 | 5.49% |
| RandomForest (12-D Basic) | 90.80±0.56% | 91.22% | 87.69% | 0.8941±0.0076 | 0.9627 | 6.72% |
| RandomForest (Full) | 97.01±0.26% | 97.57% | 95.65% | 0.9660±0.0031 | 0.9965 | 1.90% |
| HistGradientBoosting | 96.92±0.17% | 97.12% | 95.90% | 0.9650±0.0018 | 0.9964 | 2.27% |
| CatBoost | 97.15±0.22% | 97.65% | 95.88% | 0.9676±0.0026 | 0.9966 | 1.84% |

### E1-C (BENCHMARK Split). Fair Modality Ablation (with Benign-Login FPR Stress Test)
| Configuration | Accuracy (95% CI) | Recall (95% CI) | F1 | Overall FPR | Benign-Login FP |
| :--- | :---: | :---: | :---: | :---: | :---: |
| URL-Only (32-D ML) | 66.67% `[56.0, 75.8]` | 70.00% `[57.5, 80.1]` | 0.7500 | 41.67% | 10/12 |
| URL + Domain Forensics (No DOM) | 66.67% `[56.0, 75.8]` | 70.00% `[57.5, 80.1]` | 0.7500 | 41.67% | 10/12 |
| URL + Browser DOM/NLP (No Forensics) | 100.00% `[95.6, 100.0]` | 100.00% `[94.0, 100.0]` | 1.0000 | 0.00% | 0/12 |
| CloakTrace-AI Full Multimodal (URL+DOM+NLP+Forensics) | 100.00% `[95.6, 100.0]` | 100.00% `[94.0, 100.0]` | 1.0000 | 0.00% | 0/12 |

### E1-C (HOLDOUT Split). Fair Modality Ablation (with Benign-Login FPR Stress Test)
| Configuration | Accuracy (95% CI) | Recall (95% CI) | F1 | Overall FPR | Benign-Login FP |
| :--- | :---: | :---: | :---: | :---: | :---: |
| URL-Only (32-D ML) | 52.78% `[37.0, 68.0]` | 50.00% `[31.4, 68.6]` | 0.5854 | 41.67% | 5/6 |
| URL + Domain Forensics (No DOM) | 52.78% `[37.0, 68.0]` | 50.00% `[31.4, 68.6]` | 0.5854 | 41.67% | 5/6 |
| URL + Browser DOM/NLP (No Forensics) | 100.00% `[90.4, 100.0]` | 100.00% `[86.2, 100.0]` | 1.0000 | 0.00% | 0/6 |
| CloakTrace-AI Full Multimodal (URL+DOM+NLP+Forensics) | 100.00% `[90.4, 100.0]` | 100.00% `[86.2, 100.0]` | 1.0000 | 0.00% | 0/6 |

---

## E2. Infrastructure & Domain Forensics Ablation (n=100: 50 Legitimate + 50 Subtle Lookalikes)
| Configuration | Accuracy (95% CI) | Precision | Recall (95% CI) | F1 | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| URL ML Only | 81.00% `[0.7222, 0.8749]` | 100.00% | 62.00% `[0.4815, 0.7414]` | 0.7654 | 0.00% |
| URL ML + Domain Forensics | 95.00% `[0.8882, 0.9785]` | 100.00% | 90.00% `[0.7864, 0.9565]` | 0.9474 | 0.00% |

**Recall Gain:** `+28.00%` · **McNemar Exact Test:** `p = 0.000122` (discordant pairs: 14).

---

## E3. Expanded Controlled Cloaking Lab (n=120: 84 Benchmark + 36 Unseen Holdout)
> **Scope Caveat:** Browser-side forensic capture fidelity reflects the 6 tested laboratory cloaking mechanisms and does not claim universal immunity against all real-world cloaking (e.g., IP/ASN geo-fencing or CAPTCHA gates).

| Split | Collector | Accuracy | Recall (95% CI) | Forensic Capture Fidelity (95% CI) | FPR | Benign-Login FPR | McNemar p |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `benchmark` (n=84) | Server-Side Crawler | 58.33% | 41.67% `[0.3006, 0.5427]` | 20.00% `[0.1183, 0.3178]` | 0.00% | 0.00% | — |
| `benchmark` (n=84) | **CloakTrace-AI Browser** | **100.00%** | **100.00%** `[0.9398, 1.0]` | **100.00%** `[0.9398, 1.0]` | **0.00%** | **0.00%** | `0.0` |
| `holdout` (n=36) | Server-Side Crawler | 61.11% | 41.67% `[0.2447, 0.6117]` | 25.00% `[0.12, 0.449]` | 0.00% | 0.00% | — |
| `holdout` (n=36) | **CloakTrace-AI Browser** | **100.00%** | **100.00%** `[0.862, 1.0]` | **100.00%** `[0.862, 1.0]` | **0.00%** | **0.00%** | `0.000122` |
| `combined_all` (n=120) | Server-Side Crawler | 59.17% | 41.67% `[0.3171, 0.5235]` | 21.43% `[0.1401, 0.3135]` | 0.00% | 0.00% | — |
| `combined_all` (n=120) | **CloakTrace-AI Browser** | **100.00%** | **100.00%** `[0.9563, 1.0]` | **100.00%** `[0.9563, 1.0]` | **0.00%** | **0.00%** | `0.0` |

### Per-Mechanism Breakdown (`combined_all`, n=120)
| Cloaking Mechanism | Samples | Crawler Detected | Crawler Forensic Fidelity | Browser Detected | Browser Forensic Fidelity |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `none` | 18 | 18/18 | 18/18 | 18/18 | 18/18 |
| `ua_cloak` | 11 | 4/11 | 0/11 | 11/11 | 11/11 |
| `referer_cloak` | 11 | 3/11 | 0/11 | 11/11 | 11/11 |
| `js_cloak` | 11 | 2/11 | 0/11 | 11/11 | 11/11 |
| `header_cloak` | 11 | 3/11 | 0/11 | 11/11 | 11/11 |
| `ephemeral_cloak` | 11 | 3/11 | 0/11 | 11/11 | 11/11 |
| `multi_cloak` | 11 | 2/11 | 0/11 | 11/11 | 11/11 |

---

## E4. Zero-Leakage OOD Adversarial Evasion (500 Phish + 100 Benign Login Control) & Multi-Logo dHash
| Test Family | Type | Samples | URL ML Only | CloakTrace-AI Stack (95% CI) |
| :--- | :--- | :---: | :---: | :---: |
| `ood_subdomain_impersonation` | Recall (Phish) | 100 | 100.00% | 100.00% `[0.963, 1.0]` |
| `ood_turkish_idn_homoglyph` | Recall (Phish) | 100 | 100.00% | 100.00% `[0.963, 1.0]` |
| `ood_shortener_redirect_chain` | Recall (Phish) | 100 | 0.00% | 100.00% `[0.963, 1.0]` |
| `ood_compromised_cms_urgent` | Recall (Phish) | 100 | 0.00% | 100.00% `[0.963, 1.0]` |
| `ood_clean_url_subtle_social_eng` | Recall (Phish) | 100 | 57.00% | 50.00% `[0.4038, 0.5962]` |
| `ood_benign_login_control` | **FPR (Benign Login)** | 100 | 100.00% | **0.00%** `[0.0, 0.037]` |
| **Overall (n=600)** | Acc / Rec / FPR | 600 | 42.83% / 51.40% / 100.00% | **91.67% / 90.00% / 0.00%** (McNemar `p=0.0`) |

### Multi-Logo Visual 64-bit dHash Limitations (5 Logos × 7 Perturbations, Threshold ≤ 10)
| Perturbation | Mean Hamming ± Std (/64) | Match Rate |
| :--- | :---: | :---: |
| `exact_copy` | 0.0 ± 0.0 | 5/5 (100%) |
| `resize_32x32` | 0.8 ± 0.75 | 5/5 (100%) |
| `jpeg_quality_40` | 1.0 ± 0.0 | 5/5 (100%) |
| `brightness_+25pct` | 0.8 ± 0.75 | 5/5 (100%) |
| `crop_15pct_border` | 28.6 ± 9.79 | 0/5 (0%) |
| `rotate_15deg` | 19.6 ± 6.77 | 1/5 (20%) |
| `color_inverted` | 55.6 ± 4.76 | 0/5 (0%) |

---

## E5. Forensic Reliability (8 Tests) & Per-Stage Latency Benchmark

### E5-A. Cryptographic & Operational Forensic Verification (Ed25519 + SHA-256 + Hash Chain)
| Scenario | Expected Valid | Observed Valid | Result |
| :--- | :---: | :---: | :---: |
| `1_authentic_sealed_case` | True | True | PASS |
| `2_relocated_copied_bundle_portability` | True | True | PASS |
| `3_wrong_public_key_rejection` | False | False | PASS |
| `4_artifact_byte_injection` | False | False | PASS |
| `5_manifest_sha256_forgery_caught_by_ed25519` | False | False | PASS |
| `6_signed_manifest_json_forgery` | False | False | PASS |
| `7_custody_log_chain_tamper` | False | False | PASS |
| `8_interrupted_acquisition_missing_artifact` | False | False | PASS |

### E5-B. Per-Stage Execution Latency (Warmup=20, Compute N=200, Disk I/O N=35)
> **Scope Note:** Measures local compute & disk forensic sealing stages; live network RDAP/WHOIS/TLS lookups add network RTT (typically 150–650 ms when uncached).

| Pipeline Stage | N | Mean ± Std (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `stage_1_feature_extraction_32d` | 200 | 0.149 ± 0.015 | 0.147 | 0.153 | 0.196 |
| `stage_2_random_forest_pkl` | 200 | 2.846 ± 0.172 | 2.776 | 3.117 | 3.547 |
| `stage_3_onnx_runtime` | 200 | 0.011 ± 0.007 | 0.009 | 0.021 | 0.037 |
| `stage_4_nlp_tfidf_logreg` | 200 | 0.23 ± 0.058 | 0.212 | 0.282 | 0.482 |
| `stage_5_visual_dhash_64bit` | 200 | 0.029 ± 0.011 | 0.026 | 0.034 | 0.095 |
| `stage_6_domain_lexical_forensics` | 200 | 0.036 ± 0.011 | 0.033 | 0.046 | 0.11 |
| `stage_7_combined_local_pipeline_onnx` | 200 | 0.441 ± 0.074 | 0.424 | 0.518 | 0.658 |
| `stage_8_ed25519_evidence_seal` | 35 | 1.066 ± 0.138 | 1.003 | 1.379 | 1.528 |
| `stage_9_ed25519_evidence_verify` | 35 | 0.484 ± 0.062 | 0.465 | 0.634 | 0.703 |
