# E2 v3.1 Report — Pre-Registered Real Live RDAP Infrastructure Forensics (4-Model Ablation)

**Generated UTC:** `2026-12-06T12:22:18.114245+00:00`  
**Pre-Registration Lock:** `research/e2_v3_1/PREREGISTRATION.md` (`SHA-256: a0b8c7481f5f9629074c2fca957b96277ac1414f4b74b0e3fe4500e1127bb21b`)  
**Fixed Domain Collection Window:** `2026-12-06T12:12:57.226148+00:00` → `2026-12-06T12:16:18.434901+00:00`  
**Live RDAP Query Window:** `2026-12-06T12:16:46.581382+00:00` → `2026-12-06T12:21:06.919738+00:00` (`260.35s`)  
**Primary URL Representation:** Root-domain normalized (`https://<registrable_domain>/` for BOTH classes)  
**Primary Age Feature:** `age_at_seen_days = (feed_timestamp_utc - registration_date_utc) / 86400`  
**Primary Regime:** `root_domain_all_rows_missing_as_state` (missing RDAP kept as explicit state `rdap_age_missing=1` + train-only median imputation)  
**Temporal Cutoff:** `2026-11-18T00:00:00+00:00` (`Train`: `n = 780`; `Test`: `n = 520`; `0` domain overlap; `0` SLD-family overlap).

---

## 1. Differences from E2 v3 (Fixes Applied)
1. **External Pre-Registration Lock:** Locked `PREREGISTRATION.md` + `PREREGISTRATION.sha256` with UTC timestamp BEFORE any data collection.
2. **Eliminated Feed-Structure / Path Confounding:** Normalized EVERY URL in BOTH classes to `https://<registrable_domain>/` in the primary evaluation (with raw full-URL sensitivity reported separately in Section 5).
3. **Eliminated Train/Test Source & Age-Shift Confounding:** Used the **exact same sources** in both Train and Test (`PhishTank` for phishing; 50% `Tranco Top-100k x HN Story` + 50% HTTPS-verified `Show HN` for legitimate) within a tight temporal window (`2026-10-01` → `2026-12-06`, cutoff `2026-11-18`), enforced by a pre-registered age-distribution-balance gate.
4. **Point-of-Sighting Age (`age_at_seen`):** Switched primary age feature from `age_at_query` to `age_at_seen = feed_timestamp - registration_date` with an explicit post-feed re-registration guard (`> 2 days` treated as missing).
5. **Increased Statistical Power + Holm Correction + Power Note:** Scaled from `n = 500` (`Test = 200`) to `n = 1300` (`Test = 520`), added Holm-Bonferroni correction (`m = 4`), explicit minimum-detectable-effect power notes, and `20`-repeat RDAP-age shuffle controls.

---

## 2. Pre-Modeling Age Distribution (`age_at_seen_days`) & Balance Gate
**Pre-Registered Age-Balance Gate (`|Δ share| <= 0.20` and consistent median direction):** **`PASSED`**

| Class × Source × Split | Observed `n` | Median `age_at_seen` (d) | Share `<= 365d` | Share `> 1095d` |
| :--- | :---: | :---: | :---: | :---: |
| `legitimate|hn_show_hn_verified|test` | 118 | 56.72 | 78.8% (93) | 10.2% (12) |
| `legitimate|hn_show_hn_verified|train` | 173 | 69.08 | 76.9% (133) | 12.1% (21) |
| `legitimate|tranco_Y82ZG_hn_story|test` | 113 | 9225.63 | 0.9% (1) | 99.1% (112) |
| `legitimate|tranco_Y82ZG_hn_story|train` | 175 | 8711.86 | 0.6% (1) | 96.6% (169) |
| `phishing|phishtank_online_valid|test` | 230 | 3.26 | 91.7% (211) | 4.8% (11) |
| `phishing|phishtank_online_valid|train` | 348 | 4.01 | 82.5% (287) | 12.4% (43) |

| Class × Split (Combined) | Observed `n` | Median `age_at_seen` (d) | Median `age_at_query` (d) | Share `<= 365d` | Share `> 1095d` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `legitimate|test` | 231 | 2708.48 | 2715.25 | 40.7% | 53.7% |
| `legitimate|train` | 348 | 2119.37 | 2170.35 | 38.5% | 54.6% |
| `phishing|test` | 230 | 3.26 | 15.27 | 91.7% | 4.8% |
| `phishing|train` | 348 | 4.01 | 44.43 | 82.5% | 12.4% |

---

## 3. Live RDAP Query Outcome Accounting (`n = 1300` Domains)
Total backoff retries executed: **`304`** across **`157`** domains.

| RDAP Outcome | Overall | Legit Train | Legit Test | Phish Train | Phish Test |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `http_error` | 0 | 0 | 0 | 0 | 0 |
| `missing_registration_date` | 2 | 1 | 0 | 1 | 0 |
| `not_registered` | 12 | 0 | 1 | 7 | 4 |
| `post_feed_reregistration` | 0 | 0 | 0 | 0 | 0 |
| `rate_limited` | 23 | 0 | 0 | 5 | 18 |
| `success` | 1157 | 348 | 231 | 348 | 230 |
| `timeout` | 0 | 0 | 0 | 0 | 0 |
| `unsupported_tld` | 106 | 41 | 28 | 29 | 8 |

---

## 4. Primary Evaluation — Root-Domain URLs, All Rows Kept (Missing RDAP as State) (`Train n = 780`, `Test n = 520`)
| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 30 | 80.96% `[0.7736, 0.841]` | 86.10% `[0.8094, 0.9003]` | 73.85% `[0.6818, 0.7881]` | 0.7950 | 11.92% `[0.0853, 0.1643]` | 0.8860 | `229/31/68/192` |
| `B_url_plus_domain_sim` | 36 | 82.69% `[0.792, 0.857]` | 88.64% `[0.8376, 0.9218]` | 75.00% `[0.694, 0.7987]` | 0.8125 | 9.62% `[0.066, 0.1381]` | 0.8976 | `235/25/65/195` |
| `C_url_plus_rdap_age` | 36 | 85.77% `[0.825, 0.8851]` | 85.77% `[0.81, 0.895]` | 85.77% `[0.81, 0.895]` | 0.8577 | 14.23% `[0.105, 0.19]` | 0.9352 | `223/37/37/223` |
| `D_full_url_sim_rdap` | 42 | 83.46% `[0.8003, 0.8641]` | 82.22% `[0.7722, 0.8632]` | 85.38% `[0.8058, 0.8916]` | 0.8377 | 18.46% `[0.1422, 0.2362]` | 0.9282 | `212/48/38/222` |

### Exact Two-Sided McNemar Tests (Unadjusted + Holm-Bonferroni `m = 4`) & Power Notes
| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant (`n`) | Unadjusted `p` | Holm-Adjusted `p` | Min Detectable ΔAcc (`α=0.05` / `80% power`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `C_vs_A` | 53 | 28 | 81 | `0.007276` | `0.029102` | 3.65 pp / 4.86 pp |
| `D_vs_B` | 41 | 37 | 78 | `0.734342` | `0.734342` | 3.85 pp / 5.01 pp |
| `D_vs_A` | 54 | 41 | 95 | `0.218054` | `0.436107` | 4.04 pp / 5.37 pp |
| `D_vs_C` | 8 | 20 | 28 | `0.035698` | `0.107094` | 2.31 pp / 2.84 pp |

---

## 5A. Secondary Sensitivity — Root-Domain URLs, Complete-Case (Missing RDAP Excluded) (`Train n = 696`, `Test n = 461`)
| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 30 | 82.65% `[0.7892, 0.8583]` | 87.13% `[0.8181, 0.9106]` | 76.52% `[0.7064, 0.8154]` | 0.8148 | 11.26% `[0.078, 0.1598]` | 0.9006 | `205/26/54/176` |
| `B_url_plus_domain_sim` | 36 | 82.65% `[0.7892, 0.8583]` | 85.38% `[0.7999, 0.895]` | 78.70% `[0.7296, 0.8349]` | 0.8190 | 13.42% `[0.0962, 0.1842]` | 0.9015 | `200/31/49/181` |
| `C_url_plus_rdap_age` | 36 | 85.68% `[0.8219, 0.8859]` | 85.65% `[0.8054, 0.896]` | 85.65% `[0.8054, 0.896]` | 0.8565 | 14.29% `[0.1036, 0.1938]` | 0.9363 | `198/33/33/197` |
| `D_full_url_sim_rdap` | 42 | 85.47% `[0.8196, 0.8839]` | 85.59% `[0.8045, 0.8955]` | 85.22% `[0.8005, 0.8922]` | 0.8540 | 14.29% `[0.1036, 0.1938]` | 0.9337 | `198/33/34/196` |

### Exact Two-Sided McNemar Tests (Unadjusted + Holm-Bonferroni `m = 4`) & Power Notes
| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant (`n`) | Unadjusted `p` | Holm-Adjusted `p` | Min Detectable ΔAcc (`α=0.05` / `80% power`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `C_vs_A` | 37 | 23 | 60 | `0.092461` | `0.369844` | 3.9 pp / 5.0 pp |
| `D_vs_B` | 36 | 23 | 59 | `0.117477` | `0.369844` | 3.69 pp / 4.79 pp |
| `D_vs_A` | 41 | 28 | 69 | `0.148032` | `0.369844` | 4.12 pp / 5.33 pp |
| `D_vs_C` | 14 | 15 | 29 | `1.000000` | `1.000000` | 2.82 pp / 3.42 pp |

---

## 5B. Secondary Sensitivity — Full Unnormalized Feed URLs, All Rows Kept (`Train n = 780`, `Test n = 520`)
| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 30 | 85.00% `[0.8167, 0.8781]` | 85.00% `[0.8015, 0.8883]` | 85.00% `[0.8015, 0.8883]` | 0.8500 | 15.00% `[0.1117, 0.1985]` | 0.9264 | `221/39/39/221` |
| `B_url_plus_domain_sim` | 36 | 86.92% `[0.8375, 0.8955]` | 86.09% `[0.8142, 0.8974]` | 88.08% `[0.8357, 0.9147]` | 0.8707 | 14.23% `[0.105, 0.19]` | 0.9327 | `223/37/31/229` |
| `C_url_plus_rdap_age` | 36 | 85.96% `[0.8271, 0.8868]` | 87.55% `[0.8287, 0.9109]` | 83.85% `[0.7889, 0.8782]` | 0.8566 | 11.92% `[0.0853, 0.1643]` | 0.9465 | `229/31/42/218` |
| `D_full_url_sim_rdap` | 42 | 88.08% `[0.8501, 0.9059]` | 88.67% `[0.842, 0.92]` | 87.31% `[0.8271, 0.9082]` | 0.8798 | 11.15% `[0.0788, 0.1556]` | 0.9515 | `231/29/33/227` |

### Exact Two-Sided McNemar Tests (Unadjusted + Holm-Bonferroni `m = 4`) & Power Notes
| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant (`n`) | Unadjusted `p` | Holm-Adjusted `p` | Min Detectable ΔAcc (`α=0.05` / `80% power`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `C_vs_A` | 24 | 19 | 43 | `0.542384` | `0.859181` | 2.88 pp / 3.64 pp |
| `D_vs_B` | 23 | 17 | 40 | `0.429591` | `0.859181` | 2.69 pp / 3.42 pp |
| `D_vs_A` | 32 | 16 | 48 | `0.029305` | `0.117220` | 3.08 pp / 3.9 pp |
| `D_vs_C` | 18 | 7 | 25 | `0.043285` | `0.129856` | 2.12 pp / 2.6 pp |

---

## 6. RDAP-Age Shuffle Control (Primary Regime, `20` Shuffles)
| Model | Real Acc | Shuffled Acc (Mean ± Std) | Δ Acc | Real F1 | Shuffled F1 (Mean ± Std) | Real AUC | Shuffled AUC (Mean ± Std) | McNemar Real vs Shuf (seed=42) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `C_url_plus_rdap_age` | 85.77% | 81.92% ± 0.76% | +3.85 pp | 0.8577 | 0.8084 ± 0.0086 | 0.9352 | 0.8863 ± 0.0048 | `p = 0.012673` (`a=55, b=31, n=86`) |
| `D_full_url_sim_rdap` | 83.46% | 81.51% ± 0.83% | +1.95 pp | 0.8377 | 0.8086 ± 0.0085 | 0.9282 | 0.8865 ± 0.0055 | `p = 0.203117` (`a=51, b=38, n=89`) |

---

## 7. Adversarial / Misleading-Age Subgroup Breakdown (Primary Test Set)
| Model | Recent Legit `<= 365d` FPR (`n=94`) | Old Phish `> 3yr` Recall (`n=11`) | Est. Legit `> 365d` FPR (`n=137`) | Young Phish `<= 3yr` Recall (`n=219`) | Missing-RDAP Acc (`n=59`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 13.8% (13/94) `[0.0826, 0.2224]` | 36.4% (4/11) `[0.1517, 0.6462]` | 12.4% (17/137) | 78.1% (171/219) | 76.3% (45/59) `[0.6403, 0.8531]` |
| `B_url_plus_domain_sim` | 10.6% (10/94) `[0.0588, 0.1849]` | 36.4% (4/11) `[0.1517, 0.6462]` | 8.8% (12/137) | 77.6% (170/219) | 79.7% (47/59) `[0.6773, 0.8796]` |
| `C_url_plus_rdap_age` | 20.2% (19/94) `[0.1334, 0.2943]` | 18.2% (2/11) `[0.0514, 0.477]` | 6.6% (9/137) | 88.1% (193/219) | 81.4% (48/59) `[0.6962, 0.8926]` |
| `D_full_url_sim_rdap` | 23.4% (22/94) `[0.1599, 0.329]` | 18.2% (2/11) `[0.0514, 0.477]` | 9.5% (13/137) | 87.7% (192/219) | 74.6% (44/59) `[0.622, 0.8394]` |

---

## 8. Honest Interpretation, Power Boundaries & Limitations
- **Statistical Interpretation Discipline:** Any comparison with Holm-adjusted `p >= 0.05` is interpreted as **not statistically distinguishable from zero at this sample size and discordant-pair count** (bounded by the reported 95% Wilson CIs and minimum-detectable-effect power column), never as proof of zero effect.
- **Feed & Source Bias:** PhishTank reflects user-submitted phishing sites that remain online through community verification; `Tranco × HN Story` and `Show HN` reflect developer/technology-oriented web domains. Root-domain normalization eliminates URL path/query structural leakage between feeds, while the full-URL sensitivity table (Section 5B) quantifies how much additional signal comes from full paths.
- **RDAP Coverage & Redaction:** Non-RDAP ccTLDs (`unsupported_tld`), taken-down phishing domains (`not_registered`), post-feed re-registrations (`post_feed_reregistration`), and registry rate limits (`rate_limited`) create incomplete RDAP coverage; comparing Section 4 (all rows kept with missingness flag) vs. Section 5A (complete-case) isolates whether gains come from observed domain ages or from missingness patterns.
