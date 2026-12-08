# E2 v3 Report — Real Live RDAP Infrastructure Forensics (4-Model Ablation)

**Generated UTC:** `2026-12-06T11:40:04.694278+00:00`  
**Fixed Domain Collection Window:** `2026-12-06T11:30:01.778820+00:00` → `2026-12-06T11:31:44.732740+00:00`  
**Live RDAP Query Window:** `2026-12-06T11:31:56.842484+00:00` → `2026-12-06T11:33:44.766942+00:00` (`107.93s`)  
**Pre-Registered Primary Regime:** `all_rows_missing_as_state` (missing RDAP kept as explicit input state `rdap_age_missing` + train-only median imputation)  
**Secondary Regime (Sensitivity Analysis):** `complete_case_rdap_observed_only` (rows without observed RDAP registration date excluded)  
**Temporal Cohort Cutoff:** `2026-09-01T00:00:00+00:00` (`Train`: `n = 300` before cutoff; `Test`: `n = 200` on/after cutoff; `0` domain overlap; `0` SLD-family overlap).

---

## 1. Real-World Dataset Provenance & Achieved Age Composition
- **Phishing (`label = 1`):** PhishTank Verified Online Feed (`online-valid.csv`, exact `submission_time` timestamps). Train (`< 2026-09-01`): `n = 150`; Test (`>= 2026-09-01`): `n = 100`.
- **Legitimate (`label = 0`):** Tranco historical list (`334VL`, `2026-06-01`, Train) + newly-entering domains in Tranco latest list (`Y82ZG`, `2026-12-05`, absent from `334VL`, Test) + Hacker News `Show HN` launches (`hn.algolia.com`, exact `created_at` timestamps, verified absent from PhishTank/OpenPhish and live HTTPS 200–399 with valid TLS). Train: `n = 150`; Test: `n = 100`.
- **Achieved Legitimate Recently Registered Share (`<= 12 months` among RDAP-observed):** **`101/214` (`47.20%`)** (target `>= 25%`; Test set: `44/83`).
- **Achieved Phishing Old/Compromised Share (`> 3 years` among RDAP-observed):** **`64/217` (`29.49%`)** (target `>= 25%`; Test set: `11/95`).
- **Zero Label-Derived Ages:** Every `age_days` value is computed strictly as `(query_utc - registration_date_utc)` from persisted raw RDAP JSON files in `research/results/e2_v3/rdap_raw/`.

---

## 2. Live RDAP Query Outcome Accounting (`n = 500` Domains)
Total backoff retries executed: **`45`** across **`36`** domains.

| RDAP Outcome | Overall | Legitimate (`label=0`) | Phishing (`label=1`) |
| :--- | :---: | :---: | :---: |
| `http_error` | 1 | 0 | 1 |
| `missing_registration_date` | 0 | 0 | 0 |
| `not_registered` | 13 | 0 | 13 |
| `rate_limited` | 1 | 0 | 1 |
| `success` | 431 | 214 | 217 |
| `timeout` | 0 | 0 | 0 |
| `unsupported_tld` | 54 | 36 | 18 |

---

## 3. Primary Evaluation — All Rows Kept (Missing RDAP as Explicit Input State) (`Train n = 300`, `Test n = 200`)
| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 30 | 76.50% `[0.7016, 0.8184]` | 75.24% `[0.6619, 0.8251]` | 79.00% `[0.7002, 0.8583]` | 0.7707 | 26.00% `[0.184, 0.3537]` | 0.8759 | `74/26/21/79` |
| `B_url_plus_domain_sim` | 36 | 77.50% `[0.7123, 0.8274]` | 75.23% `[0.6636, 0.8238]` | 82.00% `[0.7333, 0.883]` | 0.7847 | 27.00% `[0.1927, 0.3643]` | 0.8802 | `73/27/18/82` |
| `C_url_plus_rdap_age` | 36 | 75.50% `[0.691, 0.8094]` | 74.29% `[0.6517, 0.8168]` | 78.00% `[0.6893, 0.85]` | 0.7610 | 27.00% `[0.1927, 0.3643]` | 0.8758 | `73/27/22/78` |
| `D_full_url_sim_rdap` | 42 | 79.00% `[0.7284, 0.8407]` | 77.88% `[0.69, 0.8479]` | 81.00% `[0.7222, 0.8749]` | 0.7941 | 23.00% `[0.1584, 0.3215]` | 0.8900 | `77/23/19/81` |

### Exact Two-Sided McNemar Comparisons
| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant Pairs (`n`) | Exact Two-Sided `p` |
| :--- | :---: | :---: | :---: | :---: |
| `A_vs_C` | 5 | 3 | 8 | `0.726562` |
| `B_vs_D` | 3 | 6 | 9 | `0.507812` |
| `A_vs_D` | 2 | 7 | 9 | `0.179688` |
| `C_vs_D` | 1 | 8 | 9 | `0.039062` |

---

## 4. Secondary Evaluation — Complete-Case Sensitivity Analysis (Missing RDAP Excluded) (`Train n = 253`, `Test n = 178`)
| Model | Feats | Accuracy (95% CI) | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | ROC-AUC | CM (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 30 | 76.97% `[0.7025, 0.8254]` | 79.35% `[0.6998, 0.8636]` | 76.84% `[0.6742, 0.8418]` | 0.7807 | 22.89% `[0.1517, 0.3301]` | 0.8796 | `64/19/22/73` |
| `B_url_plus_domain_sim` | 36 | 78.09% `[0.7146, 0.8354]` | 79.17% `[0.7, 0.8609]` | 80.00% `[0.7086, 0.8681]` | 0.7958 | 24.10% `[0.1617, 0.3431]` | 0.8791 | `63/20/19/76` |
| `C_url_plus_rdap_age` | 36 | 75.84% `[0.6905, 0.8154]` | 78.26% `[0.6879, 0.8546]` | 75.79% `[0.6628, 0.8329]` | 0.7701 | 24.10% `[0.1617, 0.3431]` | 0.8729 | `63/20/23/72` |
| `D_full_url_sim_rdap` | 42 | 76.97% `[0.7025, 0.8254]` | 78.12% `[0.6886, 0.8522]` | 78.95% `[0.6971, 0.8594]` | 0.7853 | 25.30% `[0.1719, 0.356]` | 0.8845 | `62/21/20/75` |

### Exact Two-Sided McNemar Comparisons
| Comparison | First Only Correct (`a`) | Second Only Correct (`b`) | Discordant Pairs (`n`) | Exact Two-Sided `p` |
| :--- | :---: | :---: | :---: | :---: |
| `A_vs_C` | 5 | 3 | 8 | `0.726562` |
| `B_vs_D` | 3 | 1 | 4 | `0.625000` |
| `A_vs_D` | 4 | 4 | 8 | `1.000000` |
| `C_vs_D` | 1 | 3 | 4 | `0.625000` |

---

## 5. RDAP-Age Shuffle Control (Primary Regime, `5` Shuffles)
Randomly permuting Block C (RDAP age features) across rows independently in Train and Test tests whether any gain from adding RDAP age comes from genuine domain-age association rather than added dimensionality/noise:

| Model | Real Acc | Shuffled Acc (Mean ± Std) | Δ Acc (Real − Shuf) | Real F1 | Shuffled F1 (Mean ± Std) | Δ F1 | McNemar (Shuf vs Real, seed=42) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `C_url_plus_rdap_age` | 75.50% | 77.70% ± 0.93% | -2.20 pp | 0.7610 | 0.7848 ± 0.0118 | -0.0238 | `p = 0.145996` (`n=12`) |
| `D_full_url_sim_rdap` | 79.00% | 78.00% ± 0.63% | +1.00 pp | 0.7941 | 0.7889 ± 0.0070 | +0.0052 | `p = 0.753906` (`n=10`) |

---

## 6. Adversarial / Misleading-Age Subgroup Breakdown (Primary Test Set)
Evaluates the exact failure modes where domain registration age points in the **wrong** direction — recently registered legitimate domains (`<= 12 months`) and old compromised phishing domains (`> 3 years`):

| Model | Recent Legit `<= 365d` FPR (`n=44`) | Old Phish `> 3yr` Recall (`n=11`) | Est. Legit `> 365d` FPR (`n=39`) | Young Phish `<= 3yr` Recall (`n=84`) | Missing-RDAP Acc (`n=22`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `A_url_lexical` | 25.0% (11/44) `[0.1457, 0.3944]` | 81.8% (9/11) `[0.523, 0.9486]` | 30.8% (12/39) | 78.6% (66/84) | 81.8% (18/22) |
| `B_url_plus_domain_sim` | 27.3% (12/44) `[0.1635, 0.4185]` | 81.8% (9/11) `[0.523, 0.9486]` | 30.8% (12/39) | 82.1% (69/84) | 81.8% (18/22) |
| `C_url_plus_rdap_age` | 25.0% (11/44) `[0.1457, 0.3944]` | 81.8% (9/11) `[0.523, 0.9486]` | 33.3% (13/39) | 76.2% (64/84) | 86.4% (19/22) |
| `D_full_url_sim_rdap` | 18.2% (8/44) `[0.0951, 0.3196]` | 81.8% (9/11) `[0.523, 0.9486]` | 30.8% (12/39) | 79.8% (67/84) | 86.4% (19/22) |

---

## 7. Methodological Limitations & Threats to Validity
- **Feed & URL-Structure Bias:** Tranco provides root domain names (`https://<domain>/`) without deep URL paths, whereas PhishTank supplies full landing URLs (often containing paths, query parameters, and tokens) and Show HN supplies mixed root and path URLs. Consequently, **Model A (URL lexical)** captures path-presence differences between feeds in addition to purely malicious lexical cues; this makes **Model A** a strong baseline and highlights why incremental gains from RDAP age (`C vs A`, `D vs B`) must be interpreted alongside the subgroup and shuffle-control analyses.
- **Source Composition Bias:** Show HN skews toward developer/startup launches (heavy `.ai`, `.dev`, `.io`, `.com` representation) and PhishTank skews toward user-submitted phishing campaigns that remain online through verification; neither represents a uniform random sample of global web traffic.
- **RDAP Privacy Redaction & TLD Coverage:** Several ccTLDs (e.g., `.de`, `.eu`, `.ru`, `.io` rate limits, or registries lacking IANA RDAP endpoints) either omit `registration` event dates under GDPR/registry policy (`missing_registration_date`), lack RDAP servers (`unsupported_tld`), or throttle automated clients (`rate_limited`). Treating missing RDAP as an explicit input state in the primary regime prevents survivorship bias, while the complete-case sensitivity table quantifies impact on observed-RDAP domains only.
- **Point-in-Time Age Measurement:** RDAP registration ages are measured as of the fixed live query UTC window (`2026-12-06`), not retroactively at each PhishTank `submission_time` or Show HN `created_at` (though all timestamps fall within 2026, so age drift within the year is bounded by `< 11 months` and identical across classes).
- **Subgroup Sample Sizes:** Subgroup Wilson 95% CIs reflect finite test-set subgroup counts and should not be extrapolated as population-wide error rates without larger multi-month longitudinal crawls.
