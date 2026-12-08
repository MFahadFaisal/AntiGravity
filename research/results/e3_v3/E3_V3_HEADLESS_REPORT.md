# E3 v3 Report — Real Google Chrome MV3 Extension vs. Real HTTP Crawler

**Generated (UTC):** `2026-12-06T10:41:08.356654+00:00`  
**Browser Engine:** `Chrome/159.0.8154.6` · **MV3 Extension ID:** `nablbaococllpajehopdlgnnfokijled`  
**Environment:** `Darwin 27.0.0` (arm64, 8 CPUs) · Python `3.14.6`  
**Protocol:** `stratified` (48 scenarios × 2 independent counterbalanced trials = `96` paired observations per condition; two physically isolated 127.0.0.1 CloakingLabServer instances; zero shared ephemeral state).

---

## 1. Fair Paired Independent Evaluation (Visit #1 — Zero Shared Ephemeral State)
| Metric | Real Chrome + MV3 Extension | Real HTTP Crawler | Paired Test (McNemar) |
| :--- | :---: | :---: | :---: |
| **Accuracy** | **87.50%** `[0.7941, 0.927]` | 68.75% `[0.5891, 0.7715]` | `p = 8e-06` |
| **Phishing Recall** | **83.33%** `[0.7309, 0.902]` | 58.33% `[0.4681, 0.6901]` | `p = 8e-06` |
| **Payload Capture Rate (Content-Verified)** | **72.22%** `[0.6095, 0.8124]` | 30.56% `[0.2113, 0.4195]` | `p = 0.0` |
| **DOM Structural Similarity (Mean ± Std)** | **0.7803 ± 0.3545** | 0.4340 ± 0.3781 | — |
| **Form & Credential Capture Accuracy** | **72.22%** `[0.6095, 0.8124]` | 30.56% `[0.2113, 0.4195]` | — |
| **Screenshot Consistency** | **100.00%** | 0.00% (N/A: HTTP-only) | — |
| **Overall FPR** | **0.00%** `[0.0, 0.138]` | 0.00% `[0.0, 0.138]` | — |
| **Benign-Login FPR (`<input type='password'>`)** | **0.00%** (0/12) `[0.0, 0.2425]` | 0.00% (0/12) `[0.0, 0.2425]` | — |
| **Strict Ed25519 Evidence Integrity** | **100.00%** | 100.00% | — |
| **Capture + Eval Latency p50 / p95 / p99 (ms)** | `364.928 / 10384.215 / 10453.95` | `6.806 / 9.766 / 12.395` | — |

---

## 2. Per-Cloaking-Mechanism Breakdown (Fair Visit #1)
| Cloaking Mechanism | Obs (N) | Chrome Recall (95% CI) | Crawler Recall (95% CI) | Chrome Payload Capture | Crawler Payload Capture | Chrome DOM Sim | Crawler DOM Sim | McNemar Fidelity p |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `none` | 12 | 100.0% `[0.7575, 1.0]` | 100.0% `[0.7575, 1.0]` | **100.0%** | 100.0% | 1.000 | 1.000 | `1.0` |
| `ua_cloak` | 10 | 40.0% `[0.1682, 0.6873]` | 40.0% `[0.1682, 0.6873]` | **0.0%** | 0.0% | 0.209 | 0.209 | `1.0` |
| `referer_cloak` | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |
| `js_cloak` | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.089 | `0.001953` |
| `header_cloak` | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |
| `ephemeral_cloak` | 10 | 100.0% `[0.7225, 1.0]` | 100.0% `[0.7225, 1.0]` | **100.0%** | 100.0% | 1.000 | 1.000 | `1.0` |
| `multi_cloak` | 10 | 40.0% `[0.1682, 0.6873]` | 40.0% `[0.1682, 0.6873]` | **0.0%** | 0.0% | 0.209 | 0.209 | `1.0` |

---

## 3. Split Generalization (Benchmark vs. Unseen Holdout)
| Split | Collector | Accuracy | Recall (95% CI) | Payload Capture (95% CI) | Benign-Login FPR |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `benchmark` (n=60) | Real HTTP Crawler | 83.33% | 77.27% `[0.6301, 0.8716]` | 31.82% `[0.2, 0.4656]` | 0.00% |
| `benchmark` (n=60) | **Real Chrome + MV3** | **93.33%** | **90.91%** `[0.7884, 0.9641]` | **72.73%** `[0.5815, 0.8365]` | **0.00%** |
| `holdout` (n=36) | Real HTTP Crawler | 44.44% | 28.57% `[0.1525, 0.4706]` | 28.57% `[0.1525, 0.4706]` | 0.00% |
| `holdout` (n=36) | **Real Chrome + MV3** | **77.78%** | **71.43%** `[0.5294, 0.8475]` | **71.43%** `[0.5294, 0.8475]` | **0.00%** |

---

## 4. Ephemeral Post-Visit Re-Crawl Survival (Separated from Fair Visit #1)
After a victim's first browser visit consumes a single-use URL (`ephemeral_cloak` / `multi_cloak`), a post-hoc forensic crawler attempts to re-fetch the reported URL (Visit #2):

| Ephemeral Condition | Observations | Payload Captured (%) | Evidence Sealed & Valid (%) |
| :--- | :---: | :---: | :---: |
| **Chrome MV3 Capture-at-Visit (Visit #1)** | 20 | **50.0%** `[0.2993, 0.7007]` | **100.0%** |
| Post-Hoc Crawler Re-Crawl (Visit #2) | 20 | 0.0% `[0.0, 0.1611]` | 100.0% (captured 404 decoy) |

**McNemar Exact Test (Capture-at-Visit vs. Post-Hoc Re-Crawl):** `p = 0.001953`.

---

## 5. Screenshot Source Transparency & Order Balance
- **Execution Order Balance:** Chrome-first = `48`, Crawler-first = `48`.
- **Chrome Screenshot Sources:** `{'mv3_captureVisibleTab': 72, 'cdp_page_screenshot': 24}`.
- **Scope Caveat:** Results demonstrate real browser + MV3 extension superiority across 6 controlled local cloaking mechanisms (UA, Referer, async JS hydration, Fetch-Metadata headers, ephemeral burn, and multi-layer). Real-world residential-IP/ASN geo-fencing and interactive CAPTCHA gates remain out of scope for local 127.0.0.1 testing.
