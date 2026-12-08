# E3 v3.2 Frozen Report — Real Google Chrome MV3 Extension vs. Real HTTP Crawler

**Package Version:** `v3.2` (Immutable raw run: `2026-12-06T10:45:40.558298+00:00`)  
**Browser Engine:** `Chrome/159.0.8154.6` · **MV3 Extension ID:** `nablbaococllpajehopdlgnnfokijled`  
**Environment:** `Darwin 27.0.0` (arm64, 8 CPUs) · Python `3.14.6`  
**Protocol:** `stratified` — `48` unique scenarios × `2` independent counterbalanced trials = **`96` paired observations per condition** (`48` Chrome-first, `48` Crawler-first) on two physically isolated `127.0.0.1` `CloakingLabServer` instances with zero shared ephemeral state. Failed Chrome extension captures: **`0/96`**.

### Complete Sample Accounting (`24 Benign + 72 Phishing = 96 Paired Observations`)
- **Benign Observations (`n = 24`):** `12` clean non-login pages + `12` benign login pages (`<input type="password">`).
- **Phishing Observations (`n = 72`):** `12` uncloaked (`none`) + `60` cloaked (`10` each across `ua_cloak`, `referer_cloak`, `js_cloak`, `header_cloak`, `ephemeral_cloak`, `multi_cloak`).
- **Test Suite Accounting:** `tests/test_research_suite.py` (bundled standalone) collects **9 pytest tests** (cloaking lab, Ed25519 security regressions, DOM comparator, dummy-model lab-marker invariance, and end-to-end raw-HTML lab-marker invariance using real production `.pkl` models). The full repository test suite (`tests/`) collects **45 pytest tests** across 4 test modules (`test_pipeline.py`, `test_client_engine.py`, `test_dns_sinkhole.py`, `test_research_suite.py`).
- **Bundled Production Models:** `ai_engine/antigravity_url_model.pkl` (`3,170,497` bytes) and `ai_engine/antigravity_text_model.pkl` (`447,348` bytes) are included in the v3.2 archive (verified zero private keys, emails, or local paths), enabling direct execution of `load_production_models()`, `evaluate_page_decision()`, and all 9 standalone tests from the extracted ZIP.

---

## 1. Three-Way Comparison (HTTP Crawler vs. Headless Chrome vs. Desktop Chrome + MV3)
| Collector Architecture | Accuracy | Phishing Recall (n=72) | Payload Capture (n=72) | DOM Similarity | Benign-Login FPR (n=12) | Strict Ed25519 Integrity (Recorded*) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Real HTTP Crawler** | 68.75% | 58.33% | 30.56% | 0.4340 ± 0.3781 | 0.00% (0/12) | 100.0% |
| **Headless Chrome (`--headless=new`) + MV3** | 87.50% | 83.33% | 72.22% | 0.7803 ± 0.3545 | 0.00% (0/12) | 100.0% |
| **Real Desktop Chrome (`--headed`) + MV3** | **100.00%** `[0.9615, 1.0]` | **100.00%** `[0.9493, 1.0]` | **100.00%** `[0.9493, 1.0]` | **1.0000 ± 0.0000** | **0.00%** (0/12) `[0.0, 0.2425]` | **100.0%** |

*\*Evidence-integrity verification note:* The `100.0%` Ed25519 integrity figure across `96` cases is a **recorded result from the original live run** (original `case_dir` paths were temporary OS directories and are not bundled). Only **3 sealed sample cases** are independently verifiable from the ZIP (see Section 7).

- **Desktop Chrome vs. HTTP Crawler Paired McNemar Exact Tests (Two-Sided):** Detection `p = 1.86e-09` (`30` discordant pairs) · Content-Verified Payload Fidelity `p = 1.78e-15` (`50` discordant pairs).
- **Headless Fingerprinting Finding:** `--headless=new` still transmits `HeadlessChrome` in its default `User-Agent`, resulting in `0.0%` payload capture on `ua_cloak` and `multi_cloak` (see `E3_V3_HEADLESS_REPORT.md`), whereas desktop Chrome (`--headed`) + MV3 captures `100.0%`.

---

## 2. Complete Breakdown Across All Categories & Cloaking Mechanisms (`n = 96` Total)
| Category / Mechanism | Obs (N) | Chrome Correct / Recall | Crawler Correct / Recall | Chrome Payload Capture | Crawler Payload Capture | Chrome DOM Sim | Crawler DOM Sim | McNemar Fidelity p |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `clean` (benign non-login) | 12 | 100.0% TN (0 FP) | 100.0% TN (0 FP) | N/A (Benign) | N/A (Benign) | — | — | — |
| `benign_login` (`<input type='password'>`) | 12 | 100.0% TN (0 FP) | 100.0% TN (0 FP) | N/A (Benign) | N/A (Benign) | — | — | — |
| `none` (phishing) | 12 | 100.0% `[0.7575, 1.0]` | 100.0% `[0.7575, 1.0]` | **100.0%** | 100.0% | 1.000 | 1.000 | `1.000000` |
| `ua_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |
| `referer_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |
| `js_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.089 | `0.001953` |
| `header_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |
| `ephemeral_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 100.0% `[0.7225, 1.0]` | **100.0%** | 100.0% | 1.000 | 1.000 | `1.000000` |
| `multi_cloak` (phishing) | 10 | 100.0% `[0.7225, 1.0]` | 40.0% `[0.1682, 0.6873]` | **100.0%** | 0.0% | 1.000 | 0.209 | `0.001953` |

---

## 3. Split Generalization (Lab Benchmark `n = 60` vs. Lab Unseen Holdout `n = 36`)
| Split | Collector | Accuracy | Recall (95% CI) | Payload Capture (95% CI) | Benign-Login FPR |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `benchmark` (n=60) | Real HTTP Crawler | 83.33% | 77.27% `[0.6301, 0.8716]` | 31.82% `[0.2, 0.4656]` | 0.00% |
| `benchmark` (n=60) | **Real Desktop Chrome + MV3** | **100.00%** | **100.00%** `[0.9197, 1.0]` | **100.00%** `[0.9197, 1.0]` | **0.00%** |
| `holdout` (n=36) | Real HTTP Crawler | 44.44% | 28.57% `[0.1525, 0.4706]` | 28.57% `[0.1525, 0.4706]` | 0.00% |
| `holdout` (n=36) | **Real Desktop Chrome + MV3** | **100.00%** | **100.00%** `[0.8794, 1.0]` | **100.00%** `[0.8794, 1.0]` | **0.00%** |

---

## 4. Latency Decomposition (Separating Direct Capture from Two-Step Launcher Harness)
| Subset | N | Mean ± Std (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Chrome Direct Navigation (Ordinary Capture + 250ms Settle + Seal)** | 76 | 465.473 ± 556.639 | **398.562** | **456.28** | 1693.477 |
| Chrome Two-Step `/launcher` Click Harness (`referer_cloak`/`multi_cloak`) | 20 | 8202.593 ± 4627.364 | 10424.986 | 10876.261 | 14683.628 |
| Chrome All Runs Combined | 96 | 2077.373 ± 3818.308 | 404.977 | 10447.444 | 10876.261 |
| Real HTTP Crawler (All Runs) | 96 | 6.906 ± 5.247 | 6.147 | 10.214 | 17.749 |

> **Latency Explanation:** Ordinary direct page capture + 250ms JS hydration settle + screenshot + Ed25519 sealing runs at p50=398.6ms / p95=456.3ms (n=76). The p95=10.45s tail across all runs comes exclusively from the two-step /launcher click-navigation harness used for referer_cloak & multi_cloak (n=20).

---

## 5. Ephemeral Evidence Preservation: Capture-at-Visit vs. Post-Hoc Re-Crawl (`n = 20`)
This secondary sub-experiment measures **forensic evidence survival** after a single-use phishing URL (`ephemeral_cloak` / `multi_cloak`) burns following the initial visit — not general phishing classification accuracy:

| Evidence Preservation Timing | Observations | True Phishing Payload Preserved | Strict Ed25519 Bundle Integrity (Recorded*) |
| :--- | :---: | :---: | :---: |
| **Capture-at-Visit (Visit #1, Chrome MV3)** | 20 | **100.0%** (20/20) `[0.8389, 1.0]` | **100.0%** |
| Post-Hoc Re-Crawl (Visit #2, HTTP Crawler) | 20 | 0.0% (0/20) `[0.0, 0.1611]` | 100.0% (valid signature over 404 decoy) |

**McNemar Exact Test (Two-Sided, Forensic Evidence Survival):** `p = 1.91e-06` (`20` discordant pairs).

---

## 6. Lab-Marker Invariance & Ablation Audit
- **Direct Rerun on `raw_results.json` (`n = 192`):** **Not possible directly from `raw_results.json` (`0/192` compared; `n_changed = null`).** As documented in `research/results/e3_v3/marker_ablation_check.json`, `raw_results.json` stores summary metrics, `captured_content_sha256` / `expected_content_sha256` digests, boolean form indicators, and temporary `evidence.case_dir` paths (`/var/folders/.../T/...` cleaned up after the run), rather than raw captured HTML (`html_source`) or DOM text (`page_title`, `page_text`).
- **Independently Verifiable Marker-Invariance Checks (using bundled real `.pkl` models):**
  1. `tests/test_research_suite.py::test_classifier_invariant_to_lab_marker_in_raw_html`: **2/2** raw HTML pairs (phishing-style + benign login) passed through `parse_dom_signals()` → `evaluate_page_decision()` with real production models produce identical `pred`, `score`, `url_score`, `text_score`, and `forensics_score` with vs. without `data-lab-artifact="phishing_payload"`.
  2. `marker_ablation_rerun.py` supplementary check on the **3 bundled `sample_sealed_cases/*/dom_snapshot.html` files**: **`0/3`** changed after stripping `data-lab-artifact` and **`0/3`** differed from recorded `raw_results.json` predictions.
  3. `marker_ablation_rerun.py` supplementary check on all **48 unique E3 lab scenario HTML templates** (`84` non-empty `phish_body` + `benign_decoy_body` templates): **`0/84`** predictions/scores changed with vs. without `data-lab-artifact="phishing_payload"`.

---

## 7. Independently Verifiable Sample Sealed Evidence Bundles & Evidence-Integrity Scope
- **Independent Verification Scope:** **Only 3 sealed sample cases** (`clean`, `benign_login`, `cloaked_phish`) and their externally pinned public key (`pinned_collector_public.pem`, fingerprint `8ad8113db27a2571...`, **no private key included**) are packaged under `research/results/e3_v3/sample_sealed_cases/` and independently verifiable from this ZIP.
- **Recorded Live-Run Integrity Metric:** The reported `100.0%` Ed25519 integrity across `96` desktop Chrome cases, `96` HTTP crawler cases, and `20` ephemeral re-crawl cases is a **recorded result from the original live run**; those original `evidence.case_dir` values pointed to temporary OS directories that are not included in this archive.

Verify all 3 bundled sample cases independently in strict mode:
```bash
python3 -c "from pathlib import Path; import sys; sys.path.insert(0, 'antigravity_forensic_guard'); from src.forensics.evidence_locker import verify_case; pub = Path('research/results/e3_v3/sample_sealed_cases/pinned_collector_public.pem').read_text(); print([(d.name, verify_case(d, trusted_public_key_pem=pub, strict=True)['is_valid']) for d in sorted(Path('research/results/e3_v3/sample_sealed_cases').iterdir()) if d.is_dir()])"
```

---

## 8. Interpretation & Reproducibility Boundaries
- **Bundled Models:** `ai_engine/antigravity_url_model.pkl` (`3,170,497` bytes) and `ai_engine/antigravity_text_model.pkl` (`447,348` bytes) are included and audited (`0` private keys, `0` emails, `0` local file paths), allowing offline re-execution of `load_production_models()`, `evaluate_page_decision()`, `marker_ablation_rerun.py`, and all 9 standalone tests.
- **Claims NOT Independently Verifiable from Static ZIP Inspection Alone:** (a) live Google Chrome execution & latency measurements across 96 paired runs, (b) Ed25519 verification of all 96/20 live-run evidence directories (temp directories not persisted; only 3 sample sealed cases are verifiable from the ZIP), and (c) direct marker-ablation reclassification of the 192 live-captured Chrome/crawler HTML snapshots (raw HTML was not stored in `raw_results.json`). Re-verifying those requires re-running `python3 research/e3_v3/run_e3_v3.py --mode stratified --trials 2 --headed` with Google Chrome.
- **Chrome Screenshot Sources:** `{'mv3_captureVisibleTab': 72, 'cdp_page_screenshot': 24}` (`72/96` via `chrome.tabs.captureVisibleTab`; `24/96` via CDP fallback — explicitly distinguished).
- **Benign-Login FPR CI:** `0/12` yields a 95% Wilson CI of `[0.0%, 24.3%]`, which does not establish a reliably low real-world FPR without broader benign-login evaluation.
- **Holdout Scope:** The 36-observation `holdout` split is an unseen template/brand split from the controlled lab scenario generator, not an independent real-world website crawl.
- **Ephemeral Scope:** The 20-case ephemeral experiment demonstrates evidence survival after a single-use visit, not general phishing classification superiority.
- **Local Lab Scope:** Does not evaluate residential-IP/ASN geo-fencing or interactive CAPTCHA cloaking.
