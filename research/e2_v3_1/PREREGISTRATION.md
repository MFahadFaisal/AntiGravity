# E2 v3.1 Pre-Registration — Real Live RDAP Infrastructure Forensics (4-Model Ablation)

**Pre-Registration Date (UTC):** `2026-12-06T11:48:00+00:00`  
**Scope:** Strictly confined to `research/e2_v3_1/` and `research/results/e2_v3_1/`.  
**Immutability Rule:** This document is locked and SHA-256 hashed (`PREREGISTRATION.sha256`) BEFORE any E2 v3.1 data acquisition, RDAP querying, or model execution. Any post-hoc deviation MUST be recorded in a separate `research/e2_v3_1/DEVIATIONS.md` file rather than editing this file.

---

## 1. Research Hypotheses
- **H1 (Primary — `C vs A`):** On root-domain-normalized URLs (`https://<registrable_domain>/`), adding real RDAP registration age (`age_at_seen` + missingness state) to URL lexical features improves phishing detection performance over URL lexical features alone.
- **H2 (Primary — `D vs B`):** On root-domain-normalized URLs, adding real RDAP registration age to URL lexical + domain lexical similarity features improves phishing detection performance over URL lexical + domain lexical similarity alone.
- **H3 (Secondary Comparisons — `D vs A`, `D vs C`):** Evaluate full model vs. URL-only (`D vs A`) and full model vs. URL+RDAP (`D vs C`) under family-wise Holm-Bonferroni correction (`m = 4`).
- **H4 (Age-Shuffle Control):** Randomly permuting Block C (RDAP age features) across rows independently in Train and Test (`20` shuffles) eliminates any genuine age-attributable gain in Models C and D.
- **H5 (Misleading-Age Subgroups):** Quantify error rates where registration age misleads: FPR on recently registered legitimate domains (`age_at_seen <= 365 days`) and Recall on old/compromised phishing domains (`age_at_seen > 1095 days`).

---

## 2. Target Sample Sizes & Matched Data Design
- **Target Dataset Size:** `>= 600` unique phishing registrable domains and `>= 600` unique legitimate registrable domains (`>= 1,200` total; target `650` per class = `1,300` total; `~60%` Train / `~40%` Test, targeting `>= 500` Test samples).
- **Primary URL Normalization (`root_domain_only`):** Every sample in BOTH classes is normalized to `https://<registrable_domain>/` so feed-specific path/query differences (e.g., Tranco bare domains vs. PhishTank landing paths) cannot separate classes.
- **Secondary URL Sensitivity Analysis (`full_url_secondary`):** The exact same 4-model pipeline is also evaluated on the raw unnormalized feed URLs and reported separately.
- **Phishing Source (Identical in Train and Test):**
  - PhishTank Verified Online Feed (`https://data.phishtank.com/data/online-valid.csv.gz`), using exact `submission_time` UTC timestamps.
  - Multi-tenant hosting/shortener/UGC platforms and raw IP addresses are excluded via a fixed label-independent exclusion list applied identically to both classes.
- **Legitimate Sources (Identical Mix in Train and Test — 50% Established + 50% Recent Launches):**
  1. **Established (`tranco_verified_hn_story`):** Domains appearing in Tranco Top-100k (latest list) that also appear in Hacker News general `story` posts (`hn.algolia.com`, `tags=story`, excluding `show_hn`) within the exact same temporal window, using `created_at` as `first_seen_utc`, verified absent from PhishTank and OpenPhish.
  2. **Recently Registered Legitimate (`hn_show_hn_verified`):** Product/startup launches from Hacker News `Show HN` (`hn.algolia.com`, `tags=show_hn`) within the exact same temporal window, using `created_at` as `first_seen_utc`, verified absent from PhishTank and OpenPhish and reachable via live HTTPS (`200–399` with valid TLS via `certifi`).
  - Both Train and Test target an identical `50%` established / `50%` `Show HN` legitimate source ratio.

---

## 3. Temporal Split & Age-Balance Gate
- **Primary Temporal Window:** `2026-10-01T00:00:00+00:00` through collection completion (`2026-12-06`), with fixed temporal cutoff **`T_cutoff = 2026-11-18T00:00:00+00:00`**:
  - **Train:** `first_seen_utc < 2026-11-18T00:00:00+00:00`
  - **Test:** `first_seen_utc >= 2026-11-18T00:00:00+00:00`
  - *Window-extension fallback rule (fixed before collection):* If Train PhishTank yields fewer than `360` unique non-multi-tenant domains after `2026-10-01`, extend Train window start backward in 15-day steps (`2026-09-15`, `2026-09-01`, ...) until Train has `>= 360` unique phishing domains, keeping the identical window for legitimate sources and documenting the exact start date.
- **Zero-Overlap Guarantees:** Zero `registrable_domain` overlap AND zero second-level-domain (`sld_family`) overlap between Train and Test.
- **Pre-Modeling Age-Distribution-Balance Gate (Enforced by Automated Test):**
  Computed per class (`legitimate`, `phishing`) on valid `age_at_seen` observations before modeling:
  1. `|share_le_365d(train) - share_le_365d(test)| <= 0.20` (20 percentage points) for EACH class.
  2. `|share_gt_1095d(train) - share_gt_1095d(test)| <= 0.20` (20 percentage points) for EACH class.
  3. `sign(median_age(legitimate) - median_age(phishing))` is identical in Train and Test (no sign reversal).
  - If any gate fails after live RDAP collection, execution stops and flags the shift rather than proceeding silently.

---

## 4. Real Live RDAP & Primary Age Definition (`age_at_seen`)
- Every domain is queried against live authoritative RDAP servers (via `ai_engine/domain_intel.py` bootstrap and parser) with polite per-host throttling and exponential backoff retries on HTTP `429`/`503`.
- Raw RDAP JSON responses and query UTC timestamps are persisted to `research/results/e2_v3_1/rdap_raw/<domain>.json`.
- **Primary Age Feature (`age_at_seen_days`):** Computed strictly as `(feed_timestamp_utc - registration_date_utc) / 86400`.
  - *Justification:* At real-world detection time, a classifier can only know a domain's age as of first observation (`feed_timestamp_utc`), not weeks later at retrospective `query_utc`. Using `age_at_seen` prevents artificial age inflation of earlier Train cohorts relative to later Test cohorts.
  - *Post-feed re-registration guard:* If `registration_date_utc > feed_timestamp_utc` by `<= 2.0` days (clock/timezone skew), clamp to `0.0`. If `registration_date_utc > feed_timestamp_utc + 2.0` days (domain dropped/re-registered after feed sighting), treat `age_at_seen` as missing (`NaN`, `rdap_age_missing=1.0`, outcome `post_feed_reregistration`) and report count explicitly.
  - Both `age_at_seen_days` and `age_at_query_days` are stored and reported.
- **Primary Evaluation Regime:** `all_rows_missing_as_state` (all rows retained; missing `age_at_seen` represented via `rdap_age_missing=1.0` and continuous age imputed strictly via train-fold median inside `SimpleImputer(strategy="median")`).
- **Secondary Evaluation Regime:** `complete_case_rdap_observed_only` (rows with missing `age_at_seen` excluded).

---

## 5. Models, Feature Blocks, Hyperparameter Grid & Statistical Testing
- **Disjoint Feature Blocks (Zero Label-Derived Features):**
  - **Block A (`URL_LEXICAL`, 30 features):** `ai_engine/feature_extractor.FEATURE_NAMES` excluding `brand_spoofing` and `min_brand_edit_dist`.
  - **Block B (`DOMAIN_LEXICAL_SIMILARITY`, 6 features):** `brand_spoofing`, `min_brand_edit_dist`, `domain_intel_lexical_score`, `domain_intel_signal_count`, `domain_intel_typosquat_flag`, `min_norm_brand_lev`.
  - **Block C (`RDAP_AGE`, 6 features from `age_at_seen`):** `rdap_age_days`, `rdap_log_age_days`, `rdap_age_missing`, `rdap_age_lt_90d`, `rdap_age_lt_365d`, `rdap_age_gt_3yr`.
- **Four Separate Models:**
  - **A:** Block A (`30` features)
  - **B:** Block A + Block B (`36` features)
  - **C:** Block A + Block C (`36` features)
  - **D:** Block A + Block B + Block C (`42` features)
- **Classifier Family & Tuning Budget (Identical Across A, B, C, D):**
  - `Pipeline([("imputer", SimpleImputer(strategy="median")), ("clf", RandomForestClassifier(random_state=42, n_jobs=1))])`
  - Grid (`12` configs): `n_estimators ∈ {100, 200}` × `max_depth ∈ {6, 12, None}` × `min_samples_leaf ∈ {1, 3}`.
  - Tuned strictly on Train using `StratifiedGroupKFold` (`n_splits <= 5`) grouped by bi-weekly temporal cohort (`YYYY-MM-H1`/`H2`), optimizing `f1`. Evaluated ONCE on untouched Test.
- **Statistics & Multiple-Comparison Correction:**
  - Per model: Confusion Matrix, Accuracy, Precision, Recall, F1, FPR (all with 95% Wilson CIs), ROC-AUC.
  - Exact two-sided McNemar tests for **`C vs A`**, **`D vs B`**, **`D vs A`**, **`D vs C`**, reported BOTH unadjusted and **Holm-Bonferroni adjusted (`m = 4`, family-wise `α = 0.05`)** in scientific notation (never `p = 0.0`), alongside a statistical power / minimum-detectable-effect note for each observed discordant count `n`.
  - **Age-Shuffle Control:** `20` independent permutations of Block C across rows (separately inside Train and Test) for Models C and D using the same classifier family and fixed seed schedule.
  - **Subgroups:** Recent legitimate (`age_at_seen <= 365d`) FPR, old phishing (`age_at_seen > 1095d`) Recall, and missing-RDAP Accuracy, each with counts and 95% Wilson CIs.
