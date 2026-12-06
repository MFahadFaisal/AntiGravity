# E3 Benign Addendum v2 Pre-Registration — Rule Fixes on Dev Set, Held-Out Set R-v2 & Phishing Safety Check

**Pre-Registration UTC Timestamp:** Locked in `PREREGISTRATION.sha256` and pushed to remote GitHub BEFORE any held-out capture or evaluation.  
**Work Scope:** Strictly confined to `research/e3_benign_v2/` and `research/results/e3_benign_v2/`.  
**Immutability Rules:**
- Do NOT edit `PREREGISTRATION.md` or `candidates_locked.json` after hashing. Any deviation MUST be recorded in `research/e3_benign_v2/DEVIATIONS.md`.
- Do NOT modify `research/results/e3_benign_addendum/`, `research/results/e3_v3/`, `research/results/e2_*/`, `research/results/v2_archive/`, any shipped ZIP, or any production model/classifier file (`ai_engine/`, `research/run_experiments_e1_to_e5.py`).
- ZERO model retraining. Only the 4 hand-written rule classes below are modified inside an isolated copy (`research/e3_benign_v2/classifier_v2/`).

---

## 1. Dev Set (Used Strictly for Rule Engineering — NEVER Used for Held-Out Claims)
- Frozen E3 v3.3-benign persisted captures (`455` pages total):
  - `Set R1` (`155` real-world public login pages; `15` v1 FPs)
  - `Set L` (`300` synthetic lab login pages: `240` unseen test + `60` template dev; `57` v1 FPs)
- Dev-set effects are reported separately from held-out Set R-v2 effects; **ONLY the held-out Set R-v2 result is the headline claim.**

---

## 2. Exact Rules Changed in `classifier_v2` (4 Failure Classes Only)
1. **Brand-Title Mismatch (`_dom_brand_mismatch_v2`):**
   - Do NOT fire on third-party federated OAuth button text (e.g., `"Sign in with Google"`, `"Continue with Apple"`, `"Microsoft ile giriş"`, `"e-Devlet ile giriş"`).
   - Strip explicit third-party sign-in/OAuth phrases before matching and evaluate brand claims on the page's primary title/heading (`<title>` and `<h1>`) with word-boundary matching rather than raw substring search across generic body text.
2. **Domain-Similarity Substring Matching (`check_brand_spoofing_v2`):**
   - Replace raw substring `brand in url` matching with token-boundary matching on domain/URL tokens (`[^a-z0-9]+`):
     - `"x.com"` matches ONLY as an exact domain/subdomain label (`x.com` / `*.x.com`), NEVER inside `"idefix.com"` or `"proxmox.com"`.
     - Short/ambiguous brand `"meta"` requires an SLD token or phishing-context compound, NEVER matching `"metafilter.com"` or generic Discourse subdomain `"meta.discourse.org"`.
     - Unambiguous brand impersonation compounds (e.g., `paypal-verify`, `ziraatbank-giris`, `netflix-account`) remain caught.
3. **Urgency Heuristics (`count_coercive_urgency_v2`):**
   - Use Unicode-aware word-boundary regex (`(?<!\w)<kw>(?!\w)`) so Turkish `"acil"` NEVER matches inside English `"facility"` / `"facil"`.
   - Remove generic corporate footer word `"limited"` (matches `"Ltd / Limited"`) and require `>= 2` genuinely coercive threat phrases (not generic login-help links alone).
4. **Free-Hosting Pattern (`check_free_hosting_v2`):**
   - Remove first-party provider domain `"render.com"` from `FREE_HOSTING_PATTERNS` while retaining user-hosted app suffix `"onrender.com"` (Render user apps run on `*.onrender.com`, whereas `dashboard.render.com` is Render's own first-party console).

---

## 3. Held-Out Set R-v2 Pre-Built Candidate Plan & Stopping Rule
- **Locked Candidate List:** `research/e3_benign_v2/candidates_locked.json` (`SHA-256: 90035ec895575db38ef8c74b43ce379202f517557277ad84ed0253f1878af5c4`).
  - Built strictly from **Tranco Top-1M (`Y82ZG`, `2026-12-05`)** BEFORE any target site visit.
  - **`1,265` unique Tranco-ranked domains** across **`11` sectors** (`banking_finance`, `ecommerce_retail`, `news_media`, `healthcare_medical`, `government_public`, `education_univ`, `tech_saas`, `developer_opensource`, `telecom_isp`, `travel_hospitality`, `community_forum`), **`115` domains (`9.09%`) per sector** — strictly `<= 20%` per sector.
  - **Zero overlap** with all `896` domains used in Set R1 (`599` screened) and Set L (`300`).
  - Processed in the exact fixed deterministic round-robin order stored in `candidates_locked.json`.
  - **Strict Lock Rule:** NO candidate may be added after capture begins. If the `1,265`-domain pool is exhausted before reaching the stopping target, report the achieved `n` honestly.
- **Target & Stopping Rule:**
  - Target `>= 300` valid captured public login pages; stop at **`320` valid captured pages** OR exhaustion of `candidates_locked.json`, whichever comes first.
- **Pre-Scoring Inclusion/Exclusion Rules (Identical to E3 v3.3-benign, Applied BEFORE Scoring):**
  - Passive load ONLY (never submit credentials or interact with forms), respecting `robots.txt` (`urllib.robotparser`), polite per-host single-visit access, excluding: `phishing_feed_hit` (PhishTank/OpenPhish), `robots_txt_disallowed`, `bot_wall_or_captcha`, `http_or_navigation_error`, `no_password_input_rendered`.
  - NEVER drop any included page based on `v1` or `v2` classifier output.

---

## 4. Primary & Secondary Evaluation Metrics
- **Primary Metric:** False-Positive Rate (`FP / N`) with two-sided **95% Wilson CI** for BOTH `classifier_v1` and `classifier_v2` on held-out **Set R-v2**, plus exact two-sided **paired McNemar test** (`v1` vs `v2`) in scientific notation (never `p = 0.0`).
- **Secondary Safety Metric (Zero Free Lunch — Phishing Recall Must Not Degrade):**
  - Re-evaluate BOTH `classifier_v1` and `classifier_v2` on:
    1. All `120` E3 v3.2 Cloaking Lab scenarios (`90` phishing across all 6 cloaking mechanisms + `none`, `30` benign), reporting overall and per-mechanism recall and every lost detection.
    2. E2 v3.1 verified phishing domains (both URL-only evaluation across all `650` E2 v3.1 phishing URLs AND safe passive live-page capture on a bounded sample of still-online E2 v3.1 phishing pages, zero form interaction), reporting `v1` vs `v2` recall and every lost detection prominently.
