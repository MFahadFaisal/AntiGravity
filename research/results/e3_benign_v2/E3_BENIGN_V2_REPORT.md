# E3 Benign Addendum v2 Report — Rule Fixes (Dev) & Pre-Registered Held-Out Set R-v2 Evaluation

**Generated UTC:** `2026-12-07T09:02:15.603978+00:00`  
**Pre-Registration Lock:** `research/e3_benign_v2/PREREGISTRATION.md` (`SHA-256: 4af00efb6458f30d5eed2616a50ec0246a83993d99ab1f3b0605fed11ce1c9b3`)  
**Locked Candidate Pool:** `research/e3_benign_v2/candidates_locked.json` (`SHA-256: 90035ec895575db38ef8c74b43ce379202f517557277ad84ed0253f1878af5c4`, `1,265` Tranco `Y82ZG` domains, `11` sectors × `9.09%`, `0` overlap with Set R1/L)  
**Remote Git Pre-Registration Commit:** `1084423be32f1c49f898f0d504ebd9bc54f2cccb` on branch `preregistration/e3-benign-v2`  
**Browser Engine:** `Chrome/159.0.8154.6` · **MV3 Extension ID:** `nablbaococllpajehopdlgnnfokijled`  
**Claim Boundary:** Dev-set ablation results (Section 1) and held-out Set R-v2 results (Section 2) are reported strictly separately. **ONLY the held-out Set R-v2 result is the headline claim.**

---

## 1. Dev-Set Rule Ablation (Frozen Set R1 `n = 155` & Set L `n = 300` — Engineering Reference Only)
Only the 4 pre-registered hand-written rules were modified inside isolated `research/e3_benign_v2/classifier_v2/` (zero model retraining; production code untouched):

| Configuration | Dev Set R1 FP / 155 (FPR) | Removed vs v1 | Flipped 0→1 | Dev Set L FP / 300 (FPR) |
| :--- | :---: | :---: | :---: | :---: |
| `v1_baseline` | 15/155 (9.68%) | 0 | 0 | 57/300 (19.00%) |
| `only_fix1_brand_title` | 9/155 (5.81%) | 6 | 0 | 57/300 (19.00%) |
| `only_fix2_domain_sim` | 11/155 (7.10%) | 4 | 0 | 57/300 (19.00%) |
| `only_fix3_urgency` | 12/155 (7.74%) | 3 | 0 | 57/300 (19.00%) |
| `only_fix4_free_host` | 15/155 (9.68%) | 0 | 0 | 57/300 (19.00%) |
| `v2_all_4_fixes` | 1/155 (0.65%) | 14 | 0 | 57/300 (19.00%) |

---

## 2. Headline Claim — Pre-Registered Held-Out Set R-v2 (`N = 72` Real-World Public Logins)
| Classifier Version | Held-Out FP / N | Held-Out FPR (95% Wilson CI) | Exact Two-Sided Paired McNemar (`v1` vs `v2`) |
| :--- | :---: | :---: | :---: |
| **`classifier_v1` (shipped production)** | 11/72 | **15.28%** `[0.0875, 0.2532]` | `v2_only_correct=8`, `v1_only_correct=0`, `n=8` |
| **`classifier_v2` (4 isolated rule fixes)** | 3/72 | **4.17%** `[0.0143, 0.1155]` | **`p = 0.007812`** |

- **Capture Path Accounting (MV3 vs CDP):** DOM sources `{'cdp_fallback': 36, 'mv3_extension': 36}` · Screenshot sources `{'cdp_page_screenshot': 37, 'mv3_captureVisibleTab': 35}`.
- **Strict Ed25519 Sealed Cases (Unified Key):** `72/72` valid on disk.
- **Candidate Pool Screening (`candidates_locked.json`):** Screened `1265` of `1,265` locked Tranco domains in exact deterministic order (zero candidates added after capture began) → Included `72` · Excluded before scoring `1193` (`{'no_password_input_rendered': 238, 'robots_txt_disallowed': 96, 'http_or_navigation_error': 774, 'phishing_feed_hit': 36, 'bot_wall_or_captcha': 49}`).

### Held-Out Set R-v2 Breakdown by Sector
| Sector | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |
| :--- | :---: | :---: | :---: |
| `banking_finance` | 7 | 1/7 (14.29%) `[0.0257, 0.5131]` | 1/7 (14.29%) `[0.0257, 0.5131]` |
| `community_forum` | 7 | 2/7 (28.57%) `[0.0822, 0.6411]` | 1/7 (14.29%) `[0.0257, 0.5131]` |
| `developer_opensource` | 12 | 0/12 (0.00%) `[0.0, 0.2425]` | 0/12 (0.00%) `[0.0, 0.2425]` |
| `ecommerce_retail` | 4 | 0/4 (0.00%) `[0.0, 0.4899]` | 0/4 (0.00%) `[0.0, 0.4899]` |
| `education_univ` | 11 | 1/11 (9.09%) `[0.0162, 0.3774]` | 1/11 (9.09%) `[0.0162, 0.3774]` |
| `government_public` | 5 | 0/5 (0.00%) `[0.0, 0.4345]` | 0/5 (0.00%) `[0.0, 0.4345]` |
| `healthcare_medical` | 7 | 0/7 (0.00%) `[0.0, 0.3543]` | 0/7 (0.00%) `[0.0, 0.3543]` |
| `news_media` | 3 | 1/3 (33.33%) `[0.0615, 0.7923]` | 0/3 (0.00%) `[0.0, 0.5615]` |
| `tech_saas` | 8 | 3/8 (37.50%) `[0.1368, 0.6943]` | 0/8 (0.00%) `[0.0, 0.3244]` |
| `telecom_isp` | 5 | 1/5 (20.00%) `[0.0362, 0.6245]` | 0/5 (0.00%) `[0.0, 0.4345]` |
| `travel_hospitality` | 3 | 2/3 (66.67%) `[0.2077, 0.9385]` | 0/3 (0.00%) `[0.0, 0.5615]` |

### Held-Out Set R-v2 Breakdown by Language
| Language | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |
| :--- | :---: | :---: | :---: |
| `de` | 5 | 1/5 (20.00%) `[0.0362, 0.6245]` | 0/5 (0.00%) `[0.0, 0.4345]` |
| `en` | 52 | 7/52 (13.46%) `[0.0668, 0.2527]` | 2/52 (3.85%) `[0.0106, 0.1298]` |
| `es` | 3 | 1/3 (33.33%) `[0.0615, 0.7923]` | 1/3 (33.33%) `[0.0615, 0.7923]` |
| `fr` | 3 | 1/3 (33.33%) `[0.0615, 0.7923]` | 0/3 (0.00%) `[0.0, 0.5615]` |
| `it` | 1 | 0/1 (0.00%) `[0.0, 0.7935]` | 0/1 (0.00%) `[0.0, 0.7935]` |
| `nl` | 1 | 0/1 (0.00%) `[0.0, 0.7935]` | 0/1 (0.00%) `[0.0, 0.7935]` |
| `tr` | 7 | 1/7 (14.29%) `[0.0257, 0.5131]` | 0/7 (0.00%) `[0.0, 0.3543]` |

### Held-Out Set R-v2 Breakdown by Capture Source
| DOM Capture Source | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |
| :--- | :---: | :---: | :---: |
| `cdp_fallback` | 36 | 5/36 (13.89%) `[0.0608, 0.2866]` | 0/36 (0.00%) `[0.0, 0.0964]` |
| `mv3_extension` | 36 | 6/36 (16.67%) `[0.0787, 0.3189]` | 3/36 (8.33%) `[0.0287, 0.2183]` |

### Every Remaining `classifier_v2` False Positive on Held-Out Set R-v2 (`3` Pages)
Root-cause category counts (`v2`): `{'form_action': 2, 'domain_similarity': 1}`

| Page ID | Domain (Tranco Rank) | Sector / Lang | `v2` Score (U/T/F) | Categories | Triggered Rules |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `SETR2-008-BANK-EN` | `connect.secure.wellsfargo.com` (#3094) | banking_finance / en | 95 (72/90/8) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETR2-061-EDUC-ES` | `login.microsoftonline.com` (#20685) | education_univ / es | 95 (38/90/43) | `domain_similarity` | `hard_url:brand_spoofing_v2; dom_rule:brand_spoof_v2_with_credential_form` |
| `SETR2-068-COMM-EN` | `auth.fandom.com` (#2595) | community_forum / en | 95 (81/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |

---

## 3. Phishing Safety Check (Zero Free Lunch — Recall Before vs After)
| Phishing Benchmark | N | `classifier_v1` Recall | `classifier_v2` Recall | Lost Detections |
| :--- | :---: | :---: | :---: | :---: |
| **E3 v3.2 Cloaking Lab (all 6 cloaking types + none, full DOM)** | 84 | 100.00% (84/84) | **100.00%** (84/84) | **0** |
| **E2 v3.1 Verified PhishTank URLs (URL/lexical layer only)** | 650 | 53.69% (349/650) | 53.08% (345/650) | 4 |
| **E2 v3.1 Live Passive Phishing Pages (full DOM, passive GET)** | 8 | 12.50% (1/8) | 12.50% (1/8) | 0 |

### E3 Cloaking Lab Per-Mechanism Recall (`v1` vs `v2`)
| Cloaking Mechanism | N | `v1` Recall | `v2` Recall | Lost IDs |
| :--- | :---: | :---: | :---: | :--- |
| `ephemeral_cloak` | 11 | 100.0% | 100.0% | `[]` |
| `header_cloak` | 11 | 100.0% | 100.0% | `[]` |
| `js_cloak` | 11 | 100.0% | 100.0% | `[]` |
| `multi_cloak` | 11 | 100.0% | 100.0% | `[]` |
| `none` | 18 | 100.0% | 100.0% | `[]` |
| `referer_cloak` | 11 | 100.0% | 100.0% | `[]` |
| `ua_cloak` | 11 | 100.0% | 100.0% | `[]` |

**Note on E2 URL-layer lost detections (4/650):** `nyzjx.com`, `portel-stpmex.com`, `nmj-x.com`, `sng.link` — three of four (`nyzjx.com`, `portel-stpmex.com`, `nmj-x.com`) had previously fired only via the buggy raw substring `"x.com"` match inside unrelated domains.

---

## 4. Honest Limitations & Verification Scope
- **Non-Bot-Walled Passive Sample:** Like Set R1, Set R-v2 covers public login pages reachable without bot walls, CAPTCHAs, or email-first multi-step interaction (`1193` pre-scoring exclusions documented in `set_r_v2_exclusions.json`).
- **Unmodified MV3 Extension Edge Short-Circuit:** On external `/login` URLs where the unmodified offline `AntiGravityClientEngine` scores `>= 88`, `browser_agent/background.js` returns early before POSTing to the backend collector; those pages are explicitly labeled `mv3_edge_shortcircuit_cdp_dom` vs. full `mv3_extension` backend delivery and `cdp_fallback`.
- **Sealed Evidence Scope:** All `72` held-out pages were sealed on disk under one unified ephemeral Ed25519 key (private key discarded); a sampled subset (`>= 12` cases, prioritizing all remaining FPs) is bundled in the review ZIP for independent cryptographic verification alongside ALL `72` persisted HTML files for 100% offline re-scoring.
