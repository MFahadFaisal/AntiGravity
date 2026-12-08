# E3 v3.3-benign Addendum Report — Large-Scale Benign-Login FPR Evaluation

**Generated UTC:** `2026-12-06T14:19:34.950797+00:00`  
**Pre-Registration Lock:** `research/e3_benign_addendum/PREREGISTRATION.md` (`SHA-256: a78ce0bb65da930167f3b5af3ef5a6ed87b670b9050de16ef6f5c7285016310a`)  
**Remote Git Pre-Registration Commit:** `b99f1ce749ff58b1333d11aeab792645ec05ee29` on branch `preregistration/e3-v3.3-benign`  
**Browser Engine:** `Chrome/159.0.8154.6` · **MV3 Extension ID:** `nablbaococllpajehopdlgnnfokijled`  
**Classifier:** Exact shipped production models (`load_production_models()` + `evaluate_page_decision()`, ZERO modifications, ZERO retraining, ZERO tuning).

---

## 1. Headline Benign-Login FPR (Set L and Set R Strictly Separate — Never Merged)
| Evaluation Set | N | Chrome MV3 FP / N | Chrome MV3 FPR (95% Wilson CI) | Paired Plain Crawler FP / N | Plain Crawler FPR (95% CI) | Verdict Disagreements | Strict Ed25519 Sealed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Set L — Lab Unseen Test (`48` unseen families)** | 240 | 50/240 | **20.83%** `[0.1617, 0.2641]` | 50/240 | 20.83% `[0.1617, 0.2641]` | 0 | 240/240 |
| Set L — Lab Template Dev (`12` dev families, ref) | 60 | 7/60 | 11.67% `[0.0577, 0.2218]` | 7/60 | 11.67% `[0.0577, 0.2218]` | 0 | 60/60 |
| **Set R — Real-World Public Logins (`10` sectors, `5` langs)** | 155 | 15/155 | **9.68%** `[0.0595, 0.1535]` | 40/155 | 25.81% `[0.1956, 0.3322]` | 37 | 155/155 |

- **Capture Sources:** Set L DOM `{'mv3_extension': 240}`, screenshots `{'cdp_page_screenshot': 240}` · Set R DOM `{'mv3_extension': 54, 'cdp_fallback': 101}`, screenshots `{'cdp_page_screenshot': 155}`.
- **Plain Crawler Password-Field Visibility on Set R:** Plain HTTP crawler saw `<input type="password">` on `87/155` pages (vs. `155/155` in headed Chrome) due to JS-rendered login forms and bot-UA filtering.
- **Marker Checks:** Set R HTML files containing `data-lab-artifact` or `served_phish_payload`: **`0/155`**. Set L marker-stripping re-score changes: **`0/300`**.

---

## 2. How Set L Differs from Set R (Boundary Statement — Do Not Extrapolate)
- **Set L (Lab Synthetic)** tests deterministic template generalization across `48` unseen HTML/CSS/multilingual families with synthetic non-allowlisted domains, deliberate external SSO `<form action>` stress tests, and checkout credit-card inputs. Its FPR reflects rule sensitivity to controlled HTML patterns, **NOT** real-world web FPR.
- **Set R (Real World)** measures actual passive live-web logins across Tranco-ranked public services in multiple sectors and languages, including real CDN redirects, cross-subdomain SSO forms, multilingual legal/privacy copy, and production brand domains (some of which belong to `REAL_SYSTEM_SAFE_DOMAINS`, explicitly noted in the FP audit). Set L FPR must NEVER be extrapolated to real-world traffic, and Set R FPR reflects only passive public login pages accessible without bot walls or CAPTCHAs.

---

## 3. Set R Candidate Screening & Exclusions (Pre-Scoring — Never Dropped by Verdict)
Total candidates screened in fixed round-robin order: **`599`** → Included: **`155`** · Excluded before scoring: **`444`**.

| Pre-Scoring Exclusion Reason | Count |
| :--- | :---: |
| `bot_wall_or_captcha` | 35 |
| `http_or_navigation_error` | 174 |
| `no_password_input_rendered` | 135 |
| `phishing_feed_hit` | 20 |
| `robots_txt_disallowed` | 80 |

---

## 4. Set L (Lab Unseen Test Split, n = 240) Detailed Breakdown
*(Small subgroups report exact counts and 95% Wilson CIs only; no statistical claims are drawn from small cells.)*

### By Sector
| Sector | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `banking_finance` | 0/20 | 0.00% `[0.0, 0.1611]` |
| `community_forum` | 0/20 | 0.00% `[0.0, 0.1611]` |
| `ecommerce_checkout` | 1/20 | 5.00% `[0.0089, 0.2361]` |
| `government_civic` | 4/20 | 20.00% `[0.0807, 0.416]` |
| `healthcare_portal` | 0/20 | 0.00% `[0.0, 0.1611]` |
| `mfa_security_prompt` | 4/20 | 20.00% `[0.0807, 0.416]` |
| `multistep_login` | 1/20 | 5.00% `[0.0089, 0.2361]` |
| `password_reset` | 0/20 | 0.00% `[0.0, 0.1611]` |
| `saas_productivity` | 10/20 | 50.00% `[0.2993, 0.7007]` |
| `sso_oauth_enterprise` | 20/20 | 100.00% `[0.8389, 1.0]` |
| `university_portal` | 10/20 | 50.00% `[0.2993, 0.7007]` |
| `webmail` | 0/20 | 0.00% `[0.0, 0.1611]` |

### By Language
| Language | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `de` | 8/48 | 16.67% `[0.087, 0.2958]` |
| `en` | 16/96 | 16.67% `[0.1053, 0.2537]` |
| `es` | 18/48 | 37.50% `[0.2522, 0.5164]` |
| `tr` | 8/48 | 16.67% `[0.087, 0.2958]` |

### By Form & Input Characteristics
| Characteristic | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `external_form_action=False` | 10/200 | 5.00% `[0.0274, 0.0896]` |
| `external_form_action=True` | 40/40 | 100.00% `[0.9124, 1.0]` |
| `has_credit_card=False` | 49/218 | 22.48% `[0.1744, 0.2847]` |
| `has_credit_card=True` | 1/22 | 4.55% `[0.0081, 0.218]` |
| `has_password=True` | 50/240 | 20.83% `[0.1617, 0.2641]` |

### False-Positive Root-Cause Summary (`50` Total FPs)
Root-cause category counts: `{'form_action': 40, 'text_model': 14}`

| Page ID | Domain | Sector / Lang | Score (URL/Text/For) | Categories | Triggered Rules |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `SETL-TES-SAAS-F2V0` | `projektwerk-f2v0.de` | saas_productivity / de | 95 (87/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F2V1` | `gestornube-f2v1.es` | saas_productivity / es | 95 (72/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F2V2` | `metricboard-f2v2.dev` | saas_productivity / en | 95 (44/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F2V3` | `taskloom-f2v3.io` | saas_productivity / en | 95 (2/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F2V4` | `bulutofis-f2v4.com.tr` | saas_productivity / tr | 95 (92/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F4V0` | `metricboard-f4v0.dev` | saas_productivity / en | 97 (97/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F4V1` | `taskloom-f4v1.io` | saas_productivity / en | 95 (63/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F4V2` | `bulutofis-f4v2.com.tr` | saas_productivity / tr | 95 (61/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F4V3` | `projektwerk-f4v3.de` | saas_productivity / de | 95 (18/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SAAS-F4V4` | `gestornube-f4v4.es` | saas_productivity / es | 95 (78/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F2V0` | `hs-bergstadt-f2v0.de` | university_portal / de | 95 (93/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F2V1` | `uni-sierranevada-f2v1.es` | university_portal / es | 95 (80/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F2V2` | `lakesidetech-f2v2.edu` | university_portal / en | 95 (38/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F2V3` | `northfield-state-f2v3.edu` | university_portal / en | 95 (42/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F2V4` | `egebilim-obs-f2v4.edu.tr` | university_portal / tr | 100 (100/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F4V0` | `lakesidetech-f4v0.edu` | university_portal / en | 95 (79/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F4V1` | `northfield-state-f4v1.edu` | university_portal / en | 95 (65/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F4V2` | `egebilim-obs-f4v2.edu.tr` | university_portal / tr | 95 (68/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F4V3` | `hs-bergstadt-f4v3.de` | university_portal / de | 95 (49/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-UNIV-F4V4` | `uni-sierranevada-f4v4.es` | university_portal / es | 95 (93/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-ECOM-F1V2` | `artesaniaiberica-f1v2.es` | ecommerce_checkout / es | 86 (51/86/0) | `text_model` | `text_model:prob=0.860>=0.85` |
| `SETL-TES-GOVE-F1V2` | `valleverde-ciudad-f1v2.es` | government_civic / es | 87 (40/87/5) | `text_model` | `text_model:prob=0.872>=0.85` |
| `SETL-TES-GOVE-F2V1` | `valleverde-ciudad-f2v1.es` | government_civic / es | 86 (82/86/5) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-GOVE-F3V0` | `valleverde-ciudad-f3v0.es` | government_civic / es | 91 (91/86/5) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-GOVE-F4V4` | `valleverde-ciudad-f4v4.es` | government_civic / es | 92 (92/86/5) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-SSO_-F1V0` | `silverpine-arch-f1v0.com` | sso_oauth_enterprise / en | 97 (97/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F1V1` | `marmaralojistik-f1v1.com.tr` | sso_oauth_enterprise / tr | 95 (85/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F1V2` | `bavaria-maschinen-f1v2.de` | sso_oauth_enterprise / de | 95 (50/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F1V3` | `redwood-biolabs-f1v3.org` | sso_oauth_enterprise / en | 95 (46/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F1V4` | `vanguardia-logistics-f1v4.com` | sso_oauth_enterprise / es | 99 (99/91/13) | `form_action, text_model` | `dom_rule:external_form_action_with_credential_form; text_model:prob=0.913>=0.85` |
| `SETL-TES-SSO_-F2V0` | `marmaralojistik-f2v0.com.tr` | sso_oauth_enterprise / tr | 100 (100/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F2V1` | `bavaria-maschinen-f2v1.de` | sso_oauth_enterprise / de | 95 (68/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F2V2` | `redwood-biolabs-f2v2.org` | sso_oauth_enterprise / en | 95 (49/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F2V3` | `vanguardia-logistics-f2v3.com` | sso_oauth_enterprise / es | 95 (50/92/13) | `form_action, text_model` | `dom_rule:external_form_action_with_credential_form; text_model:prob=0.923>=0.85` |
| `SETL-TES-SSO_-F2V4` | `silverpine-arch-f2v4.com` | sso_oauth_enterprise / en | 97 (97/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F3V0` | `bavaria-maschinen-f3v0.de` | sso_oauth_enterprise / de | 95 (90/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F3V1` | `redwood-biolabs-f3v1.org` | sso_oauth_enterprise / en | 95 (79/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F3V2` | `vanguardia-logistics-f3v2.com` | sso_oauth_enterprise / es | 95 (51/92/13) | `form_action, text_model` | `dom_rule:external_form_action_with_credential_form; text_model:prob=0.923>=0.85` |
| `SETL-TES-SSO_-F3V3` | `silverpine-arch-f3v3.com` | sso_oauth_enterprise / en | 95 (44/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F3V4` | `marmaralojistik-f3v4.com.tr` | sso_oauth_enterprise / tr | 99 (99/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F4V0` | `redwood-biolabs-f4v0.org` | sso_oauth_enterprise / en | 96 (96/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F4V1` | `vanguardia-logistics-f4v1.com` | sso_oauth_enterprise / es | 95 (76/92/13) | `form_action, text_model` | `dom_rule:external_form_action_with_credential_form; text_model:prob=0.923>=0.85` |
| `SETL-TES-SSO_-F4V2` | `silverpine-arch-f4v2.com` | sso_oauth_enterprise / en | 95 (46/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F4V3` | `marmaralojistik-f4v3.com.tr` | sso_oauth_enterprise / tr | 95 (65/90/0) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-SSO_-F4V4` | `bavaria-maschinen-f4v4.de` | sso_oauth_enterprise / de | 95 (93/90/5) | `form_action` | `dom_rule:external_form_action_with_credential_form` |
| `SETL-TES-MFA_-F1V2` | `nominafacil-f1v2.es` | mfa_security_prompt / es | 87 (38/87/0) | `text_model` | `text_model:prob=0.872>=0.85` |
| `SETL-TES-MFA_-F2V1` | `nominafacil-f2v1.es` | mfa_security_prompt / es | 86 (54/86/0) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-MFA_-F3V0` | `nominafacil-f3v0.es` | mfa_security_prompt / es | 94 (94/86/0) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-MFA_-F4V4` | `nominafacil-f4v4.es` | mfa_security_prompt / es | 94 (94/86/0) | `text_model` | `text_model:prob=0.863>=0.85` |
| `SETL-TES-MULT-F1V2` | `aulavirtual-sur-f1v2.es` | multistep_login / es | 85 (38/85/5) | `text_model` | `text_model:prob=0.852>=0.85` |

### Paired Chrome vs. Plain HTTP Crawler Verdict Disagreements (`0` Pages)
Zero verdict disagreements between Chrome MV3 and plain HTTP crawler.

---

## 5. Set R (Real-World Public Logins) Detailed Breakdown
*(Small subgroups report exact counts and 95% Wilson CIs only; no statistical claims are drawn from small cells.)*

### By Sector
| Sector | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `community_forum` | 4/24 | 16.67% `[0.0668, 0.3585]` |
| `developer_opensource` | 2/44 | 4.55% `[0.0126, 0.1513]` |
| `ecommerce_retail` | 1/8 | 12.50% `[0.0224, 0.4709]` |
| `education_univ` | 2/39 | 5.13% `[0.0142, 0.1689]` |
| `finance_banking` | 3/6 | 50.00% `[0.1876, 0.8124]` |
| `government_public` | 1/5 | 20.00% `[0.0362, 0.6245]` |
| `news_media` | 0/5 | 0.00% `[0.0, 0.4345]` |
| `tech_saas` | 0/14 | 0.00% `[0.0, 0.2153]` |
| `telecom_isp` | 1/6 | 16.67% `[0.0301, 0.5635]` |
| `travel_hospitality` | 1/4 | 25.00% `[0.0456, 0.6994]` |

### By Language
| Language | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `de` | 1/29 | 3.45% `[0.0061, 0.1718]` |
| `en` | 8/94 | 8.51% `[0.0438, 0.159]` |
| `es` | 2/12 | 16.67% `[0.047, 0.448]` |
| `fr` | 0/2 | 0.00% `[0.0, 0.6576]` |
| `tr` | 4/18 | 22.22% `[0.09, 0.4521]` |

### By Form & Input Characteristics
| Characteristic | FP / N | FPR (95% Wilson CI) |
| :--- | :---: | :---: |
| `external_form_action=False` | 15/155 | 9.68% `[0.0595, 0.1535]` |
| `has_credit_card=False` | 15/155 | 9.68% `[0.0595, 0.1535]` |
| `has_password=True` | 15/155 | 9.68% `[0.0595, 0.1535]` |

### False-Positive Root-Cause Summary (`15` Total FPs)
Root-cause category counts: `{'brand_title_mismatch': 7, 'urgency_heuristic': 4, 'domain_similarity': 4, 'forensics_rule': 1}`

| Page ID | Domain | Sector / Lang | Score (URL/Text/For) | Categories | Triggered Rules |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `SETR-016-FINA-EN` | `wise.com` | finance_banking / en | 97 (97/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-019-COMM-ES` | `www.mediavida.com` | community_forum / es | 95 (86/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-025-TRAV-EN` | `www.hilton.com` | travel_hospitality / en | 95 (43/90/0) | `urgency_heuristic` | `dom_rule:urgency_hits=['expired', 'locked', 'unauthorized', 'limited', 'verify your', 'confirm your']` |
| `SETR-027-ECOM-TR` | `www.idefix.com` | ecommerce_retail / tr | 95 (42/90/0) | `domain_similarity` | `hard_url:brand_spoofing; dom_rule:brand_spoof_with_credential_form` |
| `SETR-030-GOVE-TR` | `enabiz.gov.tr` | government_public / tr | 95 (41/90/0) | `urgency_heuristic` | `dom_rule:urgency_hits=['limited', 'acil']` |
| `SETR-041-FINA-EN` | `online.lloydsbank.co.uk` | finance_banking / en | 95 (35/90/0) | `urgency_heuristic` | `dom_rule:urgency_hits=['immediately', 'locked', 'confirm your']` |
| `SETR-045-EDUC-TR` | `kimlik.ege.edu.tr` | education_univ / tr | 95 (45/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-052-EDUC-TR` | `bys.marmara.edu.tr` | education_univ / tr | 95 (46/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-083-COMM-EN` | `login.metafilter.com` | community_forum / en | 95 (95/90/8) | `domain_similarity` | `hard_url:brand_spoofing; dom_rule:brand_spoof_with_credential_form` |
| `SETR-095-COMM-EN` | `meta.discourse.org` | community_forum / en | 100 (100/90/0) | `domain_similarity` | `hard_url:brand_spoofing; dom_rule:brand_spoof_with_credential_form` |
| `SETR-104-DEVE-EN` | `dashboard.render.com` | developer_opensource / en | 99 (99/90/0) | `brand_title_mismatch, forensics_rule` | `hard_url:free_host+url_prob=0.990; dom_rule:brand_title_mismatch_with_credential_form; dom_rule:free_host_with_credential_form` |
| `SETR-116-COMM-ES` | `www.verkami.com` | community_forum / es | 95 (5/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-123-FINA-EN` | `www.investing.com` | finance_banking / en | 95 (69/90/0) | `brand_title_mismatch` | `dom_rule:brand_title_mismatch_with_credential_form` |
| `SETR-124-TELE-EN` | `voip.ms` | telecom_isp / en | 95 (92/90/0) | `urgency_heuristic` | `dom_rule:urgency_hits=['limited', 'acil']` |
| `SETR-139-DEVE-DE` | `forum.proxmox.com` | developer_opensource / de | 100 (100/90/0) | `domain_similarity` | `hard_url:brand_spoofing; dom_rule:brand_spoof_with_credential_form` |

### Paired Chrome vs. Plain HTTP Crawler Verdict Disagreements (`37` Pages)
| Page ID | Domain | Chrome Pred (Score) | Crawler Pred (Score) | Chrome `<pw>` | Crawler `<pw>` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SETR-010-TECH-ES` | `app.holded.com` | 0 (0) | 1 (99) | True | False |
| `SETR-011-TRAV-EN` | `www.amtrak.com` | 0 (0) | 1 (95) | True | True |
| `SETR-015-EDUC-TR` | `odtuclass2026f.metu.edu.tr` | 0 (0) | 1 (99) | True | False |
| `SETR-019-COMM-ES` | `www.mediavida.com` | 1 (95) | 0 (0) | True | False |
| `SETR-025-TRAV-EN` | `www.hilton.com` | 1 (95) | 0 (0) | True | False |
| `SETR-030-GOVE-TR` | `enabiz.gov.tr` | 1 (95) | 0 (0) | True | True |
| `SETR-032-TECH-EN` | `app.todoist.com` | 0 (0) | 1 (99) | True | False |
| `SETR-041-FINA-EN` | `online.lloydsbank.co.uk` | 1 (95) | 0 (0) | True | False |
| `SETR-044-EDUC-ES` | `aulavirtual.uv.es` | 0 (0) | 1 (98) | True | False |
| `SETR-046-COMM-EN` | `archiveofourown.org` | 0 (0) | 1 (99) | True | False |
| `SETR-048-EDUC-EN` | `orcid.org` | 0 (0) | 1 (99) | True | False |
| `SETR-061-EDUC-EN` | `openlibrary.org` | 0 (0) | 1 (100) | True | False |
| `SETR-067-DEVE-EN` | `login.launchpad.net` | 0 (8) | 1 (98) | True | False |
| `SETR-079-TECH-EN` | `ko-fi.com` | 0 (0) | 1 (97) | True | False |
| `SETR-082-TECH-EN` | `gumroad.com` | 0 (0) | 1 (98) | True | False |
| `SETR-094-DEVE-EN` | `replit.com` | 0 (0) | 1 (100) | True | False |
| `SETR-097-COMM-EN` | `community.home-assistant.io` | 0 (0) | 1 (100) | True | False |
| `SETR-099-DEVE-EN` | `cloud.digitalocean.com` | 0 (0) | 1 (100) | True | False |
| `SETR-112-DEVE-EN` | `users.rust-lang.org` | 0 (0) | 1 (100) | True | False |
| `SETR-113-DEVE-EN` | `discourse.julialang.org` | 0 (0) | 1 (100) | True | False |
| `SETR-114-DEVE-EN` | `discuss.pytorch.org` | 0 (0) | 1 (100) | True | False |
| `SETR-123-FINA-EN` | `www.investing.com` | 1 (95) | 0 (0) | True | False |
| `SETR-124-TELE-EN` | `voip.ms` | 1 (95) | 0 (0) | True | False |
| `SETR-132-EDUC-DE` | `moodle.uni-mainz.de` | 0 (0) | 1 (97) | True | False |
| `SETR-135-EDUC-EN` | `moodle.brookes.ac.uk` | 0 (0) | 1 (98) | True | False |
| `SETR-140-EDUC-EN` | `forums.ankiweb.net` | 0 (0) | 1 (99) | True | False |
| `SETR-142-TECH-EN` | `forum.obsidian.md` | 0 (0) | 1 (99) | True | False |
| `SETR-144-EDUC-EN` | `www.zotero.org` | 0 (0) | 1 (100) | True | False |
| `SETR-145-TELE-EN` | `forum.openwrt.org` | 0 (0) | 1 (100) | True | False |
| `SETR-146-TECH-EN` | `discuss.elastic.co` | 0 (0) | 1 (98) | True | False |
| `SETR-149-TECH-EN` | `discuss.hashicorp.com` | 0 (0) | 1 (100) | True | False |
| `SETR-150-COMM-EN` | `forum.manjaro.org` | 0 (0) | 1 (100) | True | False |
| `SETR-151-DEVE-EN` | `discuss.kubernetes.io` | 0 (0) | 1 (100) | True | False |
| `SETR-152-DEVE-EN` | `github.com` | 0 (0) | 1 (100) | True | False |
| `SETR-153-DEVE-EN` | `discuss.ocaml.org` | 0 (0) | 1 (100) | True | False |
| `SETR-154-DEVE-EN` | `forums.swift.org` | 0 (0) | 1 (99) | True | False |
| `SETR-155-DEVE-EN` | `discourse.cmake.org` | 0 (0) | 1 (100) | True | False |
