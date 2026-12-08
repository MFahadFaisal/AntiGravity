# Conference Paper Blueprint — CloakTrace-AI

**Target Format:** Double-column security conference manuscript (**USENIX Security / ACM CCS / NDSS / ACSAC / RAID**), 12–13 pages main body + references + Ethics & Artifact Availability appendices.  
**Core Scientific Framing:** Position CloakTrace-AI honestly as a **browser-side first-visit phishing evidence-capture system and pre-registered empirical measurement study** (cloaking fidelity, headless fingerprinting, RDAP domain-age trade-offs, and rule-based benign-login false positives) — **NOT** as a solved state-of-the-art real-world phishing detector. Every claim below maps 1-to-1 to the four frozen, independently audited bundles.

---

## 1. Candidate Titles (Calibrated to Verified Evidence)

1. *(Recommended — Systems + Empirical Measurement)*  
   **Capture at First Visit: Browser-Side Forensic Evidence Preservation and Pre-Registered Empirical Auditing of Phishing Detection Heuristics**
2. *(Shorter / USENIX-style)*  
   **CloakTrace-AI: First-Visit Browser Evidence Capture and Empirical Limits of Heuristic and RDAP-Based Phishing Detection**
3. *(Measurement-forward)*  
   **What Crawlers Miss and Heuristics Over-Flag: An Empirical Study of Browser-Side Phishing Capture, RDAP Domain Age, and Benign-Login False Positives**

---

## 2. Draft Abstract (~240 Words — All Numbers Verified From Frozen Bundles)

> Post-hoc phishing crawlers routinely fail to preserve actionable forensic evidence when phishing kits cloak against automated scanners or burn single-use URLs after an initial visit. We present **CloakTrace-AI**, a Manifest V3 browser-side architecture that captures rendered DOMs, visible-tab screenshots, and cryptographically signed (Ed25519) forensic evidence bundles at first visit, paired with four pre-registered or controlled empirical evaluations auditing both capture fidelity and downstream classification limits.
>
> First, in a counterbalanced local cloaking benchmark (`96` paired observations across 6 cloaking mechanisms), headed Desktop Chrome with our MV3 extension achieves `100.0%` content-verified payload capture (`72/72`, 95% CI `94.9–100%`) versus `30.6%` for an HTTP crawler (`p = 1.78e-15`) and `72.2%` for Chrome's `--headless=new` mode, which leaks `HeadlessChrome` in its default `User-Agent` and captures `0/20` UA-cloaked payloads. On single-use ephemeral URLs (`n = 20`), capture-at-visit preserves `20/20` payloads versus `0/20` for post-hoc re-crawling (`p = 1.91e-06`).
>
> Second, in a pre-registered 4-model live-RDAP ablation (`1,300` domains, temporal split `780/520`, root-domain normalized), adding point-of-sighting domain age improves URL-lexical accuracy from `81.0%` to `85.8%` (Holm `p = 0.029`, disappearing under 20-shuffle controls), while adding no detectable gain over domain similarity (`p = 0.734`) and increasing false positives on newly registered legitimate sites (`13.8% → 20.2%`).
>
> Third, passive measurement across `155` real-world public logins reveals a `9.7%` (CI `6.0–15.4%`) baseline false-positive rate driven entirely by hand-written rules—superseding our `0/12` lab estimate. Four isolated rule fixes evaluated once on a pre-registered held-out set (`N = 72` real logins from `1,265` locked Tranco domains) reduce false positives from `11/72` (`15.3%`, CI `8.8–25.3%`) to `3/72` (`4.2%`, CI `1.4–11.6%`, `8` fixed, `0` regressions, exact McNemar `p = 0.0078`). We also report open weaknesses candidly: our shipped URL-layer recall on `650` real PhishTank URLs remains `~53–54%`, and external-SSO form actions remain an open false-positive source.

---

## 3. Section-by-Section Paper Outline (12.5 Pages Double-Column)

### Section 1: Introduction (~1.5 pages)
- **Motivation:** Modern phishing kits deploy server- and client-side cloaking plus single-use ephemeral links. When security analysts or takedown providers re-crawl a reported URL minutes later, the payload is often gone or replaced by a benign decoy—breaking both detection and legal takedown evidence chains. Meanwhile, browser-side heuristic detectors are rarely audited on diverse, live benign login pages under pre-registered protocols.
- **Contributions (strictly 4 defensible claims):**
  1. **System & Forensic Evidence Architecture (`E3 v3.2`):** An end-to-end Manifest V3 browser-side capture pipeline with tamper-evident Ed25519 custody anchoring (`pinned_collector_public.pem`), demonstrating `p50 = 398.6 ms` direct capture-and-seal latency and `20/20` vs. `0/20` ephemeral payload survival (`p = 1.91e-06`).
  2. **Empirical Browser-vs-Crawler & Headless Fingerprinting Finding (`E3 v3.2`):** Controlled three-way comparison showing `--headless=new` still transmits `HeadlessChrome` by default (`0%` capture on `ua_cloak`/`multi_cloak` vs. `100%` headed Desktop Chrome + MV3).
  3. **Pre-Registered Real-RDAP Domain-Age Ablation (`E2 v3.1`):** Rigorous evaluation isolating root-domain normalization, point-of-sighting age (`age_at_seen`), shuffle controls, and misleading-age trade-offs (`C vs. A` Holm `p = 0.029`, `D vs. B` `p = 0.734`, new-legit FPR cost `+6.4 pp`).
  4. **Real-World Benign-Login FP Audit & Held-Out Rule Generalization (`E3 v3.3-benign` + `E3 benign v2`):** Superseding small-sample lab FPR (`0/12`) with passive live-web measurement (`9.7%` on `155` logins), diagnosing hand-written rule failures, and validating 4 isolated fixes on a pre-registered held-out real-world set (`15.3% → 4.2%`, `p = 0.0078`) while transparently documenting remaining gaps (`external_form_action` SSO rule, `~53–54%` real-world URL-layer phishing recall).
- **Guardrail (Do NOT Claim):** Do not claim CloakTrace-AI achieves high real-world phishing detection recall or "low" real-world FPR (upper bound is `11.6%`).

---

### Section 2: Background & Threat Model (~1.0 page)
- **Adversary Capabilities:** Phishing kits using `User-Agent` filtering, `Referer` checks, delayed JS DOM hydration, Fetch-Metadata header inspection, single-use ephemeral URLs, and multi-layer combinations.
- **Out-of-Scope Adversaries (stated explicitly upfront):** Residential-IP / ASN geo-fencing and interactive CAPTCHA-gated cloaking (not modeled on local `127.0.0.1` lab).
- **Forensic & Measurement Requirements:**
  - Evidence integrity against post-capture tampering (SHA-256 manifest + Ed25519 signature + externally pinned public key).
  - Pre-registration and strict train/dev/held-out separation to prevent silent threshold or candidate-list overfitting.

---

### Section 3: CloakTrace-AI System Architecture (~1.5 pages)
- **Figure 1 (Architecture Diagram):** Browser MV3 Extension (`browser_agent/content.js`, `background.js`) → Local Collector & Hybrid Evaluation Engine (`ai_engine/`) → Ed25519 Forensic Evidence Locker (`antigravity_forensic_guard/src/forensics/evidence_locker.py`).
- **Component 1 — MV3 Browser Agent:** Active-tab DOM serialization, `chrome.tabs.captureVisibleTab` screenshot capture, and offline edge URL triage (`AntiGravityClientEngine`). *(Note honestly: on external `/login` URLs scoring `>= 88` offline, the unmodified edge short-circuit returns early before backend POST, which our measurement harness tracks explicitly via `mv3_extension` vs. `cdp_fallback` accounting.)*
- **Component 2 — Hybrid Scoring Engine:**
  - Learned models: URL lexical Random Forest (`antigravity_url_model.pkl`, 30 features) + TF-IDF Logistic Regression page-text model (`antigravity_text_model.pkl`).
  - Hand-written DOM/URL forensic rules: brand-title mismatch, domain-similarity brand spoofing, coercive urgency keywords, free-hosting indicators, and external credential form action.
  - RDAP infrastructure forensics module (`domain_intel.py`, evaluated cleanly via 4-model ablation in §6).
- **Component 3 — Tamper-Evident Forensic Evidence Locker:** Canonical SHA-256 hashes over HTML snapshot, DOM JSON, screenshot PNG, and metadata. The locker signs with a local collector Ed25519 key that is never shipped; the review bundles' sample cases were sealed with a throwaway key whose private half was discarded; verification uses only the externally pinned public key (`pinned_collector_public.pem`) in `strict=True` mode.

---

### Section 4: Experimental Methodology & Pre-Registration Discipline (~1.0 page)
- **Summary Table 1 (Four Frozen Studies & Pre-Registration Locks):**

| Study | Frozen Bundle | Design / Lock | Sample Size | Primary Metric |
| :--- | :--- | :--- | :---: | :--- |
| **E3 v3.2** | `cloaktrace_ai_e3_v3.2` (61 files) | Counterbalanced isolated 127.0.0.1 servers | `96` paired obs + `20` ephemeral | Payload capture fidelity, McNemar, Ed25519 integrity |
| **E2 v3.1** | `cloaktrace_ai_e2_v3_1` (1,317 files) | Internal SHA-256 pre-reg (`a0b8c7...`), temporal split | `1,300` (`780` train / `520` test) | Accuracy/Recall/FPR, Holm McNemar (`m=4`), 20-shuffle |
| **E3 v3.3-benign** | `cloaktrace_ai_e3_v3_3_benign` (1,506 files) | Remote GitHub pre-reg (`b99f1c...`) | Set R `155`; Set L `240` test + `60` dev | Benign-login FPR + 95% Wilson CI (never merged) |
| **E3 benign v2** | `cloaktrace_ai_e3_benign_v2` (363 files) | Remote GitHub pre-reg (`108442...`) + locked `1,265` pool | Set R-v2 `N = 72` held-out (`1,193` excl.) | Paired `v1` vs. `v2` FPR + exact McNemar + phishing safety |

- **Ethical Data Collection Protocol:** Strictly passive loads (`robots.txt` respected via `urllib.robotparser`, polite throttling, zero credential submission, zero form interaction, zero private keys in outputs, all pre-scoring exclusions logged honestly).

---

### Section 5: Evaluation I — Cloaking Capture, Headless Fingerprinting & Ephemeral Survival (`E3 v3.2`) (~2.0 pages)
- **Table 2 — Three-Way Collector Comparison (`n = 96` Paired Observations; `72` Phishing, `24` Benign):**
  - Real HTTP Crawler: Accuracy `68.75%`, Phishing Recall `58.33%`, Payload Capture `30.56%` (`CI [21.1%, 42.0%]`), DOM Sim `0.434 ± 0.378`, `p50 = 6.1 ms`.
  - Headless Chrome (`--headless=new`) + MV3: Accuracy `87.50%`, Phishing Recall `83.33%`, Payload Capture `72.22%` (`CI [61.0%, 81.2%]`), DOM Sim `0.780 ± 0.355`.
  - Desktop Chrome (`--headed`) + MV3: Accuracy `100.0%` (`CI [96.2%, 100%]`), Phishing Recall `100.0%` (`CI [94.9%, 100%]`), Payload Capture `100.0%` (`CI [94.9%, 100%]`), DOM Sim `1.000 ± 0.000`.
  - Paired McNemar (Desktop Chrome vs. Crawler): Detection `p = 1.86e-09` (`30` discordant); Payload Fidelity `p = 1.78e-15` (`50` discordant).
- **Figure 2 (Per-Mechanism Bar Chart):** Payload capture across all 6 cloaking types (`none`, `ua_cloak`, `referer_cloak`, `js_cloak`, `header_cloak`, `ephemeral_cloak`, `multi_cloak`), highlighting the `--headless=new` drop to **`0.0%` on `ua_cloak` (0/10) and `multi_cloak` (0/10)** due to the default `HeadlessChrome` UA string.
- **Ephemeral Evidence Survival (`n = 20`):** Capture-at-Visit preserves **`20/20` (`100.0%`, CI `83.9–100%`)** vs. Post-Hoc Re-Crawl **`0/20` (`0.0%`, CI `0.0–16.1%`)**, McNemar `p = 1.91e-06` (crawler signs a valid Ed25519 bundle over a `404` decoy!).
- **Latency Decomposition:** Direct navigation + 250ms settle + screenshot + Ed25519 seal (`n = 76`): `p50 = 398.6 ms`, `p95 = 456.3 ms`; two-step `/launcher` harness (`n = 20`): `p50 = 10.42 s`, `p95 = 10.88 s`.
- **Artifact Audits (Transparent Scope):**
  - Lab-marker invariance verified (`0/3` bundled sealed cases, `0/84` unique scenario HTML templates, `0/2` pytest raw-HTML pairs changed; direct `0/192` re-score not possible because `raw_results.json` omitted raw HTML).
  - Strict Ed25519 verification verified statically on `3/3` bundled sample cases (`100%` across `96/20` runs is a recorded live-run figure).
- **Guardrail:** Explicitly note `0/12` benign-login FPR (`CI [0.0%, 24.3%]`) motivated §7 and must not be cited as real-world FPR.

---

### Section 6: Evaluation II — Pre-Registered Real-RDAP Infrastructure Ablation (`E2 v3.1`) (~2.0 pages)
- **Design Fixes Over Pilot (`E2 v3`):** Root-domain normalization (`https://<registrable_domain>/` for both classes) eliminates feed URL-path leakage; `age_at_seen = feed_timestamp - registration_date` eliminates query-time drift; balanced same-source temporal split (`2026-10-01` → `2026-12-06`, cutoff `2026-11-18`, `780` train / `520` test, `0` domain/SLD overlap) passes the pre-registered age-balance gate (legit median `2,119 d` train / `2,708 d` test; phish median `4.0 d` train / `3.3 d` test).
- **Table 3 — Primary 4-Model Ablation (`Test N = 520`, Root-Domain Normalized, Missing RDAP as Explicit State):**

| Model | Feats | Acc (95% CI) | Prec | Recall | FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **A** (`URL lexical`) | 30 | 80.96% `[77.4, 84.1]` | 86.10% | 73.85% | 11.92% | 0.8860 |
| **B** (`A + domain sim`) | 36 | 82.69% `[79.2, 85.7]` | 88.64% | 75.00% | 9.62% | 0.8976 |
| **C** (`A + RDAP age`) | 36 | **85.77%** `[82.5, 88.5]` | 85.77% | **85.77%** | 14.23% | **0.9352** |
| **D** (`A + sim + RDAP`) | 42 | 83.46% `[80.0, 86.4]` | 82.22% | 85.38% | 18.46% | 0.9282 |

- **Statistical Tests (Holm-Bonferroni `m = 4`) & Shuffle Control:**
  - `C vs. A`: raw `p = 0.007276`, **Holm `p = 0.029102`** (`a = 53, b = 28, n = 81`).
  - `D vs. B`: raw `p = 0.734`, **Holm `p = 0.734`** (no detectable gain when domain similarity is already present).
  - `20`-shuffle control: Model C drops `85.77% → 81.92% ± 0.76%` (`-3.85 pp`, seed-42 McNemar `p = 0.0127`), confirming genuine age signal.
- **Figure 3 (Adversarial Misleading-Age Trade-Off):**
  - Newly registered legitimate sites (`<= 365 d`, `n = 94`): FPR increases from `13.8%` (A) / `10.6%` (B) to **`20.2%` (C) / `23.4%` (D)**.
  - Old/compromised phishing domains (`> 3 yr`, `n = 11`): Recall drops from `36.4%` (4/11) to **`18.2%` (2/11)** — small `n = 11`, reported with wide CI `[5.1%, 47.7%]`.
- **Sensitivity Analyses (Brief):** Complete-case (`n = 461`, excluding `59` missing-RDAP test domains): `C vs. A` `85.68%` vs. `82.65%` (raw `p = 0.092`, Holm `p = 0.370`). Full unnormalized URLs (`n = 520`): higher lexical baseline (`85.0%`), `D` reaches `88.1%` (`D vs. A` raw `p = 0.029`, Holm `p = 0.117`).

---

### Section 7: Evaluation III — Benign-Login False Positives & Pre-Registered Held-Out Rule Fixes (`E3 v3.3-benign` & `E3 benign v2`) (~2.5 pages)
- **7.1 Baseline Real-World & Synthetic Benign-Login Measurement (`E3 v3.3-benign`, Unmodified `v1`):**
  - **Set R1 (Real-World Public Logins, `n = 155` across `10` sectors, `5` languages; `599` screened, `444` excluded pre-scoring):** `15/155` FP = **`9.68%` (`95% CI [6.0%, 15.4%]`)**. Plain HTTP crawler on the same pages: `40/155` (`25.8%`, seeing `<input type="password">` on only `87/155`).
  - **Set L (Synthetic Unseen-Family Lab, `n = 240` test + `60` dev — reported strictly separately, NEVER merged):** `50/240` FP = `20.83%` (`CI [16.2%, 26.4%]`), driven by `40/40` (`100%`) legitimate external-SSO `<form action>` stress cases (`10/200 = 5.0%` excluding them, mostly Spanish `text_model`).
  - **Root-Cause Audit on Set R1:** `15/15` real-world FPs came from **hand-written rules** (`7` brand-title mismatch on `"Sign in with Google/e-Devlet"`, `4` domain-similarity raw substrings like `"x.com"` in `idefix.com`/`proxmox.com` and `"meta"` in `metafilter.com`, `4` urgency keywords like Turkish `"acil"` inside English `"facility"`, plus overlapping `render.com` free-host on `dashboard.render.com`), **0** from learned models alone.
- **7.2 Four Isolated Rule Fixes (`classifier_v2`, Dev Engineering Only — Not Headline Claim):**
  - Briefly present dev-set ablation (`Set R1`: `15/155 → 1/155`, `0` regressions; `Set L`: `57/300` unchanged because external-SSO `form_action` was intentionally untouched) **explicitly labeled as fitted engineering reference only**.
- **7.3 Headline Evaluation — Pre-Registered Held-Out Set R-v2 (`N = 72`, `0` Overlap With `896` Prior Domains):**
  - **Table 4 — Held-Out Set R-v2 (`1,265` Locked Tranco Domains Screened; `72` Included, `1,193` Excluded Pre-Scoring):**

| Classifier | Held-Out FP / N | FPR (95% Wilson CI) | Paired McNemar (`v1` vs. `v2`) | Capture Split (`MV3 / CDP`) |
| :--- | :---: | :---: | :---: | :---: |
| **`classifier_v1` (production)** | 11 / 72 | **15.28%** `[8.8%, 25.3%]` | `8` fixed, `0` regressions | `6/36` MV3 · `5/36` CDP |
| **`classifier_v2` (4 rule fixes)** | **3 / 72** | **4.17%** `[1.4%, 11.6%]` | **Exact `p = 0.0078`** | `3/36` MV3 · `0/36` CDP |

  - **Claim Discipline:** State *"substantially reduced without regressions, though the point estimate remains imprecise (95% CI upper bound 11.6%)"* — never claim "low FPR".
  - **3 Remaining Held-Out FPs (Actionable Next Bugs):**
    1. `connect.secure.wellsfargo.com` (`external_form_action`)
    2. `auth.fandom.com` (`external_form_action` — same rule as `40/40` Set L SSO FPs, untouched in v2)
    3. `login.microsoftonline.com` (`domain_similarity`: missing official Microsoft auth domain in allowlist)
- **7.4 Phishing Safety Check (Honest Recall Accounting):**
  - **E3 Lab (`n = 84` phishing):** `84/84` (`100%`) for both `v1` and `v2` *(caveat: author-built lab, weak evidence)*.
  - **E2 PhishTank URLs (`n = 650`, URL layer only):** `349/650` (`53.7%`) → `345/650` (`53.1%`), `4` lost detections (`3` were accidental `"x.com"` substring matches, including real bank spoof `portel-stpmex.com`—previously caught for the wrong reason).
  - **Live Passive E2 Phishing Pages (`n = 8/160` reachable):** `1/8` (`12.5%`) for both `v1` and `v2` *(explicitly state: sample too small to claim "0 lost")*.
  - **Major Finding:** ~54% real-world URL-layer recall on PhishTank is an open, standalone limitation orthogonal to the rule fixes.

---

### Section 8: Discussion, Threats to Validity & Limitations (~1.5 pages)
Address every reviewer question pre-emptively in a clean structured subsection:
1. **Real-World Phishing Recall Gap (~54% URL layer):** Acknowledge openly that CloakTrace-AI's URL-layer recall on live PhishTank domains is weak and that the live-page sample (`n = 8`) is underpowered; position a dedicated, safe full-pipeline real-phishing benchmark as necessary before claiming real-world phishing detection effectiveness.
2. **Held-Out Sample Size (`N = 72` vs. `300` Target) & Curation Skew:** Explain pool exhaustion (`1,193/1,265` pre-scoring exclusions: `774` HTTP/nav errors including `228` timeouts, `184` HTTP 404s, `1` remaining network dropout; `238` no passive password input; `96` robots.txt; `49` bot walls/CAPTCHAs; `36` phishing feeds) and note honestly that `62/72` included pages came from the `598` curated seed URLs vs. `10/72` from the `667` rule-generated candidates, over-representing well-known login endpoints.
3. **Interrupted First Pass (`DEVIATIONS.md`):** Disclose transparently that an initial pass stopped at `n = 31` (`v1 6/31`, `v2 1/31`) due to a host Wi-Fi dropout, that those numbers were observed before restarting, and that two harness-only fixes (network-recovery wait + forwarding `robots.txt`-allowed HTTP `403` URLs to headed Chrome) were applied without touching candidates or rules.
4. **Capture Path Split & Sealed Case Bundling:** `36/72` MV3 vs. `36/72` CDP fallback on Set R-v2 (`54/155` MV3 on Set R1) due to the unmodified extension's offline edge short-circuit (`score >= 88`); `12/72` sealed cases bundled in ZIP (`3/96` in E3 v3.2; `12/455` in E3 v3.3-benign).
5. **Unfixed External-SSO Form Rule:** Flagged `40/40` Set L SSO pages and `2/3` remaining Set R-v2 FPs; fixing it requires its own fresh pre-registered held-out set.
6. **Dataset Representativeness & Local Lab Scope:** E2 v3.1 legitimate domains are Hacker News / Tranco tech-skewed and phishing comes from one feed (PhishTank); E3 v3.2 does not model residential-IP/ASN geo-fencing or interactive CAPTCHAs.
7. **Library Version Sensitivity:** Pin `scikit-learn==1.9.0` and `numpy==2.4.6`; document the minor E2 v3.1 drift under `1.9.1`/`2.5.4` and the `text_model` pickle warning.

---

### Section 9: Related Work (~1.0 page)
Organize into 4 concise themes:
1. **Phishing Cloaking & Automated Crawlers:** Server-side/client-side cloaking measurements (e.g., CrawlPhish, PhishFarm, cloaking taxonomy studies) — contrast post-hoc crawlers and headless browsers with first-visit headed MV3 capture + `--headless=new` UA leakage.
2. **Infrastructure & Domain-Age Features (WHOIS/RDAP):** Domain registration age and registrar telemetry studies — contrast with our pre-registered root-domain normalized, `age_at_seen` ablation and misleading-age trade-off quantification.
3. **Client-Side Phishing Detection & False-Positive Auditing:** Browser extensions, DOM/visual heuristics, and the under-reporting of benign-login FPR — contrast with our pre-registered real-world passive audit and dev-vs-held-out separation.
4. **Forensic Evidence Integrity for Web Threats:** Signed web archives / takedown evidence chains — contrast with our local-collector Ed25519 custody anchoring with externally pinned public key verification.

---

### Section 10: Conclusion (~0.5 page)
- Summarize the concrete takeaway: **capturing rendered state at first visit solves cloaking and ephemeral-burn evidence loss**, **RDAP age helps lexical models but trades recall for newly-launched benign FPR**, and **pre-registered live benign-login audits catch heuristic bugs that small lab tests hide**—while leaving real-world phishing recall and external-SSO form handling as clear, measured next steps.

---

### Appendices (Outside Page Limit for USENIX / CCS / NDSS)
- **Appendix A: Ethics & Responsible Measurement Statement** (mandatory for USENIX Security / CCS / IEEE S&P: passive-only loads, `robots.txt` compliance, zero credential submission, polite throttling, no private keys, zero harm to live services).
- **Appendix B: Artifact Availability & Reproducibility Statement** (directly references [`REPRODUCTION.md`](../REPRODUCTION.md), the 4 frozen bundle SHA-256 digests, remote GitHub pre-registration commit SHAs, pinned library versions, and exact offline verification commands for Artifact Evaluation committees).

---

## 4. Target Venue Fit Notes

| Venue | Fit | Framing Emphasis |
| :--- | :---: | :--- |
| **USENIX Security / ACM CCS / NDSS** | Strong if framed as **Measurement + Forensics System** | Lead with the empirical methodology (pre-registration, `--headless=new` fingerprinting, RDAP trade-offs, live benign-login FP audit) and keep detection claims strictly modest. Note: Tier-1 reviewers may still ask for a larger real-phishing full-pipeline recall study in revision. |
| **ACSAC / RAID / IMC (Measurement)** | **Very Strong Direct Fit** | Pragmatic empirical security systems + artifact-backed measurement studies with candid negative/limitation findings are an ideal match as-is. |
| **Artifact Evaluation (AE)** | **Ready Now (`Available` + `Functional` + `Reproduced`)** | All 4 ZIPs pass checksum, zero-key, Ed25519 `strict=True`, offline re-score, and pytest verification (`68/68` in repo). |
