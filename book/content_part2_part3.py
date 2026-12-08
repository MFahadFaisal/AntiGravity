"""
CloakTrace-AI Learning Book — Part 2 (Chapter 9: System Architecture)
& Part 3 (Chapters 10–13: The Four Frozen Experiments).
Every single number comes verbatim from the frozen source files on disk.
"""

from __future__ import annotations
from typing import Any, Dict, List


def get_part2_and_part3() -> List[Dict[str, Any]]:
    return [
        # =====================================================================
        # PART 2 — CHAPTER 9: SYSTEM ARCHITECTURE
        # =====================================================================
        {
            "part_banner": "PART 2 — THE SYSTEM ARCHITECTURE",
            "chapter_num": 9,
            "title": "Inside CloakTrace-AI: Walking Through the Real Codebase",
            "subtitle": "How the three stages connect end-to-end—and an exact code tour of browser_agent/, ai_engine/, classifier_v2/, and the Ed25519 Forensic Evidence Locker.",
            "blocks": [
                {"type": "heading2", "text": "9.1 The Three-Stage Pipeline at a Glance"},
                {"type": "p", "text": "CloakTrace-AI is organized like an airport security + forensic lab assembly line with three clean stages: (1) Browser Capture inside the user's real headed Chrome browser via a Manifest V3 extension; (2) Local Hybrid Analysis Engine combining shipped machine-learning models, hand-written DOM/URL forensic rules, and RDAP domain age; and (3) Tamper-Evident Cryptographic Sealing inside the Forensic Evidence Locker."},
                {"type": "figure", "path": "book/figures/fig1_architecture.png", "caption": "Figure 9.1: End-to-end CloakTrace-AI pipeline from Visit #1 capture inside Desktop Chrome (--headed) to independent offline Ed25519 verification (paper/main.tex, Fig. 1)."},

                {"type": "heading2", "text": "9.2 Stage 1 — The Browser Extension (browser_agent/)"},
                {"type": "p", "text": "Let us walk through the real files in browser_agent/ so you can answer any professor question about how capture actually runs:"},
                {"type": "bullets", "items": [
                    "browser_agent/manifest.json: Declares Manifest V3 permissions, registers content.js on loaded pages, and registers background.js as the MV3 service worker. In all our Chrome runs, this unmodified extension loaded as ID nablbaococllpajehopdlgnnfokijled on Chrome/159.0.8154.6 (research/results/e3_v3/E3_V3_REPORT.md).",
                    "browser_agent/content.js (lines 1–120): Runs inside the webpage tab. Look at lines 109–119: it deliberately waits 250 ms after window load (setTimeout(runAntiGravityScan, 250)) so asynchronous JavaScript cloaking payloads (js_cloak) finish hydrating! Then it extracts currentUrl, document.title, visible text (up to 4,000 chars), outerHTML (up to 150,000 chars), whether <input type='password'> or credit-card fields exist, all <form action='...'> targets, document.referrer, navigator.userAgent, and UTC timestamp—and sends them via chrome.runtime.sendMessage({action: 'analyze', ...}) to background.js.",
                    "browser_agent/background.js (lines 117–230): Receives the 'analyze' message and runs THREE sequential checks:",
                    "  (a) Edge Zero-Trust fast-path (evaluateEdgeZeroTrust, lines 122–132): Immediately blocks direct raw-IP credential traps.",
                    "  (b) Offline 32-Feature Edge Pre-Evaluation — THE FAMOUS score >= 88 EARLY RETURN (lines 134–160): On non-localhost URLs (!isLocalhostUrl), background.js calls AntiGravityClientEngine.predict(request.url). If clientDecision.is_fake && clientDecision.url_score >= 88 (line 146), it returns early immediately (sendResponse(clientDecision); return true;) BEFORE calling fetch(`${serverUrl}/analyze`)! Why does this matter for your defense? On local 127.0.0.1 tests (E3 v3.2), isLocalhostUrl is true, so 100% (96/96) of pages POST straight to the backend. On live external websites (Set R1 and Set R-v2), many real /login URLs score >= 88 offline, so the unmodified extension short-circuits before POSTing! That is why our capture harnesses honestly track mv3_extension vs. cdp_fallback (54/155 MV3 on Set R1; 36/72 MV3 on Set R-v2) instead of hiding it.",
                    "  (c) Full Deep Inspection & Screenshot (lines 162–218): Calls chrome.tabs.captureVisibleTab(winId, {format: 'png'}) to grab a real PNG screenshot under JSON key screenshot_data_url (line 204) and POSTs the full JSON payload to `${serverUrl}/analyze`.",
                ]},

                {"type": "heading2", "text": "9.3 Stage 2 — The Hybrid Analysis Engine (ai_engine/ & classifier_v2/)"},
                {"type": "p", "text": "Once the captured URL, HTML, and DOM signals arrive, the Python evaluation pipeline (evaluate_page_decision in research/run_experiments_e1_to_e5.py for v1; evaluate_page_decision_v2 in research/e3_benign_v2/classifier_v2/rules_v2.py for v2) combines three layers:"},
                {"type": "bullets", "items": [
                    "URL Lexical Model (ai_engine/antigravity_url_model.pkl, 3,170,497 bytes, serialized under scikit-learn 1.9.0; ai_engine/feature_extractor.py): Extracts 30 lexical URL features and outputs a probability score (0–100).",
                    "Page-Text NLP Model (ai_engine/antigravity_text_model.pkl, 447,348 bytes, serialized under scikit-learn 1.9.1): TF-IDF + Logistic Regression scoring visible page text (0–100). Loading this 1.9.1 pickle under the pinned 1.9.0 runtime triggers an InconsistentVersionWarning with 0 prediction differences across all offline re-scoring checks (REPRODUCTION.md).",
                    "Hand-Written DOM/URL Forensic Rules: Checks brand-title mismatch, domain-similarity brand spoofing, coercive urgency phrases, free-hosting patterns, and external credential form actions. In E3 benign v2, ONLY four specific rules were fixed inside isolated research/e3_benign_v2/classifier_v2/rules_v2.py—leaving production ai_engine/ and research/run_experiments_e1_to_e5.py completely untouched!",
                    "RDAP Infrastructure Module (ai_engine/domain_intel.py + ai_engine/rdap_bootstrap.json): Queries live IANA-bootstrapped RDAP endpoints with polite per-registry exponential backoff and extracts registration dates for our E2 v3.1 ablation.",
                ]},

                {"type": "heading2", "text": "9.4 Stage 3 — The Forensic Evidence Locker (evidence_locker.py)"},
                {"type": "p", "text": "File: antigravity_forensic_guard/src/forensics/evidence_locker.py. For every sealed case, ForensicEvidenceLocker.create_case() writes screenshot.png, dom_snapshot.html, network_and_features.json, case_report.md, custody_log.jsonl, manifest.sha256, and canonical manifest.json (containing SHA-256 digests of every artifact file, capture metadata, and custody_anchor). The locker signs with a local collector key that is never shipped; the review bundles' sample cases were sealed with a throwaway key whose private half was discarded; verification uses only the externally pinned public key."},
                {"type": "p", "text": "During offline verification, verify_case(case_dir, trusted_public_key_pem=pub_pem, strict=True) enforces the exact four security invariants documented in evidence_locker.py (plus SHA-256 byte-for-byte verification of every manifest-listed artifact):"},
                {"type": "bullets", "items": [
                    "1. Mandatory Ed25519 signature: missing manifest.json, missing manifest.sig, or missing cryptographic support ALWAYS fails verification (never falls back to an unsigned pass), alongside SHA-256 verification of every listed file against manifest.json and manifest.sha256.",
                    "2. Externally trusted public key ONLY: the bundle-local collector_public.pem is NEVER used to establish trust (preventing self-signed attacker key replacement). Callers must provide trusted_public_key_pem, trusted_key_path, or verify within a locker whose external _keys/collector_ed25519.pub trust store exists outside the case folder.",
                    "3. Key revocation & identity binding: checks signer_key_fingerprint against the externally trusted public key and rejects any key listed in revoked_key_fingerprints.",
                    "4. Signed custody-log anchoring: requires custody_log.jsonl, validates genesis-to-head hash-chain continuity, AND verifies custody_log_sha256 + custody_head_sha256 + entry_count against the Ed25519-signed custody_anchor in manifest.json (preventing complete custody-log rewriting from genesis).",
                ]},
                {"type": "p", "text": "Packaging Note (Separate From verify_case Invariants): No private keys are ever bundled in any release or review ZIP archive (0 private key files across all four frozen bundles). The locker signs with a local collector key that is never shipped; the review bundles' sample cases were sealed with a throwaway key whose private half was discarded; verification uses only the externally pinned public key."},

                {"type": "callout_key", "title": "Key Idea — Why Leaving Production Untouched in v2 Was Great Engineering", "text": "In E3 benign v2, we put the 4 rule fixes in an isolated copy (research/e3_benign_v2/classifier_v2/rules_v2.py) rather than overwriting ai_engine/. That lets any reviewer load the exact same saved HTML file and compare classifier_v1 vs. classifier_v2 side-by-side offline with 0 prediction diffs!"},

                {"type": "callout_mistake", "title": "Common Mistake — Forgetting Why Set R1 and Set R-v2 Used CDP Fallback on Some Pages", "text": "A sharp professor will inspect Table V and ask: 'Why did only 36/72 pages in Set R-v2 come from mv3_extension and 36/72 from cdp_fallback?' Know the exact code line: browser_agent/background.js line 146 short-circuits non-localhost URLs whose offline client score >= 88 before POSTing to the collector, and we deliberately kept browser_agent/ unmodified!"},

                {"type": "check_yourself", "items": [
                    ("Q1: Why does browser_agent/content.js wait 250 ms before running runAntiGravityScan()?", "A1: To allow dynamically injected JavaScript payloads (such as js_cloak password forms) to finish hydrating in the DOM before capturing HTML and form signals (browser_agent/content.js, lines 109–113)."),
                    ("Q2: What happens at browser_agent/background.js line 146 on external /login URLs?", "A2: On non-localhost URLs, if the offline 32-feature AntiGravityClientEngine outputs url_score >= 88, background.js returns early immediately without POSTing to the backend collector."),
                    ("Q3: What does strict=True check in verify_case()?", "A3: It enforces 4 invariants: (1) mandatory Ed25519 signature + artifact SHA-256 digests, (2) externally trusted public key only (ignoring bundle-local collector_public.pem), (3) key revocation & signer_key_fingerprint identity binding, and (4) hash-chained custody_log.jsonl verified against the signed custody_anchor in manifest.json."),
                ]},
            ],
        },

        # =====================================================================
        # PART 3 — CHAPTER 10: EXPERIMENT 1 (E3 v3.2)
        # =====================================================================
        {
            "part_banner": "PART 3 — THE FOUR FROZEN EXPERIMENTS",
            "chapter_num": 10,
            "title": "Experiment 1 — E3 v3.2: Cloaking Capture, Headless Fingerprinting & Ephemeral Survival",
            "subtitle": "Source files: research/results/e3_v3/E3_V3_REPORT.md, E3_V3_HEADLESS_REPORT.md, metrics.json, metrics_headless.json, cloaktrace_ai_e3_v3.2_review_bundle.zip.",
            "blocks": [
                {"type": "heading2", "text": "(a) The Question"},
                {"type": "p", "text": "When phishing kits deploy server-side and client-side cloaking or burn single-use ephemeral URLs after Visit #1, how much more authentic phishing payload evidence does a real Desktop Chrome browser + MV3 extension capture compared to (1) a real HTTP crawler and (2) Headless Chrome (--headless=new)? And how fast is Visit #1 capture + Ed25519 sealing?"},

                {"type": "heading2", "text": "(b) Why It Matters"},
                {"type": "p", "text": "Most real-world anti-phishing pipelines still rely on backend HTTP crawlers or headless browsers scanning reported links minutes after a victim clicks. If those tools miss cloaked or burned payloads, takedown providers never receive valid proof—and researchers benchmarking crawlers underestimate how badly automated scanners fail."},

                {"type": "heading2", "text": "(c) How the Experiment Was Designed"},
                {"type": "bullets", "items": [
                    "Controlled isolated infrastructure: Two physically isolated 127.0.0.1 CloakingLabServer instances with ZERO shared ephemeral token state, so one collector can never burn a token before the other visits (fair Visit #1).",
                    "Stratified counterbalanced sample: 48 unique scenarios x 2 independent trials = 96 paired observations per collector (48 Chrome-first, 48 Crawler-first; seed = 42). Breakdown: 24 benign (12 non-login clean + 12 benign login with <input type='password'>) and 72 phishing (12 uncloaked 'none' + 10 each across ua_cloak, referer_cloak, js_cloak, header_cloak, ephemeral_cloak, multi_cloak) (E3_V3_REPORT.md).",
                    "Three collectors tested on the exact same 96 observations: (1) Real Python HTTP Crawler, (2) Headless Chrome (--headless=new) + MV3 extension, and (3) Real Desktop Chrome (--headed, Chrome/159.0.8154.6) + identical unmodified MV3 extension (nablbaococllpajehopdlgnnfokijled).",
                    "Separate ephemeral survival sub-experiment (n = 20): After Desktop Chrome visits a single-use URL on Visit #1 and burns the token, a post-hoc HTTP crawler re-crawls the same URL on Visit #2.",
                    "Marker-invariance audit & sealed case check: Verified 0/84 scenario HTML templates, 0/3 bundled sealed cases, and 0/2 pytest raw-HTML pairs changed verdicts when stripping data-lab-artifact markers; verified 3 bundled sealed cases with strict=True against pinned_collector_public.pem.",
                ]},

                {"type": "heading2", "text": "(d) Results (Exact Tables & Figure)"},
                {"type": "table", "headers": ["Collector Architecture", "Accuracy (95% CI)", "Phish Recall (n=72)", "Payload Capture (n=72)", "DOM Similarity", "Benign-Login FPR (n=12)"], "rows": [
                    ["Real HTTP Crawler", "68.75% [58.9, 77.2]", "58.33% [46.8, 69.0]", "30.56% [21.1, 42.0]", "0.434 +/- 0.378", "0.0% (0/12) [0.0, 24.3]"],
                    ["Headless Chrome (--headless=new) + MV3", "87.50% [79.4, 92.7]", "83.33% [73.1, 90.2]", "72.22% [61.0, 81.2]", "0.780 +/- 0.355", "0.0% (0/12) [0.0, 24.3]"],
                    ["Desktop Chrome (--headed) + MV3", "100.0% [96.2, 100.0]", "100.0% [94.9, 100.0]", "100.0% [94.9, 100.0]", "1.000 +/- 0.000", "0.0% (0/12) [0.0, 24.3]"],
                ]},
                {"type": "p", "text": "Paired exact two-sided McNemar tests (Desktop Chrome vs. HTTP Crawler): Detection p = 1.86e-09 (30 discordant pairs); Content-Verified Payload Fidelity p = 1.78e-15 (50 discordant pairs). Ephemeral Visit #1 vs. Visit #2 (n = 20): 20/20 (100.0%, CI [83.9%, 100.0%]) vs. 0/20 (0.0%, CI [0.0%, 16.1%]), exact McNemar p = 1.91e-06. Direct Chrome capture + 250 ms settle + screenshot + Ed25519 seal latency (n = 76): p50 = 398.6 ms, p95 = 456.3 ms; two-step /launcher click harness (n = 20): p50 = 10,425.0 ms, p95 = 10,876.3 ms; HTTP crawler (n = 96): p50 = 6.1 ms (research/results/e3_v3/E3_V3_REPORT.md)."},
                {"type": "figure", "path": "book/figures/fig2_e3_cloaking_capture.png", "caption": "Figure 10.1: E3 v3.2 payload capture across all 6 cloaking types + uncloaked (left) and Visit #1 vs. Visit #2 ephemeral burn evidence survival (right) (research/results/e3_v3/metrics.json & metrics_headless.json)."},

                {"type": "heading2", "text": "(e) How to Read These Numbers in Plain Language"},
                {"type": "p", "text": "Think of three detectives visiting 72 hidden phishing traps. Detective 1 (HTTP Crawler) only gets past the front door on 22 of 72 traps (30.6%—the 12 uncloaked sites plus 10 Visit-#1 ephemeral sites). Detective 2 (Headless Chrome) gets past JavaScript, Referer, and Fetch-Metadata traps, reaching 52 of 72 (72.2%), but gets caught at the door on ALL 20 UA-checking traps (ua_cloak 0/10 + multi_cloak 0/10) because its default badge still says 'HeadlessChrome'. Detective 3 (Desktop Chrome + MV3) IS the normal user's browser, so it captures 72 of 72 (100.0%) in ~0.4 seconds on direct navigations—and saves 20 of 20 single-use URLs that vanish completely (0/20) for any re-crawler arriving afterward."},

                {"type": "heading2", "text": "(f) What E3 v3.2 Does NOT Prove"},
                {"type": "bullets", "items": [
                    "It does NOT prove 100% real-world phishing detection accuracy—these were our own controlled local lab templates, NOT live internet phishing sites.",
                    "It does NOT prove 0% real-world benign-login FPR: 0/12 has a 95% Wilson CI of [0.0%, 24.3%] and was later superseded by Set R1 (9.7%) and Set R-v2 (4.2%).",
                    "It does NOT cover residential-IP/ASN geo-fencing or interactive CAPTCHA cloaking.",
                    "Static ZIP verification proves 3/3 bundled sample sealed cases pass strict Ed25519 verification; the 100% integrity across all 96/20 live-run cases is a recorded live-run figure (temporary folders were not persisted), and raw HTML was not stored in raw_results.json (0/192 direct marker re-score; verified instead on 3/3 sealed cases + 84/84 templates + 2/2 pytest pairs).",
                ]},

                {"type": "heading2", "text": "(g) Three Professor Questions & Model Answers"},
                {"type": "bullets", "items": [
                    "Q: 'Isn't 100% capture easy to get in a lab you built yourself?' -> A: 'Yes—and we explicitly avoid claiming 100% real-world accuracy from E3 v3.2. What the controlled lab DOES prove cleanly is a causal comparison on identical targets: the exact same cloaking gates drop an HTTP crawler to 30.6% and even modern Chrome --headless=new to 72.2% (0/20 on UA/multi-cloak), while headed Desktop Chrome + MV3 captures 100% and preserves 20/20 ephemeral URLs.'",
                    "Q: 'Couldn't an analyst just spoof the User-Agent in --headless=new?' -> A: 'You can manually override the UA flag, though sophisticated kits also check navigator properties, WebGL/canvas fingerprints, and single-use tokens. Our finding specifically documents that Chrome's default --headless=new still leaks HeadlessChrome, and more fundamentally, running inside the user's real browser solves both fingerprinting and Visit #1 ephemeral burn simultaneously.'",
                    "Q: 'Why is your overall p95 latency 10.45 seconds?' -> A: 'When we decompose latency (Table III / E3_V3_REPORT.md Section 4), all 76 ordinary direct navigations run at p50 = 398.6 ms and p95 = 456.3 ms. The 10.45 s tail comes exclusively from the 20 two-step /launcher click-navigation test harness runs used to simulate referer_cloak and multi_cloak.'",
                ]},

                {"type": "callout_key", "title": "Key Idea — E3 v3.2 Proves Capture & Evidence Survival, Not General Phishing Recall", "text": "Remember the 3 headline numbers from E3_V3_REPORT.md: Payload capture 100.0% vs. 72.2% (--headless=new) vs. 30.6% (crawler, p = 1.78e-15); Ephemeral survival 20/20 vs. 0/20 (p = 1.91e-06); Direct capture-and-seal latency p50 = 398.6 ms."},

                {"type": "callout_mistake", "title": "Common Mistake — Saying All 96 Sealed Cases Are Verifiable Inside the E3 v3.2 ZIP", "text": "Only 3 sample sealed cases (clean, benign_login, cloaked_phish) are bundled inside cloaktrace_ai_e3_v3.2_review_bundle.zip (61 files, SHA-256 ba942291976d35c6...86ff6fef). Always distinguish '3/3 independently verifiable in the ZIP' from '96/96 recorded during the original live run.'"},

                {"type": "check_yourself", "items": [
                    ("Q1: Why did E3 v3.2 use two physically isolated 127.0.0.1 lab servers?", "A1: So Visit #1 by Chrome and Visit #1 by the HTTP crawler never shared ephemeral token state—ensuring a fair Visit #1 comparison before testing Visit #2 post-hoc burn separately."),
                    ("Q2: Which two cloaking types defeated Chrome --headless=new?", "A2: ua_cloak (0/10) and multi_cloak (0/10), because --headless=new transmits 'HeadlessChrome' in its default User-Agent string."),
                    ("Q3: What was the screenshot split in E3 v3.2?", "A3: 72/96 via mv3_captureVisibleTab and 24/96 via cdp_page_screenshot (E3_V3_REPORT.md, Section 8)."),
                ]},
            ],
        },

        # =====================================================================
        # PART 3 — CHAPTER 11: EXPERIMENT 2 (E2 v3.1)
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 11,
            "title": "Experiment 2 — E2 v3.1: Pre-Registered Real-RDAP Infrastructure Ablation",
            "subtitle": "Source files: research/results/e2_v3_1/E2_V3_1_REPORT.md, metrics.json, research/e2_v3_1/PREREGISTRATION.md & PREREGISTRATION.sha256.",
            "blocks": [
                {"type": "heading2", "text": "(a) The Question"},
                {"type": "p", "text": "Does adding real live RDAP domain registration age (computed at first sighting, age_at_seen) actually improve phishing classification accuracy over (1) a URL-lexical baseline and (2) URL-lexical + domain-similarity features—and what false-positive penalty does it impose on newly launched legitimate websites?"},

                {"type": "heading2", "text": "(b) Why It Matters"},
                {"type": "p", "text": "Many phishing papers throw domain age into a big feature vector without normalizing URL paths across feeds, without matching train/test age distributions, or without testing newly registered legitimate startups. Our earlier pilot (E2 v3, n = 500) suffered from exactly those confounders—so E2 v3.1 was designed from scratch and pre-registered BEFORE collecting any data to get an honest, clean answer."},

                {"type": "heading2", "text": "(c) How the Experiment Was Designed"},
                {"type": "bullets", "items": [
                    "Pre-registration lock: PREREGISTRATION.md hashed in PREREGISTRATION.sha256 (SHA-256: a0b8c7481f5f9629074c2fca957b96277ac1414f4b74b0e3fe4500e1127bb21b) before collection (note honestly: internal SHA-256 lock without a third-party timestamp; document date 11:48:00 UTC vs. hash file 11:47:31 UTC).",
                    "Dataset & temporal split: 1,300 unique domains (650 verified PhishTank phishing; 650 legitimate split 50/50 between Tranco Top-100k x HN Story and HTTPS-verified Show HN launches), collected in a tight 2026-10-01 -> 2026-12-06 window, split strictly by date at 2026-11-18 into 780 train and 520 test domains with 0 domain overlap and 0 SLD-family overlap.",
                    "Confounder elimination: Primary regime normalizes EVERY URL in both classes to https://<registrable_domain>/ (eliminating path-structure leakage), uses age_at_seen (with post-feed re-registration guard), passes a pre-registered age-balance gate (legit median 2,119 d train / 2,708 d test; phish median 4.01 d train / 3.26 d test), and keeps missing RDAP (143/1,300 overall; 59/520 test) as an explicit input state.",
                    "Four-model ablation + controls: Model A (30 URL lexical features), Model B (A + 6 domain-similarity = 36), Model C (A + 6 RDAP age = 36), Model D (all three = 42); exact two-sided McNemar tests with Holm–Bonferroni correction (m = 4); 20-repeat RDAP-age shuffle control; plus complete-case (n = 461) and full-URL (n = 520) sensitivity regimes.",
                ]},

                {"type": "heading2", "text": "(d) Results (Exact Tables & Figure)"},
                {"type": "table", "headers": ["Model (Feats)", "Accuracy (95% CI)", "Precision", "Recall", "FPR (95% CI)", "ROC-AUC", "CM (TN/FP/FN/TP)"], "rows": [
                    ["A: URL lexical (30)", "80.96% [77.4, 84.1]", "86.10%", "73.85%", "11.92% [8.5, 16.4]", "0.8860", "229 / 31 / 68 / 192"],
                    ["B: A + domain sim (36)", "82.69% [79.2, 85.7]", "88.64%", "75.00%", "9.62% [6.6, 13.8]", "0.8976", "235 / 25 / 65 / 195"],
                    ["C: A + RDAP age (36)", "85.77% [82.5, 88.5]", "85.77%", "85.77%", "14.23% [10.5, 19.0]", "0.9352", "223 / 37 / 37 / 223"],
                    ["D: All three (42)", "83.46% [80.0, 86.4]", "82.22%", "85.38%", "18.46% [14.2, 23.6]", "0.9282", "212 / 48 / 38 / 222"],
                ]},
                {"type": "p", "text": "Holm–Bonferroni McNemar results (m = 4): C vs. A raw p = 0.007276 -> Holm p = 0.029102 (statistically significant!); D vs. B raw p = 0.734 -> Holm p = 0.734 (no detectable gain); D vs. A Holm p = 0.436; D vs. C raw p = 0.0357 -> Holm p = 0.107 (not significant). 20-shuffle control: Model C drops from 85.77% to 81.92% +/- 0.76% (-3.85 pp, seed-42 McNemar p = 0.0127; shuffled recall 76.27% vs. Model A 73.85%), shrinking the +4.81 pp gain over Model A to about +1 pp. Sensitivity checks: complete-case (n = 461) C vs. A raw p = 0.092 (Holm p = 0.370); full unnormalized URLs (n = 520) D reaches 88.08% (D vs. A raw p = 0.029, Holm p = 0.117) (E2_V3_1_REPORT.md)."},
                {"type": "figure", "path": "book/figures/fig3_e2_rdap_tradeoff.png", "caption": "Figure 11.1: E2 v3.1 primary 4-model ablation + 20-shuffle control (left) and adversarial misleading-age subgroup trade-off (right) (research/results/e2_v3_1/metrics.json)."},

                {"type": "heading2", "text": "(e) How to Read These Numbers in Plain Language"},
                {"type": "p", "text": "Think of RDAP domain age as a loud siren that screams whenever a domain is brand-new. Because 91.7% of test PhishTank domains are under 1 year old (median 3.26 days!), adding RDAP age to Model A catches 31 extra phishing sites (recall jumps from 73.85% to 85.77%, lifting accuracy +4.81 pp, Holm p = 0.0291). Shuffling the ages 20 times shrinks that +4.81 pp jump down to about +1 pp (81.92% vs. 80.96%), proving that most of the gain comes from real domain age!"},
                {"type": "p", "text": "Now look at the hidden cost—which mirrors our legitimate-source mix (96.6–99.1% of Tranco domains are > 3 years old, while 76.9–78.8% of Show HN launches are <= 1 year old): adding RDAP age helps on established legitimate sites (> 365 d, n = 137: specificity improves 87.6% -> 93.4%, FPR drops 12.4% -> 6.6%), but HURTS on newly launched legitimate sites (<= 365 d, n = 94: specificity drops 86.2% -> 79.8%, FPR rises 13.8% -> 20.2% in C and 23.4% in D), and drops recall on aged/compromised phishing (> 3 yr, n = 11) from 36.4% (4/11) to 18.2% (2/11)!"},

                {"type": "heading2", "text": "(f) What E2 v3.1 Does NOT Prove"},
                {"type": "bullets", "items": [
                    "It does NOT prove RDAP age helps on top of domain similarity (D vs. B Holm p = 0.734—indistinguishable from zero at this sample size, MDE 3.85 pp).",
                    "It does NOT prove the gain vanishes 100% under shuffling—shuffled Model C (81.92%) stays ~1 pp above Model A (80.96%), so say 'shrinks from +4.8 pp to ~+1 pp; most of the gain comes from real age.'",
                    "Its legitimate data (Hacker News + Tranco) is tech-skewed and phishing comes from a single feed (PhishTank), not global internet traffic.",
                    "Its pre-registration is an internal SHA-256 hash (no third-party timestamp), and exact reproduction requires pinning scikit-learn==1.9.0 and numpy==2.4.6 (under 1.9.1/2.5.4, Model D shifts 83.46% -> 83.65% and D vs. C raw p shifts 0.036 -> 0.052).",
                ]},

                {"type": "heading2", "text": "(g) Three Professor Questions & Model Answers"},
                {"type": "bullets", "items": [
                    "Q: 'Why did Model D (all features) score slightly lower than Model C (83.46% vs. 85.77%)?' -> A: 'Adding 6 noisy domain-similarity features on top of RDAP age with n = 780 training rows increased variance and raised new-legit FPR from 20.2% to 23.4%; the difference D vs. C is not statistically significant after Holm correction (raw p = 0.036, Holm p = 0.107).'",
                    "Q: 'Why normalize all URLs to root domains in the primary test?' -> A: 'Because PhishTank supplies full URLs with long paths/tokens while Tranco supplies bare root domains. Without root-domain normalization, a lexical classifier cheats by simply checking whether a URL has a path! We still report full unnormalized URLs separately as Sensitivity 5B (Model D = 88.08%).'",
                    "Q: 'Why did complete-case (n = 461) not reach significance (raw p = 0.092)?' -> A: 'Excluding 59 missing-RDAP test domains reduces sample power (and missingness itself differs slightly by TLD/takedown status: 18 phishing test domains were rate-limited vs. 0 legit). Keeping both primary all-rows and complete-case sensitivity lets readers see the exact effect of missingness.'",
                ]},

                {"type": "callout_key", "title": "Key Idea — RDAP Age Trades New-Legit False Positives for Young-Phish Recall", "text": "Memorize the clean E2 v3.1 headline: C vs. A = 85.77% vs. 80.96% (Holm p = 0.0291; shrinks to ~+1 pp when shuffled); D vs. B = no detectable gain (p = 0.734); newly launched legitimate FPR rises 13.8% -> 20.2%."},

                {"type": "callout_mistake", "title": "Common Mistake — Saying 'The Gain Completely Disappears Under Shuffling'", "text": "Shuffled Model C averages 81.92% (recall 76.3%), still ~1 pp above Model A (80.96%, recall 73.85%). Always say 'shrinks from +4.8 pp to about +1 pp, confirming most of the gain arises from real registration age.'"},

                {"type": "check_yourself", "items": [
                    ("Q1: What temporal cutoff split Train and Test in E2 v3.1, and how many domains are in each?", "A1: Cutoff 2026-11-18T00:00:00Z; 780 train domains and 520 test domains (1,300 total) with 0 domain and 0 SLD-family overlap."),
                    ("Q2: Which single paired comparison survived Holm–Bonferroni correction (m = 4) in E2 v3.1?", "A2: Only Model C vs. Model A (raw p = 0.007276, Holm p = 0.029102)."),
                    ("Q3: What library versions must be pinned to reproduce E2 v3.1 exactly?", "A3: scikit-learn==1.9.0 and numpy==2.4.6 (REPRODUCTION.md; E2_V3_1_REPORT.md)."),
                ]},
            ],
        },

        # =====================================================================
        # PART 3 — CHAPTER 12: EXPERIMENT 3 (E3 v3.3-benign)
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 12,
            "title": "Experiment 3 — E3 v3.3-benign: Measuring Real-World Benign-Login False Positives",
            "subtitle": "Source files: research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md, metrics.json, research/e3_benign_addendum/PREREGISTRATION.md.",
            "blocks": [
                {"type": "heading2", "text": "(a) The Question"},
                {"type": "p", "text": "When we take the EXACT shipped production CloakTrace-AI classifier (v1, zero edits, zero retraining) out of our tiny 12-page lab and test it passively on hundreds of diverse real-world public login pages and synthetic unseen login templates, what is its true false-positive rate—and WHY does it fire false alarms?"},

                {"type": "heading2", "text": "(b) Why It Matters"},
                {"type": "p", "text": "In E3 v3.2, we observed 0/12 benign-login false positives (95% Wilson CI [0.0%, 24.3%]). Reporting '0% false positives' from 12 lab pages would mislead readers. A real browser extension that wrongly blocks 10% of legitimate bank, university, and SaaS logins is unusable in practice—so measuring real-world FPR honestly was essential."},

                {"type": "heading2", "text": "(c) How the Experiment Was Designed"},
                {"type": "bullets", "items": [
                    "Remote GitHub pre-registration BEFORE capture: PREREGISTRATION.md (SHA-256: a78ce0bb65da930167f3b5af3ef5a6ed87b670b9050de16ef6f5c7285016310a) committed and pushed to branch preregistration/e3-v3.3-benign (commit b99f1ce749ff58b1333d11aeab792645ec05ee29).",
                    "Two strictly separate sets (NEVER merged): (1) Set L (Lab Synthetic): 240 unseen-family test pages across 48 unseen template families + 60 template-dev pages (12 dev families), intentionally including 40 legitimate external-SSO form actions and 22 credit-card checkout pages; (2) Set R1 (Real World): Screened 599 Tranco (Y82ZG) candidates across 10 sectors and 5 languages with headed Desktop Chrome (strictly passive, robots.txt respected, zero credentials submitted) -> 155 valid public login pages included, 444 excluded pre-scoring (174 HTTP/nav errors, 135 no passive password field, 80 robots.txt, 35 bot walls/CAPTCHAs, 20 phishing feeds).",
                    "Complete persistence & auditability: All 455 pages (300 Set L + 155 Set R1) have raw HTML, DOM JSON, PNG screenshots, and classifier outputs saved in the 41.78 MB review ZIP (1,506 files), plus 12 sampled Ed25519 sealed cases verified with strict=True and offline re-scoring giving 0/455 diffs.",
                ]},

                {"type": "heading2", "text": "(d) Results (Exact Table)"},
                {"type": "table", "headers": ["Evaluation Set (Never Merged)", "N", "Chrome MV3 FP / N", "Chrome FPR (95% Wilson CI)", "Plain Crawler FP / N (FPR)", "DOM Capture Split"], "rows": [
                    ["Set R1 — Real-World Public Logins (10 sectors, 5 langs)", "155", "15 / 155", "9.68% [5.95%, 15.35%]", "40 / 155 (25.81%)", "54 MV3 / 101 CDP"],
                    ["Set L — Lab Unseen Test (48 unseen families)", "240", "50 / 240", "20.83% [16.17%, 26.41%]", "50 / 240 (20.83%)", "240 MV3 / 0 CDP"],
                    ["Set L — Excluding 40 External-SSO Stress Pages", "200", "10 / 200", "5.00% [2.74%, 8.96%]", "10 / 200 (5.00%)", "200 MV3 / 0 CDP"],
                    ["Set L — Lab Template Dev (12 dev families, ref)", "60", "7 / 60", "11.67% [5.77%, 22.18%]", "7 / 60 (11.67%)", "60 MV3 / 0 CDP"],
                ]},
                {"type": "p", "text": "Root-Cause Audit on Set R1 (15 real-world FPs, research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md): EVERY SINGLE real-world FP came from hand-written DOM/URL rules—NOT from the learned models alone! Specifically: (1) 7 brand_title_mismatch hits (e.g., Wise, Investing.com, Marmara & Ege Universities showing 'Sign in with Google' or 'e-Devlet ile giris' buttons); (2) 4 domain_similarity raw substring bugs ('x.com' matching inside idefix.com and forum.proxmox.com; 'meta' matching inside metafilter.com and meta.discourse.org); (3) 4 urgency_heuristic hits (Turkish 'acil' matching inside English 'facility' on voip.ms, plus corporate 'Limited' and benign security help text on Lloyds Bank, e-Nabiz, Hilton); plus (4) overlapping first-party free-hosting flag on dashboard.render.com."},

                {"type": "heading2", "text": "(e) How to Read These Numbers in Plain Language"},
                {"type": "p", "text": "This experiment caught our own blind spot! Our 0/12 lab number looked 'perfect' only because 12 lab pages cannot catch real-world quirks like Turkish words hiding inside English words ('acil' inside 'facility'!) or social-login buttons ('Sign in with Google'). On 155 real public login pages, the unmodified classifier wrongly alarmed on nearly 1 in 10 sites (9.68%). Even worse, the plain HTTP crawler alarmed on 25.81% (40/155) because it could not see JS-rendered password fields on 68 sites (87/155 vs. 155/155 in Chrome). Meanwhile, Set L proved that our external-SSO rule fires 100% of the time (40/40) whenever a legitimate website posts a login form to an external SSO provider."},

                {"type": "heading2", "text": "(f) What E3 v3.3-benign Does NOT Prove"},
                {"type": "bullets", "items": [
                    "Set L (20.83%) is adversarial by construction and MUST NEVER be read as a real-world FPR or merged with Set R1.",
                    "Set R1 (9.68%) covers only passive public login pages reachable without bot walls, CAPTCHAs, or email-first multi-step flows (444/599 candidates were excluded pre-scoring).",
                    "On Set R1, 101/155 DOMs came via CDP fallback due to the unmodified MV3 extension's score >= 88 offline edge short-circuit.",
                ]},

                {"type": "heading2", "text": "(g) Three Professor Questions & Model Answers"},
                {"type": "bullets", "items": [
                    "Q: 'Why didn't you merge Set L (240) and Set R1 (155) into a bigger 395-page set?' -> A: 'Because Set L is synthetic and intentionally overloaded with 40 external-SSO stress tests, whereas Set R1 is live web traffic. Merging synthetic stress tests with real websites would produce a meaningless blended percentage.'",
                    "Q: 'Why did the plain HTTP crawler have a much higher FPR (25.8%) than Chrome (9.7%) on Set R1?' -> A: 'There were 37 verdict disagreements largely because plain HTTP failed to see JS-rendered password inputs (only 87/155 vs. 155/155 in Chrome) and received different bot-filtered HTML responses.'",
                    "Q: 'Wait—you found 9.7% FPR. Doesn't that look bad?' -> A: 'Scientifically, finding a real 9.7% FPR and diagnosing that 15/15 errors were bugs in hand-written rules—not the ML models—is a major empirical finding that directly motivated our pre-registered E3 benign v2 fix and held-out test!'",
                ]},

                {"type": "callout_key", "title": "Key Idea — 15/15 Real-World FPs Were Buggy Hand-Written Rules", "text": "Set R1 superseded 0/12 with an honest 9.68% (15/155, CI [6.0%, 15.4%]) baseline and pinpointed exact string-matching bugs ('x.com' inside 'idefix.com', 'acil' inside 'facility', 'Sign in with Google' OAuth buttons)."},

                {"type": "callout_mistake", "title": "Common Mistake — Saying Set L's 20.8% Is Our Real-World FPR", "text": "Never! Set L is a controlled synthetic lab stress test where 40 of 240 pages were intentionally designed with external-SSO form actions (all 40 flagged). Real-world baseline FPR is Set R1: 9.68% (15/155)."},

                {"type": "check_yourself", "items": [
                    ("Q1: Give two concrete real-world examples of string-matching bugs uncovered in Set R1.", "A1: 'x.com' matched as a raw substring inside idefix.com and forum.proxmox.com; Turkish 'acil' matched inside English 'facility' on voip.ms."),
                    ("Q2: How many real-world Set R1 FPs were caused by the ML models alone without hand-written rules?", "A2: Zero—all 15/15 Set R1 FPs came from hand-written DOM/URL rules (E3_BENIGN_ADDENDUM_REPORT.md)."),
                    ("Q3: What was the remote GitHub commit locking E3 v3.3-benign pre-registration?", "A3: Commit b99f1ce749ff58b1333d11aeab792645ec05ee29 on branch preregistration/e3-v3.3-benign."),
                ]},
            ],
        },

        # =====================================================================
        # PART 3 — CHAPTER 13: EXPERIMENT 4 (E3 benign v2)
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 13,
            "title": "Experiment 4 — E3 Benign v2: Isolated Rule Fixes, Held-Out Evaluation & Phishing Safety Check",
            "subtitle": "Source files: research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md, metrics.json, research/e3_benign_v2/PREREGISTRATION.md, DEVIATIONS.md, candidates_locked.json.",
            "blocks": [
                {"type": "heading2", "text": "(a) The Question"},
                {"type": "p", "text": "If we fix ONLY the four specific hand-written rule bugs found in Set R1—without retraining any ML model or touching production code—do those fixes genuinely generalize to a brand-new, pre-registered, unseen held-out set of real-world login pages (Set R-v2) without harming phishing detection?"},

                {"type": "heading2", "text": "(b) Why It Matters"},
                {"type": "p", "text": "Fixing bugs and re-testing on the SAME 155 Set R1 pages only proves you memorized Set R1 (our dev set dropped from 15/155 to 1/155!). The gold standard in empirical computer science is fixing rules on a dev set, locking a brand-new candidate pool on GitHub BEFORE visiting any new site, and evaluating ONCE on that unseen held-out set."},

                {"type": "heading2", "text": "(c) How the Experiment Was Designed"},
                {"type": "bullets", "items": [
                    "Remote GitHub pre-registration + locked candidate pool BEFORE capture: PREREGISTRATION.md (SHA-256: 4af00efb6458f30d5eed2616a50ec0246a83993d99ab1f3b0605fed11ce1c9b3) and candidates_locked.json (SHA-256: 90035ec895575db38ef8c74b43ce379202f517557277ad84ed0253f1878af5c4) pushed to GitHub branch preregistration/e3-benign-v2, commit 1084423be32f1c49f898f0d504ebd9bc54f2cccb.",
                    "Locked pool composition: 1,265 Tranco Top-1M (Y82ZG) domains across 11 sectors (115 domains = 9.09% each, strictly <= 20% cap), 0 overlap with all 896 prior Set R1 + Set L domains (598 curated seed login URLs + 667 rule-generated 3-URL candidates). Strict rule: ZERO candidates may be added after capture begins; stop at 320 valid pages OR pool exhaustion.",
                    "Four isolated rule fixes in research/e3_benign_v2/classifier_v2/rules_v2.py (zero ML retraining): (1) Strip third-party OAuth phrases ('Sign in with Google', 'e-Devlet ile giris') and check <title> (<h1> only on generic titles); (2) Token-boundary domain similarity ('x.com' never matches idefix.com/proxmox.com; 'meta' never matches metafilter.com/meta.discourse.org); (3) Unicode word-boundary urgency regex ('acil' never matches 'facility'), drop 'limited', mask benign password-help links; (4) Exclude first-party render.com while keeping user-hosted *.onrender.com.",
                    "Transparent deviation (DEVIATIONS.md): An initial capture pass suffered a host Wi-Fi dropout at SETR2-CAND-0214 after 31 pages (v1 6/31, v2 1/31; 354 reachable URLs aborted with ERR_INTERNET_DISCONNECTED). We added two harness-only fixes—a connectivity wait guard and forwarding robots.txt-allowed HTTP 403 URLs to headed Chrome—and ran one clean pass over the exact same locked 1,265-domain pool with ZERO candidate or rule changes.",
                ]},

                {"type": "heading2", "text": "(d) Results (Exact Tables & Figure)"},
                {"type": "table", "headers": ["Evaluation Set", "Classifier", "FP / N", "FPR (95% Wilson CI)", "Paired McNemar (v1 vs v2)"], "rows": [
                    ["HELD-OUT Set R-v2 (HEADLINE CLAIM)", "classifier_v1 (shipped)", "11 / 72", "15.28% [8.75%, 25.32%]", "8 fixed, 0 regressions"],
                    ["HELD-OUT Set R-v2 (HEADLINE CLAIM)", "classifier_v2 (4 fixes)", "3 / 72", "4.17% [1.43%, 11.55%]", "Exact p = 0.007812"],
                    ["Dev Set R1 (Engineering Ref ONLY)", "v1 -> v2", "15/155 -> 1/155", "9.68% -> 0.65%", "14 removed, 0 flips (FITTED!)"],
                    ["Dev Set L (Engineering Ref ONLY)", "v1 -> v2", "57/300 -> 57/300", "19.00% -> 19.00%", "Unchanged (SSO untouched)"],
                ]},
                {"type": "p", "text": "Pool accounting on Set R-v2: All 1,265 locked domains screened -> 72 included (all 11 sectors, 7 languages; 62 from curated seed URLs + 10 from rule-generated candidates; 36 MV3 extension + 36 CDP fallback) and 1,193 excluded pre-scoring (774 HTTP/nav errors including 228 timeouts, 184 404s, and 1 remaining network dropout; 238 no passive password input; 96 robots.txt; 49 bot walls/CAPTCHAs; 36 phishing feeds). The 8 fixed held-out FPs were 6 brand_title_mismatch (sfr.fr, auth.deepl.com, accounts.britishairways.com, launchpad.37signals.com, ebilet.tcddtasimacilik.gov.tr, cbsnews.com) and 2 urgency_heuristic (meetup.com, accounts.zoho.eu). The 3 remaining v2 FPs (all via MV3: 3/36 MV3 vs. 0/36 CDP) were connect.secure.wellsfargo.com (external_form_action), auth.fandom.com (external_form_action), and login.microsoftonline.com (missing from brand allowlist) (E3_BENIGN_V2_REPORT.md)."},
                {"type": "table", "headers": ["Phishing Safety Benchmark (Part 3)", "N", "v1 Recall", "v2 Recall", "Lost Detections & Honest Caveat"], "rows": [
                    ["E3 Cloaking Lab (full DOM)", "84", "100.0% (84/84)", "100.0% (84/84)", "0 lost (author-built lab — weak evidence)"],
                    ["E2 PhishTank URLs (URL layer only)", "650", "53.69% (349/650)", "53.08% (345/650)", "4 lost (3 were buggy 'x.com' substrings incl. bank spoof portel-stpmex.com)"],
                    ["E2 Live Passive Pages (full DOM)", "8", "12.50% (1/8)", "12.50% (1/8)", "Only 8/160 reachable — TOO SMALL to claim '0 lost'!"],
                ]},
                {"type": "figure", "path": "book/figures/fig4_benign_fpr_and_fixes.png", "caption": "Figure 13.1: Benign-login FPR across strictly separated benchmarks (left) and real-world FP root-cause counts before/after the 4 rule fixes (right) (research/results/e3_benign_addendum/metrics.json & e3_benign_v2/metrics.json)."},

                {"type": "heading2", "text": "(e) How to Read These Numbers in Plain Language"},
                {"type": "p", "text": "Think of Set R-v2 as a sealed final exam. Before opening the exam, we fixed four grammar bugs in our detector rules. When we opened the sealed 72-site exam, the old classifier (v1) triggered 11 false alarms (15.3%), while our fixed classifier (v2) triggered only 3 (4.2%)—fixing 8 real websites with ZERO regressions (exact McNemar p = 0.0078)! That proves our fixes genuinely generalize to unseen real-world sites. At the same time, because N = 72 gives a 95% CI of [1.4%, 11.6%], we honestly say 'false positives were substantially reduced, though the exact rate remains imprecise'—and we transparently report that our shipped URL classifier still misses ~46–47% of real PhishTank URLs at the URL layer."},

                {"type": "heading2", "text": "(f) What E3 Benign v2 Does NOT Prove"},
                {"type": "bullets", "items": [
                    "It does NOT prove a tightly bounded 'low' FPR (upper CI bound is 11.6%).",
                    "It does NOT represent a uniform random sample of all login pages on the internet (62/72 came from 598 curated seed URLs; 10/72 from 667 rule-generated candidates; N = 72 exhausted below the 300 target).",
                    "It did NOT touch or fix the external_form_action SSO rule (still caused 2/3 remaining held-out FPs and 40/40 Set L SSO FPs).",
                    "It does NOT prove zero lost real-world phishing detections (E3 lab is our own lab; live passive E2 n = 8 is tiny; URL-layer lost 4/650 including portel-stpmex.com; overall URL recall is ~53–54%).",
                ]},

                {"type": "heading2", "text": "(g) Three Professor Questions & Model Answers"},
                {"type": "bullets", "items": [
                    "Q: 'You targeted 300 held-out pages and only got 72—why didn't you add more sites?' -> A: 'Because our pre-registration (PREREGISTRATION.md) explicitly forbade adding candidates after capture began! Exhausting all 1,265 locked domains honestly gave N = 72, and even at N = 72 the paired reduction (11 -> 3, 8 fixed, 0 regressions) is statistically significant at exact McNemar p = 0.0078.'",
                    "Q: 'Didn't seeing the 31 pages from the Wi-Fi-interrupted first pass bias your final run?' -> A: 'We disclosed that transparently in DEVIATIONS.md (v1 6/31, v2 1/31). Crucially, we made ZERO changes to classifier_v2 rules or candidates_locked.json afterward—only two harness fixes (waiting for Wi-Fi recovery and letting headed Chrome evaluate robots.txt-allowed HTTP 403 URLs).'",
                    "Q: 'Why did you lose a real bank spoof (portel-stpmex.com) in the E2 PhishTank check?' -> A: 'Because v1 only caught portel-stpmex.com by accident—the letters x.com appeared at the end of stpmex.com, matching our buggy raw substring rule for X (Twitter)! Removing that broken substring rule stopped false alarms on idefix.com and proxmox.com, and showed that catching portel-stpmex.com properly requires better URL/DOM phishing features rather than an accidental string bug.'",
                ]},

                {"type": "callout_key", "title": "Key Idea — Held-Out Generalization + Total Honesty About Weaknesses", "text": "Held-out Set R-v2 (N = 72): v1 11/72 (15.3%) -> v2 3/72 (4.2%, CI [1.4%, 11.6%], 8 fixed, 0 regressions, exact McNemar p = 0.0078). Offline re-scoring of all 72 HTMLs gives 0 diffs for both v1 and v2; 12/12 bundled sealed cases pass strict=True."},

                {"type": "callout_mistake", "title": "Common Mistake — Claiming '0 Lost Phishing Detections on Live Pages'", "text": "NEVER claim '0 lost' from the live passive E2 sample! Only 8 of 160 E2 phishing URLs were still online (1/8 detected by both v1 and v2). State openly that n = 8 is too small to conclude anything about lost full-DOM phishing detections."},

                {"type": "check_yourself", "items": [
                    ("Q1: What were the exact 3 remaining false positives for classifier_v2 on held-out Set R-v2?", "A1: connect.secure.wellsfargo.com (external_form_action), auth.fandom.com (external_form_action), and login.microsoftonline.com (missing from brand allowlist)."),
                    ("Q2: How many of the 72 Set R-v2 pages came from curated seed URLs vs. rule-generated candidates?", "A2: 62/72 came from the 598 curated seed login URLs and 10/72 came from the 667 rule-generated candidates (over-representing well-known login endpoints)."),
                    ("Q3: Why must the external_form_action SSO rule fix be tested in a brand-new future study?", "A3: Because we have already seen Set R-v2! Fixing external_form_action and re-evaluating on Set R-v2 would contaminate the held-out set; it requires its own fresh pre-registered held-out set."),
                ]},
            ],
        },
    ]
