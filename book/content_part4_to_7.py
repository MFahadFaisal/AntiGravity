"""
CloakTrace-AI Learning Book — Part 4 (Research Journey & What Went Wrong),
Part 5 (Limitations & Honest Claims), Part 6 (Defense Guide: 2-min & 5-min Pitches + 40 Q&As),
and Part 7 (Reference: EN+TR Glossary, Master Number Registry, Repo File Map, Verification Commands).
"""

from __future__ import annotations
from typing import Any, Dict, List


def get_part4_to_7() -> List[Dict[str, Any]]:
    return [
        # =====================================================================
        # PART 4 — CHAPTER 14: THE RESEARCH JOURNEY & WHAT WENT WRONG
        # =====================================================================
        {
            "part_banner": "PART 4 — THE RESEARCH JOURNEY AND WHAT WENT WRONG",
            "chapter_num": 14,
            "title": "Nine Real Mistakes We Caught and Fixed (Why Honest Science Works This Way)",
            "subtitle": "This is the most educational chapter in the book. Professors love students who can explain not just their final tables, but every methodological trap they caught and fixed along the way.",
            "blocks": [
                {"type": "heading2", "text": "14.1 Why Talking About Mistakes Makes Your Defense Stronger"},
                {"type": "p", "text": "Students often worry that admitting early mistakes will hurt their grade. In computer security research, the exact opposite is true! Real empirical science is messy. When you walk your professor through the nine concrete problems we discovered during internal audits and show the exact fixes or disclosures we made, you prove that you actually understand scientific rigor rather than blindly reading numbers off a slide."},

                {"type": "heading2", "text": "14.2 Mistake 1 — The 0/12 Benign-Login Underestimate (E3 v3.2 -> E3 v3.3-benign)"},
                {"type": "p", "text": "What went wrong: In E3 v3.2, our local lab included only 12 benign login observations and produced 0/12 false positives (0.0%). At first glance, '0% false positives' sounded amazing—until we computed the 95% Wilson confidence interval: [0.0%, 24.25%] (research/results/e3_v3/E3_V3_REPORT.md)!"},
                {"type": "p", "text": "Why it mattered & how we fixed it: A 12-page synthetic lab cannot expose real-world quirks like multilingual login text, third-party OAuth buttons, or partial domain substrings. So we left E3 v3.2 frozen and ran a separate, pre-registered 155-site real-world audit (E3 v3.3-benign), which uncovered the real 9.68% (15/155) baseline FPR and led directly to our 4 rule fixes."},

                {"type": "heading2", "text": "14.3 Mistake 2 — Classifier Models Missing From Early Review Archives (E3 v3.1 -> E3 v3.2)"},
                {"type": "p", "text": "What went wrong: Early review archives bundled summary JSON metrics without bundling the actual serialized production models (antigravity_url_model.pkl and antigravity_text_model.pkl), meaning an external auditor could not re-run evaluate_page_decision() offline from the ZIP alone."},
                {"type": "p", "text": "Why it mattered & how we fixed it: In E3 v3.2 (and in E3 v3.3-benign and E3 benign v2), we audited both .pkl models for zero private keys, emails, or local paths and bundled them inside the ZIPs so anyone can re-score all saved HTML files offline (0/455 diffs in E3 v3.3-benign; 0/72 diffs for both v1 and v2 in E3 benign v2)."},

                {"type": "heading2", "text": "14.4 Mistake 3 — Printing 'p = 0.0' on Tiny Exact McNemar Values"},
                {"type": "p", "text": "What went wrong: In earlier reports (still visible in the older frozen E3_V3_HEADLESS_REPORT.md line 15), Python's default float formatting printed 'p = 0.0' whenever an exact binomial p-value was tiny (such as 2 x (1/2)^50 = 1.78e-15)."},
                {"type": "p", "text": "Why it mattered & how we fixed it: A mathematical p-value is NEVER literally zero—printing 'p = 0.0' signals careless statistical software! We patched mcnemar_exact_p() in research/run_experiments_e1_to_e5.py and mcnemar_exact_two_sided() in research/e3_benign_v2/run_heldout_v2.py to compute log-space underflow guards and format tiny values in scientific notation (e.g., p = 1.86e-09, p = 1.78e-15, p = 1.91e-06)."},

                {"type": "heading2", "text": "14.5 Mistake 4 — Ephemeral Temp Directories Making Sealed Cases Un-Reverifiable (E3 v3.2 -> v3.3 & v2)"},
                {"type": "p", "text": "What went wrong: In E3 v3.2, all 96 Chrome + 96 Crawler + 20 Ephemeral cases were sealed inside temporary OS folders (/var/folders/.../T/...) that vanished after the run, so only 3 sampled sealed cases could be independently verified from the static ZIP—and raw_results.json omitted raw HTML (making 0/192 direct marker re-scoring impossible)."},
                {"type": "p", "text": "Why it mattered & how we fixed it: First, we explicitly documented that exact limitation in E3_V3_REPORT.md (Sections 6, 7, 8). Second, in E3 v3.3-benign and E3 benign v2 we persisted 100% of raw HTML, DOM JSON, and PNG screenshots inside the ZIPs (455/455 in v1; 72/72 in v2) AND bundled 12 sampled Ed25519 sealed cases verified with strict=True against an externally pinned public key."},

                {"type": "heading2", "text": "14.6 Mistake 5 — Age-Distribution Shift & URL-Path Confounding in the E2 v3 Pilot (E2 v3 -> E2 v3.1)"},
                {"type": "p", "text": "What went wrong: Our first live-RDAP study (E2 v3, n = 500, research/results/e2_v3/E2_V3_REPORT.md) seemed to show 'RDAP age adds nothing' (C vs. A: 75.5% vs. 76.5%, p = 0.727). When audited closely, TWO huge confounders were hiding inside the data: (1) train phishing had median age 484 days (43% > 3 yr) while test phishing had median 38 days (82% < 1 yr)—so the age/label relationship flipped between train and test! (2) Tranco gave bare root URLs while PhishTank gave full deep paths, letting Model A cheat using path presence!"},
                {"type": "p", "text": "Why it mattered & how we fixed it: We kept E2 v3 transparently as an earlier pilot and built pre-registered E2 v3.1 (n = 1,300, 780/520 temporal split, root-domain normalized for both classes, age_at_seen, passed age-balance gate, Holm m = 4, 20-shuffle control). Once those confounders were removed, RDAP age DID improve Model C over Model A (+4.81 pp, Holm p = 0.0291)—while also revealing the real new-legit FPR cost (13.8% -> 20.2%)."},

                {"type": "heading2", "text": "14.7 Mistake 6 — Library & Pickle Version Drift (scikit-learn 1.9.0 vs. 1.9.1)"},
                {"type": "p", "text": "What went wrong: Running E2 v3.1 under scikit-learn 1.9.1 + numpy 2.5.4 instead of the recorded 1.9.0 + 2.4.6 shifted Model D accuracy slightly (83.46% -> 83.65%) and shifted D vs. C raw p from 0.036 to 0.052 (still non-significant after Holm). Also, antigravity_text_model.pkl was pickled under scikit-learn 1.9.1 while antigravity_url_model.pkl was pickled under 1.9.0, causing an InconsistentVersionWarning."},
                {"type": "p", "text": "Why it mattered & how we fixed it: We pinned exact versions (scikit-learn==1.9.0, numpy==2.4.6) in every environment.json AND created a single unified REPRODUCTION.md explaining both the E2 v3.1 version drift and the text-model warning (verified 0 prediction diffs across all 455 + 72 offline re-scored pages)."},

                {"type": "heading2", "text": "14.8 Mistake 7 — Interrupted First Capture Pass From Host Wi-Fi Dropout (E3 benign v2)"},
                {"type": "p", "text": "What went wrong: During Attempt 1 of E3 benign v2, host Wi-Fi dropped transiently at candidate SETR2-CAND-0214 after capturing 31 pages (v1 6/31, v2 1/31), causing 354 reachable locked candidates to abort instantly with net::ERR_INTERNET_DISCONNECTED."},
                {"type": "p", "text": "Why it mattered & how we fixed it: We logged the entire incident transparently in research/e3_benign_v2/DEVIATIONS.md—never hiding Attempt 1! We made ONLY two harness fixes (a _wait_for_internet() retry guard + forwarding robots.txt-allowed HTTP 403 URLs to headed Chrome) and re-ran cleanly over the EXACT same locked 1,265-domain pool with ZERO changes to candidates_locked.json or classifier_v2 rules."},

                {"type": "heading2", "text": "14.9 Mistakes 8 & 9 — Pool Exhaustion at N = 72 and Curated Seed Skew (62/72)"},
                {"type": "p", "text": "What went wrong: Our pre-registered target was >= 300 valid held-out pages, yet screening all 1,265 locked domains yielded only N = 72 valid passive <input type='password'> pages (1,193 excluded pre-scoring: 774 HTTP/nav errors including 228 timeouts, 184 404s, and 1 remaining network dropout; 238 no passive password input; 96 robots.txt; 49 bot walls; 36 phishing feeds). Moreover, 62 of the 72 included pages came from the 598 curated seed login URLs, while only 10 came from the 667 rule-generated (/login, /signin) candidates."},
                {"type": "p", "text": "Why it mattered & how we handled it: We obeyed our pre-registration lock strictly—adding ZERO post-hoc candidates! Even at N = 72, the paired drop (11/72 -> 3/72, 8 fixed, 0 regressions) reached exact McNemar p = 0.0078. And we openly report both the wide CI upper bound (11.6%) and the 62/72 curation skew in the paper and cover note."},

                {"type": "callout_key", "title": "Key Idea — Catching Your Own Confounders Is Real Computer Science", "text": "Every single one of these nine lessons made CloakTrace-AI sharper, more reproducible, and harder for any reviewer to attack—because we already found, fixed, or disclosed every weakness ourselves."},

                {"type": "callout_mistake", "title": "Common Mistake — Hiding the Wi-Fi Restart or Curated Skew During Defense", "text": "Never try to brush past Attempt 1 (DEVIATIONS.md) or the 62/72 curated seed skew! Bring them up calmly in your Limitations slide—professors respect transparency far more than polished hype."},

                {"type": "check_yourself", "items": [
                    ("Q1: What two confounders made the earlier E2 v3 pilot unreliable, and how did E2 v3.1 fix them?", "A1: (1) Severe train/test phishing age shift (484 d train vs. 38 d test) -> fixed with a tight temporal window and pre-registered age-balance gate; (2) Tranco root URLs vs. PhishTank full paths -> fixed by normalizing all URLs in both classes to root domains in the primary regime."),
                    ("Q2: Why is 'p = 0.0' wrong in a scientific table?", "A2: An exact binomial probability is strictly positive (> 0); rounding underflow to 0.0 hides the true magnitude (e.g., 1.78e-15)."),
                    ("Q3: Why did we NOT add extra Tranco domains after Set R-v2 exhausted at N = 72?", "A3: Because PREREGISTRATION.md locked candidates_locked.json (1,265 domains) before capture began; adding domains after peeking at results would violate pre-registration."),
                ]},
            ],
        },

        # =====================================================================
        # PART 5 — CHAPTER 15: LIMITATIONS & HONEST CLAIMS
        # =====================================================================
        {
            "part_banner": "PART 5 — LIMITATIONS AND HONEST CLAIMS",
            "chapter_num": 15,
            "title": "What You Can Safely Claim vs. What You Must Never Claim",
            "subtitle": "A plain-English map of every threat to validity across all four frozen bundles so you never overclaim in your presentation.",
            "blocks": [
                {"type": "heading2", "text": "15.1 The Claim Calibration Cheat Sheet"},
                {"type": "p", "text": "In academic defenses, almost all trouble comes from one mistake: claiming slightly MORE than your data actually supports. Memorize the exact left-vs-right pairs in Table 15.1—every statement on the left is 100% bulletproof and backed by frozen artifacts; every statement on the right will get you rightly challenged by a professor."},
                {"type": "table", "headers": ["SAFE, PROVEN CLAIM (Say This!)", "OVERCLAIM (Never Say This!)"], "rows": [
                    ["In our local cloaking lab (n=72 phishing), Desktop Chrome + MV3 achieved 100% payload capture vs. 72.2% for --headless=new (0/20 on UA/multi-cloak) and 30.6% for an HTTP crawler (p=1.78e-15).", "Our system detects 100% of real-world phishing websites."],
                    ["On single-use ephemeral URLs (n=20), capture-at-visit preserved 20/20 true payloads vs. 0/20 for post-hoc re-crawling (p=1.91e-06).", "Our 20-case ephemeral experiment proves general phishing classification superiority."],
                    ["In E2 v3.1 (N=520 root-domain test), RDAP age lifted URL-lexical accuracy from 81.0% to 85.8% (Holm p=0.029; shrinking to ~+1 pp when shuffled), while raising new-legit FPR from 13.8% to 20.2%.", "RDAP domain age always improves every phishing classifier with no downside, and the gain completely disappears when shuffled."],
                    ["On unseen held-out Set R-v2 (N=72), our 4 isolated rule fixes substantially reduced FPs from 11/72 (15.3%) to 3/72 (4.2%, CI [1.4%, 11.6%], p=0.0078, 0 regressions), though the exact rate remains imprecise.", "Our fixes achieved a low 0.65% real-world false-positive rate (citing the fitted dev Set R1 1/155!)."],
                    ["On 650 real PhishTank URLs (URL layer), recall moved from 53.7% to 53.1% (4 lost, 3 via buggy 'x.com' substrings); live passive n=8 is too small to judge; ~53–54% URL recall is an open limitation.", "Our rule fixes had zero impact on phishing detection ('0 lost detections')."],
                ]},

                {"type": "heading2", "text": "15.2 All Seven Threats to Validity Explained Simply"},
                {"type": "bullets", "items": [
                    "1. Weak Real-World Phishing Recall (~53–54% URL layer): Our shipped URL model catches only 349/650 (v1) / 345/650 (v2) real PhishTank URLs at the URL layer, and only 8/160 live E2 pages remained online (1/8 detected). Real-world phishing detection recall requires a dedicated future full-pipeline study.",
                    "2. Modest Held-Out Sample (N = 72) & Curation Skew (62/72): Pool exhaustion stopped capture at N = 72 (below the 300 target), leaving a wide CI upper bound (11.6%). Because 62/72 pages came from 598 curated seed login URLs and only 10/72 from 667 rule-generated candidates, well-known login portals are over-represented.",
                    "3. Interrupted First Pass (DEVIATIONS.md): Attempt 1 stopped at 31 pages (v1 6/31, v2 1/31) due to Wi-Fi loss, and those counts were seen before adding two harness-only fixes (network wait + forwarding robots.txt-allowed HTTP 403 URLs to Chrome, which can affect inclusion) without changing candidates or rules.",
                    "4. MV3 vs. CDP Capture Split & Sampled Sealed Cases: On Set R-v2, 36/72 DOMs came via MV3 and 36/72 via CDP fallback (54/155 MV3 on Set R1) due to background.js line 146; notably all 3 remaining held-out v2 FPs arrived via MV3 (3/36 vs. 0/36 CDP). Static ZIPs bundle 12/72 (v2), 12/455 (v1), and 3/96 (E3 v3.2) sealed cases, while 100% of Set R1/L/R-v2 raw HTMLs are bundled for offline re-scoring.",
                    "5. Unfixed External-SSO Form Rule: Flagged 40/40 synthetic SSO pages in Set L and 2/3 remaining held-out FPs (connect.secure.wellsfargo.com, auth.fandom.com). Fixing it requires a fresh pre-registered held-out set.",
                    "6. Dataset Bias & Local Lab Boundaries: E2 v3.1 legitimate sites (Hacker News + Tranco) are tech-skewed, phishing comes from one feed (PhishTank), and E2 v3.1 pre-registration is internal (no remote git timestamp). E3 v3.2 runs on 127.0.0.1 and omits residential-IP/ASN geo-fencing and CAPTCHA cloaking.",
                    "7. Library Sensitivity & Double-Blind Anonymity: Exact reproduction requires pinning scikit-learn==1.9.0 and numpy==2.4.6. For double-blind conferences, raw signed ZIPs must be withheld until acceptance because signed Ed25519 manifests embed the build hostname and E3 v3.2 README references the source repository URL.",
                ]},

                {"type": "callout_key", "title": "Key Idea — Honesty Turns Limitations Into Future Work", "text": "Notice how every limitation maps directly to one crisp next engineering step: (1) fix external_form_action SSO + microsoftonline.com on a fresh held-out set; (2) run a larger safe live full-pipeline phishing recall study."},

                {"type": "callout_mistake", "title": "Common Mistake — Attaching the Raw Frozen ZIPs to a Double-Blind Submission", "text": "Because the Ed25519 manifests inside all four frozen ZIPs record your computer's hostname and E3 v3.2 README.md includes your GitHub URL, editing them breaks the signatures! Keep raw ZIPs for post-acceptance / non-blind Artifact Evaluation (Appendix A of paper/main.tex)."},

                {"type": "check_yourself", "items": [
                    ("Q1: Why should you say 'substantially reduced, rate still imprecise' instead of 'low FPR' for Set R-v2?", "A1: Because 3/72 (4.17%) has a 95% Wilson CI of [1.43%, 11.55%]; an upper bound of 11.6% is still too wide to call 'low'."),
                    ("Q2: Which capture path produced all 3 remaining v2 FPs on held-out Set R-v2?", "A2: All 3 came via the MV3 extension path (3/36 MV3 vs. 0/36 CDP fallback)."),
                    ("Q3: Why can't you just delete the hostname from manifest.json inside the frozen ZIPs for double-blind review?", "A3: Because manifest.json is cryptographically signed with the review bundle's throwaway Ed25519 key whose private half was discarded—editing a single byte invalidates the signature!"),
                ]},
            ],
        },

        # =====================================================================
        # PART 6 — CHAPTER 16: HOW TO DEFEND THE PROJECT (PITCHES + 40 Q&AS)
        # =====================================================================
        {
            "part_banner": "PART 6 — HOW TO PRESENT AND DEFEND THIS PROJECT",
            "chapter_num": 16,
            "title": "Your 2-Minute Pitch, 5-Minute Pitch, and 40 Likely Professor Defense Questions",
            "subtitle": "Practice the two pitches out loud twice, then read through all 40 Q&As. Every single answer is short, honest, and backed by verified files.",
            "blocks": [
                {"type": "heading2", "text": "16.1 The 2-Minute Elevator Pitch (Memorize This Structure)"},
                {"type": "p", "text": "\"When a victim clicks a modern phishing link, two things break traditional security scanners: phishing kits use cloaking to hide their fake login forms from automated crawlers, and single-use ephemeral links self-destruct after Visit #1—so a post-hoc analyst re-crawling the link minutes later only captures a 404 page and loses takedown evidence.\""},
                {"type": "p", "text": "\"We built CloakTrace-AI, a Manifest V3 browser-side architecture that captures the post-JavaScript DOM and visible-tab screenshot inside the user's real desktop browser at Visit #1, analyzes it with a hybrid URL, text, and DOM-rule engine, and seals the evidence with an Ed25519 locker—the locker signs with a local collector key that is never shipped, the review bundles' sample cases were sealed with a throwaway key whose private half was discarded, and verification uses only the externally pinned public key.\""},
                {"type": "p", "text": "\"We evaluated the system across four frozen, independently audited studies. First, in our controlled cloaking lab (96 paired visits), headed Desktop Chrome + MV3 captured 100% of phishing payloads versus 30.6% for an HTTP crawler (p = 1.78e-15) and 72.2% for Chrome's --headless=new, which still leaks 'HeadlessChrome' in its default User-Agent and gets 0/20 on UA-cloaked and multi-cloaked pages. On ephemeral links, capture-at-visit preserved 20/20 payloads versus 0/20 for post-hoc re-crawling (p = 1.91e-06). Second, in a pre-registered 1,300-domain live-RDAP ablation, adding point-of-sighting domain age improved lexical accuracy from 81.0% to 85.8% (Holm p = 0.029), but raised false alarms on newly launched legitimate sites from 13.8% to 20.2%. Third, auditing 155 real public login pages revealed a 9.7% false-positive rate caused entirely by hand-written rules—superseding our 0/12 lab estimate. Finally, four isolated rule fixes evaluated once on a pre-registered held-out set of 72 real logins cut false positives from 15.3% to 4.2% (8 fixed, 0 regressions, p = 0.0078). We also report our open weaknesses candidly: shipped URL-layer recall on 650 PhishTank URLs is only ~53–54%, and external-SSO form actions remain an open false-positive source.\""},

                {"type": "heading2", "text": "16.2 The 5-Minute Structured Presentation Outline"},
                {"type": "table", "headers": ["Time", "Slide / Topic", "Key Numbers & Exact Message to Deliver"], "rows": [
                    ["0:00–0:45", "1. Problem & Threat Model", "Cloaking (6 types) + ephemeral burn = post-hoc crawlers sign valid Ed25519 bundles over 404 decoys!"],
                    ["0:45–1:30", "2. CloakTrace-AI Architecture (Fig. 9.1)", "MV3 extension (250 ms JS settle + captureVisibleTab) -> Local hybrid engine -> Ed25519 locker (local collector key never shipped; review sample cases sealed with discarded throwaway key; strict=True externally pinned public key)."],
                    ["1:30–2:30", "3. E3 v3.2 Lab Results (Fig. 10.1)", "100% vs. 72.2% (--headless=new UA leak: 0/20 UA/multi) vs. 30.6% crawler (p=1.78e-15); ephemeral 20/20 vs. 0/20 (p=1.91e-06); direct latency p50=398.6 ms."],
                    ["2:30–3:15", "4. E2 v3.1 Live-RDAP Ablation (Fig. 11.1)", "1,300 domains (780/520 temporal split, root-domain normalized): C vs A 85.8% vs 81.0% (Holm p=0.029; shrinks to ~+1 pp shuffled); D vs B p=0.734; new-legit FPR 13.8% -> 20.2%."],
                    ["3:15–4:15", "5. Benign-Login FPR & Held-Out Fixes (Fig. 13.1)", "0/12 lab (CI 0–24.3%) -> real Set R1 9.7% (15/155, all 15 from hand-written rules) -> 4 isolated fixes -> unseen pre-registered Set R-v2 (N=72): 15.3% -> 4.2% (CI 1.4–11.6%, p=0.0078, 0 regressions)."],
                    ["4:15–5:00", "6. Honest Limitations & Future Work", "URL-layer PhishTank recall ~53–54%; live E2 n=8 too small; external_form_action SSO (40/40 Set L, 2/3 Set R-v2) + microsoftonline.com; N=72 / 62 curated skew; all 4 bundles verified offline (68/68 pytest)."],
                ]},

                {"type": "heading2", "text": "16.3 Forty Likely Professor Defense Questions (With Short, Honest Answers)"},
                {"type": "p", "text": "Below are 40 realistic questions—from basic conceptual checks to the toughest critical questions an examiner can ask—grouped into 5 categories."},

                {"type": "heading3", "text": "Group A — Big Picture & Novelty (Questions 1–8)"},
                {"type": "bullets", "items": [
                    "Q1: What is genuinely new here? -> A: Four empirical/system contributions backed by frozen artifacts: (1) Visit-#1 MV3 forensic capture + externally pinned Ed25519 sealing beating post-hoc burn (20/20 vs. 0/20); (2) showing Chrome --headless=new still leaks HeadlessChrome by default (0/20 on UA/multi-cloak); (3) a pre-registered root-domain-normalized live-RDAP ablation quantifying the new-legit FPR trade-off; and (4) a pre-registered real-world benign-login FP audit + held-out rule-fix validation.",
                    "Q2: Why didn't you just train a deep-learning phishing classifier? -> A: Our core problem was forensic evidence loss under cloaking/ephemeral burn and auditing brittle real-world heuristic rules—not claiming SOTA phishing classification. Even the best ML model fails if a crawler only receives a 404 decoy.",
                    "Q3: How is CloakTrace-AI different from CrawlPhish or Phishpedia? -> A: CrawlPhish measures client-side cloaking via automated crawling and Phishpedia focuses on visual brand classification; CloakTrace-AI moves capture inside the user's real headed desktop browser at Visit #1 with Ed25519 custody sealing and adds pre-registered RDAP and real-world benign-login FP audits.",
                    "Q4: What is the single most important number in your whole project? -> A: Depending on the lens: for forensic capture, 20/20 vs. 0/20 ephemeral survival (p=1.91e-06) and 100% vs. 72.2% vs. 30.6% payload capture; for real-world usability, cutting held-out benign-login FPs from 11/72 (15.3%) to 3/72 (4.2%, p=0.0078) with zero regressions.",
                    "Q5: Could a user actually run this extension every day? -> A: Direct capture + 250 ms settle + screenshot + Ed25519 sealing takes p50 = 398.6 ms (p95 = 456.3 ms), which is practical for Visit-#1 sealing, though external-SSO FPs and ~54% URL recall must be improved before production deployment.",
                    "Q6: Why use Manifest V3 instead of Manifest V2? -> A: Manifest V3 is Google Chrome's mandatory modern extension standard (MV2 is deprecated); implementing capture on MV3 service workers proves compatibility with current desktop Chrome.",
                    "Q7: Why send data to a localhost (127.0.0.1) collector instead of a cloud API? -> A: Keeping DOMs and screenshots on localhost preserves user privacy during passive capture and eliminates third-party cloud leakage.",
                    "Q8: Why did you freeze four separate ZIP bundles instead of one big script? -> A: Freezing each completed study with SHA-256 checksums prevents accidental retroactive edits and lets any auditor verify each claim independently.",
                ]},

                {"type": "heading3", "text": "Group B — Cloaking, Headless Chrome & Forensics (Questions 9–16)"},
                {"type": "bullets", "items": [
                    "Q9: Is 100% capture meaningful in your own lab? -> A: By itself, 100% in an author-built lab does NOT prove real-world accuracy—and we say so openly. What IS meaningful is the controlled causal comparison on identical targets: the same 6 cloaking gates crushed an HTTP crawler to 30.6% and even --headless=new to 72.2%.",
                    "Q10: Why did --headless=new fail on ua_cloak and multi_cloak? -> A: Because Chrome's --headless=new still transmits 'HeadlessChrome' inside its default User-Agent header, which simple server-side UA checks immediately block (0/10 ua_cloak, 0/10 multi_cloak).",
                    "Q11: What if an attacker uses IP/ASN geo-fencing or CAPTCHA cloaking? -> A: Those are explicitly out of scope for our local 127.0.0.1 lab (E3_V3_REPORT.md Section 8), though running inside a real user's residential desktop browser naturally inherits the victim's genuine IP and interactive session.",
                    "Q12: Why did the crawler get 100% on ephemeral_cloak in Table II but 0% in the ephemeral sub-experiment? -> A: Table II measures fair Visit #1 on isolated servers (before any token is burned); the separate 20-case sub-experiment measures Visit #2 post-hoc re-crawling after Visit #1 burns the single-use URL (20/20 vs. 0/20, p=1.91e-06).",
                    "Q13: Why did you need both SHA-256 and Ed25519? -> A: SHA-256 detects file tampering, Ed25519 prevents an attacker from rewriting the SHA-256 hashes in manifest.json, and external public-key pinning (strict=True) stops an attacker from replacing the signing key with their own.",
                    "Q14: Why are only 3 sealed cases verifiable in the E3 v3.2 ZIP? -> A: The 96 live-run case directories were created in temporary OS folders; only 3 representative sealed cases were copied into the E3 v3.2 ZIP. We fixed that in later studies by persisting all raw HTMLs (455 in v1; 72 in v2) and bundling 12 sampled sealed cases.",
                    "Q15: How do you know your classifier didn't cheat by reading a hidden lab marker in E3 v3.2? -> A: We ran marker-invariance audits stripping data-lab-artifact='phishing_payload' across 3/3 bundled sealed HTMLs, 84/84 unique scenario templates, and 2/2 pytest raw-HTML pairs with the real production .pkl models: 0 prediction or score changes.",
                    "Q16: Why did background.js short-circuit some live websites before POSTing to your collector? -> A: Line 146 of unmodified browser_agent/background.js runs an offline 32-feature client model on non-localhost URLs and returns early if url_score >= 88. Rather than modifying production code, we tracked mv3_extension vs. cdp_fallback transparently (54/155 on Set R1; 36/72 on Set R-v2).",
                ]},

                {"type": "heading3", "text": "Group C — RDAP Domain Age & Statistics (Questions 17–24)"},
                {"type": "bullets", "items": [
                    "Q17: Why did E2 v3 say 'RDAP adds nothing' while E2 v3.1 found a significant gain for Model C? -> A: E2 v3 (n=500) had severe train/test phishing age shift (484 d train vs. 38 d test) and unnormalized URL paths; fixing both in pre-registered E2 v3.1 (n=1,300) revealed the genuine +4.81 pp gain (Holm p=0.0291).",
                    "Q18: Why did Model D (all features) NOT beat Model B (Holm p=0.734)? -> A: With 780 training rows, adding RDAP age on top of domain similarity increased new-legit FPs (10.6% -> 23.4%) without enough discordant wins (41 vs. 37) to distinguish from zero (MDE = 3.85 pp).",
                    "Q19: What did the 20-shuffle control actually prove? -> A: Shuffling RDAP ages dropped Model C from 85.77% to 81.92% +/- 0.76% (-3.85 pp, seed-42 p=0.0127), shrinking the +4.81 pp gain over Model A (80.96%) to about +1 pp—confirming most (not 100%) of the gain comes from real domain age.",
                    "Q20: Why did RDAP hurt newly launched legitimate websites? -> A: Because 76.9–78.8% of Show HN legitimate domains are <= 1 year old, looking superficially like PhishTank domains (median 3–4 days); Model C's FPR on <= 365 d legitimate sites rose from 13.8% to 20.2% while established > 365 d specificity improved from 87.6% to 93.4%.",
                    "Q21: What happened to missing RDAP lookups (143/1,300)? -> A: 106 unsupported ccTLDs, 23 rate-limited, 12 not registered, 2 missing dates. We kept them as an explicit state (rdap_age_missing=1) in our primary regime to avoid survivorship bias, and also reported complete-case sensitivity (n=461, raw p=0.092, Holm p=0.370).",
                    "Q22: Why use Wilson intervals instead of standard +/- 1.96*SE? -> A: Standard normal intervals break near 0% (giving [0%, 0%] for 0/12!); Wilson intervals give accurate coverage on small samples (correctly showing [0.0%, 24.25%] for 0/12).",
                    "Q23: Why use McNemar's test instead of a chi-square or t-test? -> A: Because both classifiers are evaluated on the exact same domains/pages (paired binary outcomes); McNemar's exact binomial test focuses strictly on the discordant pairs.",
                    "Q24: Why does E2 v3.1 require pinning scikit-learn==1.9.0 and numpy==2.4.6? -> A: Under 1.9.1/2.5.4, small numerical differences across library versions shift Model D accuracy slightly (83.46% -> 83.65%) and D vs. C raw p shifts 0.036 -> 0.052 (still non-significant after Holm either way). Pinning guarantees exact bit-for-bit reproduction.",
                ]},

                {"type": "heading3", "text": "Group D — Benign-Login FPR & Rule Fixes (Questions 25–32)"},
                {"type": "bullets", "items": [
                    "Q25: Why only 72 pages in held-out Set R-v2 when you targeted 300? -> A: We locked 1,265 unseen Tranco domains on GitHub before capture and strictly forbade adding post-hoc candidates. 1,193 were excluded pre-scoring (774 HTTP/nav errors, 238 no passive password field, 96 robots.txt, 49 bot walls, 36 phishing feeds), exhausting the pool at N = 72—still enough for exact McNemar p = 0.0078 (8 fixed, 0 regressions).",
                    "Q26: Isn't Set R-v2 skewed toward well-known sites? -> A: Yes—we report openly that 62/72 included pages came from the 598 curated seed login URLs and only 10/72 from the 667 rule-generated candidates, so well-known login portals are over-represented.",
                    "Q27: Why did Set R-v2 have higher v1 FPR (15.3%) than Set R1 (9.7%)? -> A: Natural sampling variation on different unseen domains (their 95% CIs [8.8%, 25.3%] and [6.0%, 15.4%] overlap widely) plus slightly higher share of SSO/OAuth login pages.",
                    "Q28: Why didn't you fix the external_form_action SSO rule in v2? -> A: Because Set R1 had zero external_form_action FPs (only synthetic Set L did), and safely distinguishing legitimate SSO providers from credential-stealing forms is a separate design problem that needs its own fresh pre-registered held-out set.",
                    "Q29: Why did login.microsoftonline.com still fire as an FP in v2? -> A: A Spanish university login redirected to Microsoft's official Entra ID host login.microsoftonline.com, which was missing from BRAND_OFFICIAL_DOMAINS for 'microsoft'—an honest bug discovered on held-out and NOT patched retroactively.",
                    "Q30: Why did all 3 remaining held-out v2 FPs come from the MV3 path (3/36 vs. 0/36 CDP)? -> A: Those 3 pages (wellsfargo, fandom, microsoftonline) had offline edge scores < 88 so MV3 delivered them directly, and all 3 triggered either external_form_action or the microsoftonline allowlist gap. We note this 3/36 vs. 0/36 split openly in Section VIII.",
                    "Q31: Why didn't you retrain the ML models to fix Set R1 FPs? -> A: Because our Set R1 audit proved 15/15 real-world FPs came from hand-written DOM/URL rules, not the ML models alone; isolating just those 4 rule fixes gave a clean causal test.",
                    "Q32: What happened to Set L (synthetic) under v2? -> A: Unchanged at 57/300 (50/240 test), because all Set L FPs came from external_form_action (40) and Spanish text_model (14)—neither of which was touched in v2.",
                ]},

                {"type": "heading3", "text": "Group E — Hard / Critical Examiner Questions (Questions 33–40)"},
                {"type": "bullets", "items": [
                    "Q33: Why is your real-world phishing recall only ~53–54%? Doesn't that invalidate the project? -> A: No—because our claims are strictly calibrated! The 53.7% -> 53.1% figure is URL-layer recall on 650 PhishTank URLs (without full rendered DOMs), which we present candidly as a major open weakness. What CloakTrace-AI proves is Visit-#1 forensic evidence capture under cloaking/ephemeral burn, RDAP age trade-offs, and held-out rule-FP reduction.",
                    "Q34: You lost a real bank spoof (portel-stpmex.com) with Fix 2—isn't that a regression? -> A: Yes, it is 1 of 4 lost URL-layer detections out of 650, and we highlight it explicitly! The old rule only caught portel-stpmex.com by accident because the characters 'x.com' appeared at the end of 'stpmex.com'. Real bank spoofs should be caught by proper domain/DOM features, not a broken substring bug that also flags idefix.com and proxmox.com.",
                    "Q35: Can you claim '0 lost detections' on live real phishing pages? -> A: No! Only 8 of 160 E2 phishing URLs were still reachable (1/8 detected by both v1 and v2). That sample is far too small to support any '0 lost' claim.",
                    "Q36: Didn't restarting Set R-v2 after seeing 31 pages from Attempt 1 break pre-registration? -> A: We documented Attempt 1 (v1 6/31, v2 1/31, stopped by Wi-Fi loss at CAND-0214) openly in DEVIATIONS.md. Crucially, zero candidates were added or reordered and zero classifier rules were changed—only two harness fixes (network wait + forwarding robots.txt-allowed HTTP 403 URLs to Chrome).",
                    "Q37: Why did you forward HTTP 403 pre-screen URLs to Chrome in Attempt 2? -> A: Plain Python requests often receives HTTP 403 from TLS/UA fingerprinting even when robots.txt allows the URL and real Chrome loads it cleanly. Chrome's own http_status >= 400 and bot-wall/CAPTCHA checks still excluded genuine bot walls honestly—though we note this harness change can affect inclusion.",
                    "Q38: What ethics safeguards did you follow when visiting 1,864 live websites across Set R1 and Set R-v2? -> A: Strictly passive page loads only, zero credential submission, zero form interaction, robots.txt parsed and respected via urllib.robotparser, polite throttling, and zero personal data or private keys stored.",
                    "Q39: Are your frozen ZIP bundles safe to attach to a double-blind conference submission? -> A: No! Signed Ed25519 manifests embed the build hostname and E3 v3.2 README.md references the GitHub repository URL. Editing them would break signatures, so Appendix A states they are withheld during double-blind review and released post-acceptance / for Artifact Evaluation.",
                    "Q40: If you had two more months, what are the exact next two experiments you would run? -> A: First, fix external_form_action (legitimate SSO allowlisting / IdP verification) plus microsoftonline.com and test once on a fresh pre-registered held-out benign-login set; second, run a safe full-pipeline live phishing capture study to measure and improve real-world full-DOM phishing recall.",
                ]},

                {"type": "callout_key", "title": "Key Idea — Calm, Short, Honest Answers Win Every Defense", "text": "When a professor hits you with a tough question ('Why only 72 pages?' or 'Why is recall 54%?'), agree with the fact first ('Yes, N=72 is below our 300 target because we refused to break our pre-registration lock...'), cite the exact file, and state the bounded conclusion calmly."},

                {"type": "callout_mistake", "title": "Common Mistake — Getting Defensive About Weaknesses", "text": "Never argue with a professor who points out a real limitation like 53–54% URL recall or 62/72 curated skew. You ALREADY put those exact caveats in Section VIII of paper/main.tex—smile and point straight to them!"},

                {"type": "check_yourself", "items": [
                    ("Q1: Practice answering in 20 seconds: 'Why is your real-world phishing recall only ~54%?'", "A1: That 53.7% -> 53.1% figure is our shipped URL-layer model on 650 PhishTank URLs without full rendered DOMs. We report it candidly as an open limitation; CloakTrace-AI's verified contributions are Visit-#1 forensic capture under cloaking/ephemeral burn, RDAP age trade-offs, and held-out FP-rule reduction."),
                    ("Q2: Practice answering in 20 seconds: 'Why only 72 held-out pages?'", "A2: We locked 1,265 unseen Tranco domains on GitHub before capture and strictly obeyed our stopping rule by adding zero candidates after capture began. 1,193 were excluded pre-scoring, leaving N = 72—still yielding exact McNemar p = 0.0078 (11 -> 3, 0 regressions)."),
                    ("Q3: Practice answering in 20 seconds: 'Is 100% capture meaningful in your own lab?'", "A3: Not as a real-world detection rate—only as a controlled causal comparison showing that the exact same 6 cloaking gates drop an HTTP crawler to 30.6% and --headless=new to 72.2% (0/20 on UA/multi-cloak) while headed Desktop Chrome + MV3 captures 100%."),
                ]},
            ],
        },

        # =====================================================================
        # PART 7 — CHAPTER 17: REFERENCE APPENDIX
        # =====================================================================
        {
            "part_banner": "PART 7 — COMPLETE REFERENCE APPENDIX",
            "chapter_num": 17,
            "title": "Glossary (EN + TR), Master Number Registry, Repository Map & Verification Commands",
            "subtitle": "Your quick-lookup handbook for every term, every verified number with its source file, every folder in the repository, and the exact commands from REPRODUCTION.md.",
            "blocks": [
                {"type": "heading2", "text": "17.1 Complete Bilingual Glossary (English + Turkish)"},
                {"type": "table", "headers": ["English Term", "Turkish Equivalent", "Plain-English Meaning"], "rows": [
                    ["Phishing", "Oltalama / Kimlik avı", "Fake webpage mimicking a trusted brand to steal passwords or card details."],
                    ["Phishing kit", "Oltalama kiti", "Ready-made archive of HTML/JS/PHP scripts attackers deploy to launch fake logins quickly."],
                    ["Cloaking", "Gizleme / Kılık değiştirme", "Serving harmless decoy pages to scanners while showing the phishing form only to real victims."],
                    ["Ephemeral URL", "Tek kullanımlık / Geçici bağlantı", "A link whose token self-destructs after Visit #1, returning 404 on Visit #2."],
                    ["Benign decoy", "Zararsız yem sayfa", "A harmless placeholder or 404 page shown to bots instead of the phishing payload."],
                    ["HTTP crawler", "HTTP tarayıcı bot", "Automated script fetching raw HTTP HTML without running JavaScript or real browser headers."],
                    ["Headless browser", "Başsız tarayıcı", "Real browser engine (--headless=new) running without a visible window; leaks 'HeadlessChrome' UA by default."],
                    ["User-Agent (UA)", "Kullanıcı aracısı", "HTTP header identifying the client browser or script making a web request."],
                    ["Referer header", "Yönlendiren başlığı", "HTTP header telling a server which previous webpage linked to the current page."],
                    ["Fetch Metadata", "Tarayıcı getirme üstbilgileri", "Browser-native security headers (Sec-Fetch-Mode/Dest/Site) checked by header_cloak."],
                    ["DOM", "Belge Nesne Modeli", "Live in-memory tree of HTML elements after the browser executes JavaScript."],
                    ["Manifest V3 (MV3)", "Chrome Eklenti Sürüm 3", "Chrome's modern extension architecture separating content scripts from service workers."],
                    ["Localhost (127.0.0.1)", "Yerel ana makine", "Loopback IP address pointing strictly to the local computer, never crossing the internet."],
                    ["SHA-256", "SHA-256 özetleme", "Cryptographic hash turning any file into a unique 64-hex-character tamper fingerprint."],
                    ["Ed25519", "Ed25519 sayısal imza", "Modern elliptic-curve signature (RFC 8032): the locker signs with a local collector key that is never shipped; review bundles' sample cases were sealed with a throwaway key whose private half was discarded."],
                    ["Pinned public key", "Harici sabitlenmiş açık anahtar", "Externally supplied trusted public key used exclusively for strict=True verification to block key-swap forgery."],
                    ["RDAP", "Kayıt Verisi Erişim Protokolü", "Modern HTTPS/JSON replacement for WHOIS (RFC 7480 / RFC 9083) returning domain registration dates."],
                    ["age_at_seen", "İlk görülme anındaki yaş", "Domain age computed at the exact feed sighting timestamp rather than query time."],
                    ["Random Forest", "Rastgele Orman", "Ensemble ML model averaging votes across many decision trees (used on 30 URL features)."],
                    ["TF-IDF + Logistic Regression", "TF-IDF + Lojistik Regresyon", "Text weighting + linear probability classifier used on visible webpage text."],
                    ["True Positive (TP)", "Doğru Pozitif", "A real phishing page correctly flagged as phishing."],
                    ["False Positive (FP)", "Yanlış Pozitif / Yanlış Alarm", "A safe legitimate page wrongly flagged as phishing."],
                    ["False Negative (FN)", "Yanlış Negatif / Kaçırılan Saldırı", "A real phishing page wrongly marked safe."],
                    ["Precision", "Kesinlik", "TP / (TP + FP): share of alarms that are genuinely phishing."],
                    ["Recall (TPR)", "Duyarlılık", "TP / (TP + FN): share of all real phishing pages caught."],
                    ["FPR", "Yanlış Pozitif Oranı", "FP / (FP + TN): share of safe pages wrongly alarmed on."],
                    ["ROC-AUC", "ROC Eğrisi Altındaki Alan", "Threshold-independent ranking quality from 0.5 (random) to 1.0 (perfect)."],
                    ["Wilson 95% CI", "Wilson %95 Güven Aralığı", "Statistically sound confidence interval for proportions, accurate even at 0/12."],
                    ["McNemar exact test", "Eşleştirilmiş McNemar testi", "Exact two-sided binomial test comparing two classifiers on the exact same items."],
                    ["Holm–Bonferroni", "Holm çoklu test düzeltmesi", "Step-down p-value adjustment controlling false discoveries across multiple tests."],
                    ["Shuffle control", "Karıştırma kontrolü", "Randomly permuting a feature (20x) to verify whether real values—not dimensionality—drive accuracy."],
                    ["Temporal split", "Zamansal bölünme", "Splitting train (earlier dates) and test (later dates) to prevent future data leakage."],
                    ["Held-out set", "Ayrılmış test kümesi", "Unseen evaluation data touched only ONCE after all rules/models are frozen."],
                    ["Pre-registration", "Ön kayıt", "Hashing and committing study design and candidate lists BEFORE collecting data."],
                    ["robots.txt", "Bot izin dosyası", "Site-owner policy file declaring which URL paths automated clients may or may not fetch."],
                ]},

                {"type": "heading2", "text": "17.2 Master Number Registry (Verified Programmatically Against Frozen Files)"},
                {"type": "p", "text": "Every single headline number used in this book is listed below with its exact frozen source file. Our automated script book/verify_book_consistency.py verifies every row programmatically."},
                {"type": "table", "headers": ["Study", "Metric / Quantity", "Exact Value", "Frozen Source File"], "rows": [
                    ["E3 v3.2", "Bundle files / size / SHA-256 prefix", "61 files / 0.96 MB / ba942291976d35c6...86ff6fef", "cloaktrace_ai_e3_v3.2_review_bundle.zip"],
                    ["E3 v3.2", "Paired obs (benign / benign_login / phish)", "96 (24 / 12 / 72)", "research/results/e3_v3/E3_V3_REPORT.md"],
                    ["E3 v3.2", "Payload capture: Desktop / Headless / Crawler", "100.0% / 72.22% / 30.56%", "research/results/e3_v3/metrics.json & metrics_headless.json"],
                    ["E3 v3.2", "Accuracy: Desktop / Headless / Crawler", "100.0% / 87.50% / 68.75%", "research/results/e3_v3/metrics.json & metrics_headless.json"],
                    ["E3 v3.2", "McNemar Desktop vs Crawler (Detect / Fidelity)", "p = 1.86e-09 (30) / p = 1.78e-15 (50)", "research/results/e3_v3/metrics.json"],
                    ["E3 v3.2", "Headless ua_cloak & multi_cloak capture", "0/10 (0.0%) & 0/10 (0.0%)", "research/results/e3_v3/metrics_headless.json"],
                    ["E3 v3.2", "Ephemeral Visit #1 vs Visit #2 (n=20)", "20/20 (100%) vs 0/20 (0%), p = 1.91e-06", "research/results/e3_v3/E3_V3_REPORT.md"],
                    ["E3 v3.2", "Direct Chrome latency p50 / p95 (n=76)", "398.6 ms / 456.3 ms (crawler p50 = 6.1 ms)", "research/results/e3_v3/E3_V3_REPORT.md"],
                    ["E3 v3.2", "Benign-login FPR (n=12)", "0/12 = 0.0% [0.0%, 24.25%]", "research/results/e3_v3/metrics.json"],
                    ["E2 v3.1", "Bundle files / size / SHA-256 prefix", "1,317 files / 2.53 MB / b7dc3ba53d65f833...dcea1b32", "research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip"],
                    ["E2 v3.1", "Total / Train / Test domains (cutoff)", "1,300 / 780 / 520 (2026-11-18)", "research/results/e2_v3_1/E2_V3_1_REPORT.md"],
                    ["E2 v3.1", "Live RDAP observed / missing", "1,157 observed / 143 missing (304 retries)", "research/results/e2_v3_1/E2_V3_1_REPORT.md"],
                    ["E2 v3.1", "Model A / B / C / D Accuracy", "80.96% / 82.69% / 85.77% / 83.46%", "research/results/e2_v3_1/metrics.json"],
                    ["E2 v3.1", "C vs A & D vs B Holm McNemar", "C vs A: p = 0.029102 / D vs B: p = 0.734342", "research/results/e2_v3_1/metrics.json"],
                    ["E2 v3.1", "Model C 20-shuffle Acc / Recall", "81.92% +/- 0.76% / 76.27% (seed-42 p=0.0127)", "research/results/e2_v3_1/metrics.json"],
                    ["E2 v3.1", "New legit <=365d FPR (n=94): A -> C -> D", "13.83% -> 20.21% -> 23.40%", "research/results/e2_v3_1/metrics.json"],
                    ["E2 v3.1", "Old phish >3yr Recall (n=11): A -> C", "36.36% (4/11) -> 18.18% (2/11)", "research/results/e2_v3_1/metrics.json"],
                    ["E3 v3.3-b", "Bundle files / size / SHA-256 prefix", "1,506 files / 41.78 MB / 15536a6a0b7739b4...5a6f7d9", "research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip"],
                    ["E3 v3.3-b", "Set R1 Chrome FPR / Crawler FPR", "15/155 = 9.68% [5.95, 15.35] / 40/155 = 25.81%", "research/results/e3_benign_addendum/metrics.json"],
                    ["E3 v3.3-b", "Set L Test FPR (all 240 / excl. 40 SSO)", "50/240 = 20.83% / 10/200 = 5.00%", "research/results/e3_benign_addendum/metrics.json"],
                    ["E3 ben v2", "Bundle files / size / SHA-256 prefix", "363 files / 16.54 MB / 5f51288497d0874e...2deeb21d", "research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip"],
                    ["E3 ben v2", "Locked pool / included / excluded", "1,265 / 72 / 1,193 (0 overlap w/ 896 prior)", "research/results/e3_benign_v2/metrics.json"],
                    ["E3 ben v2", "Held-out Set R-v2 v1 -> v2 FPR", "11/72 = 15.28% [8.75, 25.32] -> 3/72 = 4.17% [1.43, 11.55]", "research/results/e3_benign_v2/metrics.json"],
                    ["E3 ben v2", "Held-out McNemar (v1 vs v2)", "8 fixed, 0 regressions, exact p = 0.007812", "research/results/e3_benign_v2/metrics.json"],
                    ["E3 ben v2", "Set R-v2 MV3 / CDP DOM split & v2 FPs", "36 MV3 (3 v2 FPs) / 36 CDP (0 v2 FPs)", "research/results/e3_benign_v2/metrics.json"],
                    ["E3 ben v2", "Phishing safety: E3 lab / E2 URL / E2 live", "84/84 -> 84/84 | 53.69% -> 53.08% (4 lost) | 1/8 -> 1/8", "research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md"],
                    ["Repo", "Pinned versions & full pytest count", "scikit-learn==1.9.0, numpy==2.4.6 | 68 passed, 0 skipped", "REPRODUCTION.md"],
                ]},

                {"type": "heading2", "text": "17.3 Repository File Map"},
                {"type": "table", "headers": ["Path", "Purpose"], "rows": [
                    ["browser_agent/", "Unmodified Chrome MV3 extension (manifest.json, content.js, background.js, popup.js)."],
                    ["ai_engine/", "Shipped URL RF model (antigravity_url_model.pkl), Text TF-IDF LR model (antigravity_text_model.pkl), feature_extractor.py, domain_intel.py, rdap_bootstrap.json."],
                    ["antigravity_forensic_guard/", "Ed25519 ForensicEvidenceLocker & verify_case(..., strict=True) in src/forensics/evidence_locker.py."],
                    ["research/cloaking_lab.py & e3_v3/", "Controlled 6-mechanism cloaking lab server, Chrome MV3 harness, and E3 v3.2 analysis/freeze scripts."],
                    ["research/e2_v3_1/ & results/e2_v3_1/", "Pre-registered E2 v3.1 live-RDAP code, PREREGISTRATION.md, 1,300 persisted RDAP JSONs, and frozen ZIP."],
                    ["research/e3_benign_addendum/ & results/e3_benign_addendum/", "Pre-registered E3 v3.3-benign Set L + Set R1 code, 455 persisted HTML/DOM/PNG captures, and frozen ZIP."],
                    ["research/e3_benign_v2/ & results/e3_benign_v2/", "Pre-registered E3 benign v2 isolated classifier_v2/rules_v2.py, candidates_locked.json, DEVIATIONS.md, 72 held-out captures, and frozen ZIP."],
                    ["paper/", "IEEE conference LaTeX manuscript (main.tex, references.bib, generate_figures.py, REVIEWER_COVER_NOTES.md, cloaktrace_ai_ieee_overleaf.zip)."],
                    ["book/", "This complete Learning Book (CloakTrace_AI_Learning_Book.docx & .pdf, figures, and verify_book_consistency.py)."],
                    ["REPRODUCTION.md", "Single canonical pinned environment & offline verification guide across all 4 frozen bundles."],
                ]},

                {"type": "heading2", "text": "17.4 Exact Offline Verification Commands (From REPRODUCTION.md)"},
                {"type": "p", "text": "Install the exact pinned environment before running any offline verification or reproduction script:"},
                {"type": "code", "text": "python3 -m pip install \"scikit-learn==1.9.0\" \"numpy==2.4.6\" \"pandas==3.0.5\" cryptography joblib requests certifi pillow websockets pytest"},
                {"type": "p", "text": "Run the full 68-test repository + all research suites from the repository root:"},
                {"type": "code", "text": "python3 -m pytest -q tests/ research/e2_v3/test_e2_v3.py research/e2_v3_1/test_e2_v3_1.py research/e3_benign_addendum/test_benign_addendum.py research/e3_benign_v2/test_benign_v2.py"},
                {"type": "p", "text": "Run standalone offline verification inside an extracted copy of each frozen bundle (see REPRODUCTION.md for the all-in-one checksum checker):"},
                {"type": "code", "text": "E3 v3.2:        python3 -m pytest -v tests/test_research_suite.py && python3 research/e3_v3/marker_ablation_rerun.py\nE2 v3.1:        python3 research/e2_v3_1/run_e2_v3_1.py --offline && python3 -m pytest -v research/e2_v3_1/test_e2_v3_1.py\nE3 v3.3-benign: python3 research/e3_benign_addendum/rescore_offline.py && python3 -m pytest -v research/e3_benign_addendum/test_benign_addendum.py\nE3 benign v2:   python3 research/e3_benign_v2/rescore_offline_v2.py && python3 -m pytest -v research/e3_benign_v2/test_benign_v2.py"},

                {"type": "callout_key", "title": "Final Encouragement — You Now Know Every Single Piece of CloakTrace-AI!", "text": "You do not need to memorize formulas by heart—understand the story (Visit #1 capture, HeadlessChrome UA leak, RDAP new-legit trade-off, 4 rule fixes on unseen Set R-v2, and honest ~54% URL recall), keep Chapter 16's 40 Q&As handy, and you will defend CloakTrace-AI like a seasoned security researcher."},
            ],
        },
    ]
