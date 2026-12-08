"""
CloakTrace-AI Learning Book — Part 1 (Chapters 5–8):
Technical Building Blocks, Machine Learning & Rules, RDAP & Domain Age, and Statistics From Zero.
"""

from __future__ import annotations
from typing import Any, Dict, List


def get_part1b() -> List[Dict[str, Any]]:
    return [
        # =====================================================================
        # CHAPTER 5
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 5,
            "title": "Technical Building Blocks: HTTP, DOM, MV3, SHA-256, and Ed25519",
            "subtitle": "Seven core engineering tools explained with zero jargon and everyday analogies—everything you need to understand how CloakTrace-AI works under the hood.",
            "blocks": [
                {"type": "heading2", "text": "5.1 HTTP (Hypertext Transfer Protocol — Üstmetin Aktarım Protokolü)"},
                {"type": "p", "text": "Every time you type a website address into Chrome, your computer sends a polite letter called an HTTP request (HTTP isteği) to a remote server, and the server replies with an HTTP response (HTTP yanıtı). Think of ordering food at a counter: your request says 'GET /login please' along with small header stickers (üstbilgiler) like User-Agent (who you are) and Referer (which door you walked through). The server replies with a status code (durum kodu)—such as 200 OK (here is your page), 403 Forbidden (go away, blocked), 404 Not Found (nothing here), or 429 Too Many Requests (slow down)—plus the HTML body of the webpage."},
                {"type": "p", "text": "In CloakTrace-AI, HTTP matters for two reasons: (1) cloaking servers inspect HTTP request headers (User-Agent, Referer, Sec-Fetch-*) to decide whether to show the phishing form or a harmless decoy; and (2) our passive real-world studies politely respect HTTP status codes and robots.txt (bot izin dosyası) rules so we never hammer live websites."},

                {"type": "heading2", "text": "5.2 DOM (Document Object Model — Belge Nesne Modeli)"},
                {"type": "p", "text": "When your browser receives raw HTML text from a server, it does not just leave it as plain text. It parses the HTML and runs any JavaScript scripts to build a live, in-memory tree of every button, heading, image, and password input box on screen. That live tree is the DOM (Belge Nesne Modeli)."},
                {"type": "p", "text": "Everyday analogy: raw HTML is like an IKEA flat-pack instruction booklet, while the DOM is the fully assembled bookshelf standing in your room. Under js_cloak, the initial instruction booklet looks completely empty—only after JavaScript finishes assembling the furniture in Chrome does the <input type='password'> box appear in the DOM! That is why CloakTrace-AI waits 250 ms after load (browser_agent/content.js, line 112) and reads the live rendered DOM rather than just raw HTTP bytes."},

                {"type": "heading2", "text": "5.3 Browser Extension and Manifest V3 (Tarayıcı Eklentisi — Manifest Sürüm 3)"},
                {"type": "p", "text": "A browser extension (tarayıcı eklentisi) is a small, sandboxed program installed inside Chrome (like an ad blocker or password manager). Manifest V3 (MV3) is Google Chrome's modern extension standard. It separates extension code into two cooperating helpers:"},
                {"type": "bullets", "items": [
                    "Content Script (İçerik Betiği — browser_agent/content.js): Runs inside the webpage tab itself, so it can inspect the live DOM (page title, text, password fields, form actions) after JavaScript finishes.",
                    "Service Worker (Arka Plan Hizmet Çalışanı — browser_agent/background.js): Runs in the background with privileged browser APIs, such as chrome.tabs.captureVisibleTab() to take an authentic PNG screenshot of what the user actually sees and fetch() to send the bundle to our local analysis engine.",
                ]},

                {"type": "heading2", "text": "5.4 Localhost Server (Yerel Sunucu — 127.0.0.1)"},
                {"type": "p", "text": "Throughout our reports, you will see the address 127.0.0.1. That special IP address is called localhost (yerel ana makine): it always means 'this exact same computer—never leave over the internet.' In CloakTrace-AI, the MV3 extension sends captured DOMs and screenshots to a local Python collector running on 127.0.0.1, AND in E3 v3.2 our two isolated CloakingLabServer test servers also run strictly on 127.0.0.1 (research/results/e3_v3/E3_V3_REPORT.md). Running locally ensures private pages never leak to third-party clouds and guarantees our cloaking tests never touch the public internet."},

                {"type": "heading2", "text": "5.5 Cryptographic Hashing — SHA-256 (Kriptografik Özetleme)"},
                {"type": "p", "text": "A cryptographic hash function (kriptografik özet fonksiyonu) such as SHA-256 takes ANY file—whether a 5-byte text note or a 41.78 MB ZIP archive—and scrambles it into a unique 64-character hexadecimal fingerprint (parmak izi). For example, the SHA-256 of our frozen E3 benign v2 ZIP is 5f51288497d0874e17b6ee32f32e7db4dfe75fef5c9025eddf3c255d2deeb21d (REPRODUCTION.md)."},
                {"type": "p", "text": "Think of SHA-256 as a magical wax seal on a document: if anyone changes even ONE SINGLE LETTER—or adds one space—inside a 1,500-file archive, the SHA-256 fingerprint changes completely and unpredictably! We use SHA-256 in three places: (1) locking our pre-registration documents (PREREGISTRATION.sha256) before data collection; (2) recording checksums (sağlama toplamı) for every single file in environment.json; and (3) hashing every HTML, DOM, and screenshot file inside each sealed forensic evidence case."},

                {"type": "heading2", "text": "5.6 Digital Signatures — Ed25519 (Sayısal İmza)"},
                {"type": "p", "text": "SHA-256 alone has one catch: if a hacker edits both the HTML file AND replaces the SHA-256 hash in the manifest file, how would you catch them? That is where a digital signature (sayısal imza) using Ed25519 (RFC 8032) comes in."},
                {"type": "p", "text": "Ed25519 creates a matched pair of mathematical keys:"},
                {"type": "bullets", "items": [
                    "Private Key (Gizli Anahtar): Kept secret inside the collector—like your personal wax signet ring. Only the private key can create a valid signature over a case manifest. The locker signs with a local collector key that is never shipped; the review bundles' sample cases were sealed with a throwaway key whose private half was discarded; verification uses only the externally pinned public key.",
                    "Public Key (Açık Anahtar — pinned_collector_public.pem): Safe to share with everyone—like a reference photograph of the genuine wax seal. Anyone can use the externally pinned public key to mathematically verify that the signature matches the manifest and that not a single byte was altered.",
                ]},

                {"type": "heading2", "text": "5.7 What 'Externally Pinned Public Key' Means (Harici Sabitlenmiş Açık Anahtar)"},
                {"type": "p", "text": "Here is a subtle security trap that our project explicitly caught and tested! Suppose an attacker wants to forge a sealed evidence case. They edit dom_snapshot.html, generate their OWN brand-new Ed25519 key pair, sign the tampered manifest with their own fake private key, and stick their own fake public key right inside the case folder! If a naive verifier blindly trusts whatever public key is sitting inside the folder, the attacker wins!"},
                {"type": "p", "text": "That is why CloakTrace-AI enforces verify_case(case_dir, trusted_public_key_pem=..., strict=True) (antigravity_forensic_guard/src/forensics/evidence_locker.py). An externally pinned public key (harici sabitlenmiş açık anahtar) means the verifier brings its OWN trusted copy of pinned_collector_public.pem from outside the case folder. If the case was re-signed with an attacker's key, strict=True immediately rejects it! We even ship automated security regression tests in tests/test_research_suite.py proving that self-signed key substitution and single-byte tampering are rejected."},

                {"type": "callout_key", "title": "Key Idea — Hash Locks the Bytes, Signature Locks the Hash, Pinning Locks the Signer", "text": "SHA-256 detects any byte change inside an HTML/DOM/PNG artifact; Ed25519 prevents an attacker from recomputing the manifest hashes; and externally pinning pinned_collector_public.pem (strict=True) prevents an attacker from swapping in their own signing key."},

                {"type": "callout_mistake", "title": "Common Mistake — Confusing Encryption With Hashing or Signing", "text": "SHA-256 and Ed25519 do NOT hide or encrypt the webpage content! Anyone can still read the HTML and view the screenshot inside a sealed evidence bundle. Hashing and digital signatures guarantee integrity (bütünlük — nothing was altered) and authenticity (doğruluk — the real collector sealed it), NOT secrecy."},

                {"type": "check_yourself", "items": [
                    ("Q1: What is the difference between raw HTML returned by HTTP and the live DOM inside Chrome?", "A1: Raw HTML is the initial static text downloaded from the server; the DOM (Belge Nesne Modeli) is the live in-memory page tree after Chrome parses HTML and executes JavaScript (such as injecting hidden js_cloak password forms)."),
                    ("Q2: How does CloakTrace-AI manage the Ed25519 private signing key in production versus the frozen review bundles?", "A2: The locker signs with a local collector key that is never shipped; the review bundles' sample cases were sealed with a throwaway key whose private half was discarded; verification uses only the externally pinned public key (verified: 0 private key files across all 4 frozen ZIPs)."),
                    ("Q3: What attack does verify_case(..., trusted_public_key_pem=..., strict=True) stop?", "A3: Self-signed key substitution—where an attacker tampers with the evidence, signs it with their own new key pair, and puts their own public key inside the case directory."),
                ]},
            ],
        },

        # =====================================================================
        # CHAPTER 6
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 6,
            "title": "Machine Learning, Hand-Written Rules, and Evaluation Metrics",
            "subtitle": "How CloakTrace-AI scores webpages using Random Forests, TF-IDF + Logistic Regression, and forensic rules—plus how to read TP, FP, Precision, Recall, FPR, and ROC-AUC.",
            "blocks": [
                {"type": "heading2", "text": "6.1 Two Ways to Make Decisions: Learned Models vs. Hand-Written Rules"},
                {"type": "p", "text": "Think of a doctor diagnosing a patient. Sometimes the doctor uses statistical patterns learned from thousands of past patients (machine learning — makine öğrenmesi). Other times the doctor uses a crisp textbook checklist rule ('if body temperature > 40°C, sound the alarm immediately' — hand-written rule / elle yazılmış kural). CloakTrace-AI's hybrid engine (ai_engine/) uses BOTH:"},
                {"type": "bullets", "items": [
                    "1. URL Lexical Random Forest (antigravity_url_model.pkl, 3,170,497 bytes, 30 features): Extracts 30 numerical clues purely from the web address string—such as URL length, number of dots, number of hyphens, digit ratio, character entropy (karakter entropisi / rastgelelik), presence of IP addresses, and suspicious tokens (ai_engine/feature_extractor.py). A Random Forest (Rastgele Orman) trains hundreds of simple yes/no decision trees on labeled training URLs and takes a majority vote to output a phishing probability between 0 and 1.",
                    "2. Page-Text TF-IDF + Logistic Regression (antigravity_text_model.pkl, 447,348 bytes): Reads the visible words on the webpage. TF-IDF (Terim Sıklığı–Ters Belge Sıklığı) converts text into numbers by giving higher weight to rare, distinctive words ('unauthorized', 'verify') and lower weight to common filler words ('the', 'and'). Logistic Regression (Lojistik Regresyon) multiplies each word weight by a learned coefficient and outputs a probability between 0 and 1.",
                    "3. Hand-Written Forensic DOM/URL Rules (research/run_experiments_e1_to_e5.py & isolated v2 copy research/e3_benign_v2/classifier_v2/rules_v2.py): Explicit if-then checks written by engineers: (a) brand-title mismatch (page claims to be PayPal/Microsoft/Ziraat on a non-official domain), (b) domain-similarity brand spoofing (brand name inside an unofficial URL), (c) coercive urgency keywords ('suspended', 'acil', 'immediately'), (d) free-hosting platforms (pages.dev, vercel.app, onrender.com), and (e) external credential form action (a password form submitting to a different registrable domain).",
                ]},

                {"type": "heading2", "text": "6.2 The Confusion Matrix: Four Possible Outcomes"},
                {"type": "p", "text": "Whenever a binary classifier looks at a webpage and guesses either Safe (0) or Phishing (1), only four things can happen. Together they form the Confusion Matrix (Karışıklık Matrisi):"},
                {"type": "bullets", "items": [
                    "True Positive — TP (Doğru Pozitif): The page really IS phishing, and the classifier correctly yells 'Phishing!' (Good!)",
                    "True Negative — TN (Doğru Negatif): The page really IS safe/legitimate, and the classifier calmly says 'Safe.' (Good!)",
                    "False Positive — FP (Yanlış Pozitif / Yanlış Alarm): The page is actually a SAFE legitimate website (like Wise, Hilton, or DeepL), but the classifier wrongly yells 'Phishing!' Too many FPs make users uninstall security extensions.",
                    "False Negative — FN (Yanlış Negatif / Kaçırılan Saldırı): The page really IS phishing, but the classifier wrongly says 'Safe!' FNs mean victims get hacked.",
                ]},
                {"type": "figure", "path": "book/figures/fig_edu_ml_confusion.png", "caption": "Figure 6.1: Worked Confusion Matrix example using real numbers from E2 v3.1 Model C (N = 520 test domains: TN = 223, FP = 37, FN = 37, TP = 223; research/results/e2_v3_1/metrics.json)."},

                {"type": "heading2", "text": "6.3 Five Metrics You Must Know Cold for Your Defense"},
                {"type": "table", "headers": ["Metric (Turkish)", "Formula", "Plain-English Meaning", "Real Project Example"], "rows": [
                    ["Accuracy (Doğruluk)", "(TP + TN) / Total", "Overall % of guesses that were right.", "E2 v3.1 Model C: (223+223)/520 = 85.77% [e2_v3_1/metrics.json]"],
                    ["Recall / TPR (Duyarlılık)", "TP / (TP + FN)", "Out of all REAL phishing pages, what % did we catch?", "E2 PhishTank URL layer (v2): 345/650 = 53.08% [e3_benign_v2/metrics.json]"],
                    ["Precision (Kesinlik)", "TP / (TP + FP)", "When we scream 'Phishing!', what % of alarms are actually phishing?", "E2 v3.1 Model B: 195/(195+25) = 88.64% [e2_v3_1/metrics.json]"],
                    ["FPR (Yanlış Pozitif Oranı)", "FP / (FP + TN)", "Out of all REAL safe login pages, what % did we wrongly alarm on?", "Held-out Set R-v2: v1 11/72 (15.28%) -> v2 3/72 (4.17%) [e3_benign_v2/metrics.json]"],
                    ["ROC-AUC (ROC Eğrisi Altındaki Alan)", "Area under TPR vs. FPR curve (0.5 to 1.0)", "Ranking quality across ALL thresholds: 0.5 = coin flip, 1.0 = perfect separation.", "E2 v3.1 Model A (0.8860) -> Model C (0.9352) [e2_v3_1/metrics.json]"],
                ]},

                {"type": "callout_key", "title": "Key Idea — Always Pair Recall and FPR Together!", "text": "A broken detector that blocks EVERY website on earth gets 100% Recall—and 100% FPR! A broken detector that allows EVERY website gets 0% FPR—and 0% Recall! That is why our E3 benign v2 study ran a Phishing Safety Check (Part 3) right alongside our benign-login FPR measurement: cutting false alarms only counts if you honestly check what happened to phishing recall."},

                {"type": "callout_mistake", "title": "Common Mistake — Blaming the ML Models for Set R1 False Positives", "text": "In our real-world Set R1 audit (research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md), ALL 15 out of 15 real-world false positives came from hand-written DOM/URL rules—NOT from the learned URL or text ML models alone! That is why we did ZERO model retraining in E3 benign v2 and fixed only 4 hand-written rules."},

                {"type": "check_yourself", "items": [
                    ("Q1: What is the difference between a False Positive (FP) and a False Negative (FN)?", "A1: An FP is a false alarm on a legitimate website (e.g., flagging auth.deepl.com as phishing); an FN is missing a real phishing attack (e.g., letting a PhishTank URL pass as safe)."),
                    ("Q2: Why did E3 benign v2 NOT retrain antigravity_url_model.pkl or antigravity_text_model.pkl?", "A2: Because the Set R1 root-cause audit proved that 15/15 real-world FPs came from hand-written DOM/URL rules, and fixing only those 4 rules in an isolated copy allowed a clean causal test."),
                    ("Q3: If a model has ROC-AUC = 0.9352 (E2 v3.1 Model C), what does that mean in plain English?", "A3: If you pick one random phishing domain and one random legitimate domain, Model C assigns a higher phishing probability score to the phishing domain 93.52% of the time."),
                ]},
            ],
        },

        # =====================================================================
        # CHAPTER 7
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 7,
            "title": "RDAP and Domain Age: Who Owns a Domain and When Age Lies",
            "subtitle": "Understanding domain registries, WHOIS vs. RDAP, age_at_seen, why newly registered domains look suspicious, and the misleading-age trap.",
            "blocks": [
                {"type": "heading2", "text": "7.1 Everyday Analogy: Checking a Business License Date"},
                {"type": "p", "text": "Suppose two jewelers offer to sell you a gold watch online. Store A has held its official city business license since 1998 (over 25 years old). Store B registered its business license three days ago at 2:00 AM. You might naturally trust Store A more—yet brand-new honest startups ALSO open every single day, and scammers sometimes buy or break into a 10-year-old shop! That exact intuition is what domain age (alan adı yaşı) measures on the internet."},

                {"type": "heading2", "text": "7.2 Registry, Registrar, WHOIS, and RDAP"},
                {"type": "bullets", "items": [
                    "Registry (Kayıt Kurumu): The master organization that manages an entire Top-Level Domain (üst düzey alan adı — TLD) such as .com (Verisign), .org, or .edu.tr.",
                    "Registrar (Alan Adı Kayıt Şirketi): The retail shop (like Namecheap, GoDaddy, or Cloudflare Registrar) where individuals buy a domain name.",
                    "WHOIS vs. RDAP (Kayıt Verisi Erişim Protokolü — RFC 7480 & RFC 9083): For decades, people checked when a domain was registered using an old plain-text protocol called WHOIS, where every registry formatted dates differently. RDAP is the modern official IETF replacement: it speaks standard HTTPS + structured JSON, discovered via an official IANA bootstrap table (ai_engine/rdap_bootstrap.json).",
                ]},

                {"type": "heading2", "text": "7.3 Why 'age_at_seen' Beats 'age_at_query'"},
                {"type": "p", "text": "Suppose a phishing site was reported to PhishTank on October 5, 2026, two days after it was registered on October 3, 2026. If you run your RDAP query two months later on December 6, 2026, the naive 'age at query time' (sorgu anındaki yaş) says 64 days old—even though when the victim actually visited the link on October 5, it was only 2 days old!"},
                {"type": "p", "text": "In our improved E2 v3.1 study (research/results/e2_v3_1/E2_V3_1_REPORT.md), we fixed that distortion by computing age_at_seen (ilk görülme anındaki yaş) = (feed_timestamp_utc - registration_date_utc) / 86400, plus a guard marking any negative post-feed re-registration (> 2 days after feed sighting) as missing. In E2 v3.1, the median age_at_seen of real phishing domains was just 4.01 days in train and 3.26 days in test, compared to 2,119 days in train and 2,708 days in test for legitimate domains!"},

                {"type": "heading2", "text": "7.4 When RDAP Is Missing—and When Domain Age Lies"},
                {"type": "p", "text": "Real-world RDAP is messy! Across the 1,300 domains in E2 v3.1 (research/results/e2_v3_1/E2_V3_1_REPORT.md, Section 3), live queries succeeded on 1,157 domains (89.0%), while 143 had no observed date: 106 unsupported_tld (country TLDs without IANA RDAP), 23 rate_limited (registry throttling despite 304 polite backoff retries across 157 domains), 12 not_registered (already deleted/taken down), and 2 missing_registration_date. We never threw those rows away in our primary evaluation—we kept an explicit binary feature rdap_age_missing=1 so there is zero survivorship bias (hayatta kalma yanlılığı)."},
                {"type": "p", "text": "Even when RDAP succeeds, domain age can point in the WRONG direction in two adversarial subgroups tested in E2 v3.1:"},
                {"type": "bullets", "items": [
                    "1. Newly Launched Legitimate Sites (<= 365 days old, e.g., Show HN startups): A brand-new honest startup looks 'young' just like a phishing site! Adding RDAP age in E2 v3.1 increased false alarms on newly launched legitimate sites (n = 94) from 13.8% (Model A) to 20.2% (Model C) and 23.4% (Model D).",
                    "2. Old Compromised Phishing Domains (> 3 years old): Attackers sometimes hack an old WordPress bakery website and upload a fake bank page. In E2 v3.1, adding RDAP age dropped recall on old phishing domains (> 3 yr) from 36.4% (4/11) to 18.2% (2/11)—though with only n = 11 test cases, the confidence interval is very wide ([5.1%, 47.7%]).",
                ]},

                {"type": "callout_key", "title": "Key Idea — Domain Age Is a Powerful Signal, Not a Silver Bullet", "text": "PhishTank phishing domains have a median age_at_seen of only 3–4 days (E2 v3.1), so RDAP age genuinely boosts URL-lexical accuracy (+4.81 pp, Holm p = 0.0291). However, it directly penalizes newly launched legitimate websites (+6.4 pp FPR on <= 1-year legitimate domains)."},

                {"type": "callout_mistake", "title": "Common Mistake — Dropping Missing-RDAP Rows Without Checking", "text": "If you simply delete all domains where RDAP fails, you create survivorship bias (many dead phishing domains return not_registered). In E2 v3.1 we report BOTH: the primary regime keeping all 520 test rows with rdap_age_missing=1 (Holm p = 0.0291) AND the complete-case sensitivity analysis on the 461 RDAP-observed rows (raw p = 0.092, Holm p = 0.370)."},

                {"type": "check_yourself", "items": [
                    ("Q1: Why is RDAP better than legacy WHOIS for automated security research?", "A1: RDAP (RFC 7480 / RFC 9083) uses standard HTTPS and structured JSON discovered via an official IANA bootstrap table instead of inconsistent free-form plain-text WHOIS output."),
                    ("Q2: What is the difference between age_at_seen and age_at_query?", "A2: age_at_seen measures how old the domain was at the exact feed timestamp when it was first spotted, avoiding artificial aging caused by querying weeks or months later."),
                    ("Q3: Name the two subgroups where domain age can mislead a phishing classifier.", "A3: Newly registered legitimate sites (<= 365 days old, where FPR rose 13.8% -> 20.2% in E2 v3.1) and old compromised domains (> 3 years old, where phishing recall dropped 4/11 -> 2/11 in E2 v3.1)."),
                ]},
            ],
        },

        # =====================================================================
        # CHAPTER 8
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 8,
            "title": "Statistics From Zero: Worked Examples You Can Explain on a Whiteboard",
            "subtitle": "Wilson 95% confidence intervals, exact McNemar tests, p-values, Holm correction, shuffle controls, temporal splits, pre-registration—and why 0/12 does NOT mean zero errors.",
            "blocks": [
                {"type": "heading2", "text": "8.1 Why 0 Out of 12 Does NOT Mean 'Zero Errors': The Wilson 95% Confidence Interval"},
                {"type": "p", "text": "Suppose you flip a mystery coin 12 times and get 0 tails (0/12 = 0%). Does that prove tails are impossible? Of course not! Even an unfair coin with a 20% chance of tails will still land heads 12 times in a row about 7% of the time!"},
                {"type": "p", "text": "A 95% confidence interval (95% güven aralığı) tells you the honest range of true error rates compatible with your observed sample. For proportions like false-positive rates—especially when counts are small or near 0%—statisticians use the Wilson score interval (Wilson güven aralığı, Wilson 1927) rather than the naive normal approximation (which absurdly gives [0%, 0%] for 0/12!)."},
                {"type": "p", "text": "Worked example from our own project: In E3 v3.2, we tested 12 benign login pages and got 0 false positives (0/12 = 0.0%). Plugging k = 0, n = 12, z = 1.96 into Wilson's formula gives an upper bound of z^2 / (n + z^2) = 3.8416 / (12 + 3.8416) = 24.25%! That means 0/12 is completely consistent with a true false-positive rate as high as 24.3%! And sure enough, when we actually tested 155 real-world logins in Set R1, the real FPR turned out to be 9.68% (15/155)—sitting right inside that [0.0%, 24.3%] interval!"},
                {"type": "figure", "path": "book/figures/fig_edu_wilson_0of12.png", "caption": "Figure 8.1: How sample size shrinks uncertainty across our three benign-login evaluations (data directly from research/results/e3_v3/metrics.json, e3_benign_addendum/metrics.json, and e3_benign_v2/metrics.json)."},

                {"type": "heading2", "text": "8.2 Exact Two-Sided Paired McNemar Test & p-Values (Worked Example!)"},
                {"type": "p", "text": "Whenever two classifiers—say v1 and v2—are tested on the EXACT SAME 72 webpages, their predictions are paired (eşleştirilmiş). Suppose both v1 and v2 agree on 64 pages (both right on 61, both wrong on 3). Those 64 pages tell us nothing about which version is better! Only the discordant pairs (uyumsuz çiftler)—the pages where one version got it RIGHT and the other got it WRONG—matter."},
                {"type": "p", "text": "In our headline held-out Set R-v2 result (research/results/e3_benign_v2/metrics.json):"},
                {"type": "bullets", "items": [
                    "v2 right & v1 wrong (fixed FPs): b = 8 pages.",
                    "v1 right & v2 wrong (regressions): c = 0 pages.",
                    "Total discordant pairs: n = b + c = 8.",
                    "Now ask the p-value (p-değeri) question: 'If v1 and v2 were actually equally good (pure 50/50 coin flips on each discordant page), how likely would it be to see an 8-to-0 split in EITHER direction (8-0 or 0-8)?'",
                    "Exact math you can do on a whiteboard: Probability of 8 heads in a row = (1/2)^8 = 1/256. Because the test is two-sided (çift yönlü — counting both 8-0 and 0-8), p = 2 x (1/256) = 2/256 = 1/128 = 0.0078125 (reported as p = 0.007812)!",
                ]},
                {"type": "p", "text": "Since p = 0.0078 is well below the standard 0.05 threshold, it is very unlikely that fixing 8 out of 8 discordant pages with 0 regressions happened by dumb luck. Notice also a crucial engineering lesson we learned in E3 v3.1: when discordant counts are huge (like 50-0 in E3 v3.2), naive floating-point printing sometimes rounds tiny p-values to '0.0'. A p-value is NEVER mathematically zero! So we always print scientific notation (e.g., p = 1.78e-15)."},

                {"type": "heading2", "text": "8.3 Holm–Bonferroni Correction (Çoklu Test Düzeltmesi)"},
                {"type": "p", "text": "If you test 20 completely useless coins, by pure chance one of them will look 'significant at p < 0.05'! When you run multiple hypothesis tests on the same test set—as we did in E2 v3.1 with m = 4 paired McNemar comparisons (C vs A, D vs B, D vs A, D vs C)—you must penalize p-values to control the family-wise error rate. Holm–Bonferroni (Holm 1979) sorts your m p-values from smallest to largest, multiplies the smallest by m (here x4), the second by m-1 (x3), and so on (enforcing monotonicity). In E2 v3.1, C vs A had raw p = 0.007276; multiplying by 4 gives Holm p = 0.029102—still below 0.05! Meanwhile D vs C had raw p = 0.035698; after Holm correction it became 0.107094 (NOT significant)."},

                {"type": "heading2", "text": "8.4 Shuffle Control, Temporal Split, Held-Out Set, and Pre-Registration"},
                {"type": "table", "headers": ["Concept (Turkish)", "Plain-English Analogy", "How CloakTrace-AI Used It"], "rows": [
                    ["Shuffle Control (Karıştırma Kontrolü)", "Scrambling the labels on spice jars to check whether the real spice—or just stirring the pot—improved the soup.", "In E2 v3.1, shuffling RDAP ages 20 times dropped Model C from 85.77% to 81.92% +/- 0.76% (-3.85 pp; shrinking the +4.81 pp gain over Model A to ~+1 pp, seed-42 McNemar p = 0.0127), confirming most of the gain comes from real age [e2_v3_1/E2_V3_1_REPORT.md]."],
                    ["Temporal Split (Zamansal Bölünme)", "Training a weather forecaster only on October–mid-November data and testing only on late-November–December data (never peeking into the future!).", "In E2 v3.1, cutoff 2026-11-18 split 780 earlier domains (train) from 520 later domains (test) with 0 domain or SLD-family overlap [e2_v3_1/E2_V3_1_REPORT.md]."],
                    ["Held-Out Set (Ayrılmış Test Kümesi)", "Keeping a sealed final exam in a locked envelope until AFTER you finish studying the practice questions.", "In E3 benign v2, rules were tuned ONLY on dev Set R1 (155) + Set L (300), then evaluated ONCE on unseen held-out Set R-v2 (N = 72, 0 overlap with 896 prior domains) [e3_benign_v2/E3_BENIGN_V2_REPORT.md]."],
                    ["Pre-Registration (Ön Kayıt)", "Writing down your exact experiment rules, hypotheses, and candidate list, hashing them with SHA-256, and pushing to GitHub BEFORE visiting any test website.", "E2 v3.1 (internal SHA-256), E3 v3.3-benign (GitHub commit b99f1c...), and E3 benign v2 (GitHub commit 108442... locking all 1,265 candidates in candidates_locked.json)."],
                ]},

                {"type": "callout_key", "title": "Key Idea — Pre-Registration + Held-Out Testing Stops Self-Deception", "text": "Anyone can make a rule look 99% accurate on the exact 155 pages they already stared at (our dev set dropped from 15/155 to 1/155!). Pre-registering a locked candidate list on GitHub BEFORE capture and testing once on unseen pages (11/72 -> 3/72, p = 0.0078) proves your fixes genuinely generalize."},

                {"type": "callout_mistake", "title": "Common Mistake — Saying 'p = 0.734 Proves RDAP Adds Zero Value Over Domain Similarity'", "text": "Never say a high p-value 'proves zero effect'! As E2_V3_1_REPORT.md (Section 8) explains carefully, p = 0.734 (D vs. B) means 'no statistically distinguishable gain was detected at this sample size and discordant-pair count (minimum detectable effect 3.85 pp at alpha=0.05).'"},

                {"type": "check_yourself", "items": [
                    ("Q1: Explain on a whiteboard how p = 0.007812 is calculated for held-out Set R-v2 (8 fixed, 0 regressions).", "A1: There are n = 8 discordant pairs (8-0). Under the null hypothesis of equal performance (50/50 coin flip), the exact two-sided McNemar probability is 2 x (1/2)^8 = 2/256 = 1/128 = 0.0078125."),
                    ("Q2: Why did E2 v3.1 use Holm–Bonferroni correction?", "A2: Because we performed m = 4 McNemar comparisons on the same 520-domain test set; Holm correction adjusts raw p-values (e.g., C vs A raw 0.007276 -> Holm 0.029102; D vs C raw 0.035698 -> Holm 0.107094) to control false discoveries."),
                    ("Q3: Why did 0/12 benign-login FPs in E3 v3.2 NOT prove a 0% real-world FPR?", "A3: Because 0/12 has a 95% Wilson CI of [0.0%, 24.25%]—consistent with up to ~24% real-world FPs (and our real Set R1 audit later found 9.68%)."),
                ]},
            ],
        },
    ]
