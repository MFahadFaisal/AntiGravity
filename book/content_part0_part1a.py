"""
CloakTrace-AI Learning Book — Part 0 & Part 1 (Chapters 1–4).
All numbers come strictly from frozen source files on disk, cited inline.
"""

from __future__ import annotations
from typing import Any, Dict, List


def get_part0_and_part1a() -> List[Dict[str, Any]]:
    return [
        # =====================================================================
        # PART 0
        # =====================================================================
        {
            "part_banner": "PART 0 — HOW TO READ THIS BOOK",
            "chapter_num": 0,
            "title": "Start Here: The 30-Minute Overview",
            "subtitle": "Read this chapter first. It gives you the entire CloakTrace-AI project on one page, a reading roadmap, and the 5 facts that will save you in any professor defense.",
            "blocks": [
                {"type": "heading2", "text": "0.1 Who This Book Is For"},
                {"type": "p", "text": "Imagine walking into your professor's office next week to present a cybersecurity research project called CloakTrace-AI. On your laptop sit four frozen ZIP archives, thousands of JSON files, statistical tests with names like McNemar and Wilson, cryptographic signatures called Ed25519, and a double-column IEEE conference paper. If all of those words feel intimidating right now, breathe easy: this book was written specifically for you."},
                {"type": "p", "text": "You do not need prior experience in phishing (oltalama / kimlik avı), browser extensions (tarayıcı eklentileri), cryptography (kriptografi / şifreleme bilimi), machine learning (makine öğrenmesi), or statistics (istatistik). Every single technical term is explained the very first time it appears using everyday analogies, short paragraphs, and its Turkish equivalent in brackets."},
                {"type": "p", "text": "Most importantly, this book is 100% honest. Every single number in these pages comes directly from the frozen files in this repository, with the exact source file name cited right beside it. Whenever our project has a weakness—such as ~53–54% real-world URL-layer phishing recall (research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md) or a modest held-out sample size of N = 72 (research/results/e3_benign_v2/metrics.json)—we say so out loud and teach you how to explain it with calm confidence to a professor."},

                {"type": "heading2", "text": "0.2 How to Use This Book (Three Study Schedules)"},
                {"type": "table", "headers": ["If You Have...", "What to Read", "What You Will Be Able to Do"], "rows": [
                    ["30 minutes tonight", "Part 0 (this chapter) + Part 6 (2-min & 5-min pitches)", "Explain the whole project clearly, state the 4 headline numbers honestly, and avoid every overclaim."],
                    ["1 full weekend", "Parts 0, 1, 2, 3, and 6", "Understand every concept from scratch (HTTP, DOM, MV3, Ed25519, RDAP, Wilson CI, McNemar) and answer all 40 defense questions."],
                    ["1 full week before defense", "All Parts 0 through 7 + run the commands in Part 7", "Defend every design choice, explain every mistake we fixed along the way (Part 4), and live-verify any frozen ZIP in front of your professor."],
                ]},

                {"type": "heading2", "text": "0.3 The Entire Project in One Page"},
                {"type": "p", "text": "Suppose a bank customer receives a fake SMS linking to a phishing (oltalama / kimlik avı) page that steals passwords. Today's defenders usually rely on automated backend scanners called crawlers (tarayıcı botlar) to visit reported links later and collect proof for a takedown (kapatma / erişim engelleme) request. That approach breaks in two big ways: first, modern phishing kits use cloaking (gizleme / kılık değiştirme) to show a harmless fake page to scanners while showing the real password trap only to real users; second, single-use ephemeral (tek kullanımlık / geçici) links self-destruct after Visit #1, leaving only a 404 Not Found error when an analyst checks five minutes later."},
                {"type": "p", "text": "CloakTrace-AI solves the evidence-capture problem by moving capture inside the user's real desktop browser using a Manifest V3 (Chrome eklenti sürüm 3) extension (tarayıcı eklentisi). At Visit #1—the exact moment the victim sees the page—CloakTrace-AI captures the rendered HTML, the DOM (Belge Nesne Modeli), and a screenshot, evaluates the page with a hybrid engine (URL machine-learning model + text model + hand-written forensic rules), and seals all files into a tamper-evident (kurcalamaya dayanıklı) Ed25519 digital signature (sayısal imza) locker."},
                {"type": "p", "text": "Rather than stopping at building software, we ran four frozen, independently audited empirical studies (deneysel çalışma) to test both what works and where our system fails:"},
                {"type": "bullets", "items": [
                    "Study 1 — E3 v3.2 (research/results/e3_v3/E3_V3_REPORT.md): In our controlled local cloaking lab (96 paired visits across 6 cloaking types), headed Desktop Chrome + MV3 captured 100.0% (72/72) of phishing payloads, while a real HTTP crawler captured only 30.6% (22/72, McNemar p = 1.78e-15) and Chrome's --headless=new mode captured 72.2% because it leaks 'HeadlessChrome' in its default User-Agent (0/20 on UA-cloaked and multi-cloaked pages). On single-use ephemeral links (n = 20), capture-at-visit saved 20/20 payloads versus 0/20 for post-hoc re-crawling (p = 1.91e-06).",
                    "Study 2 — E2 v3.1 (research/results/e2_v3_1/E2_V3_1_REPORT.md): In a pre-registered (ön kayıtlı) study of 1,300 real domains (780 train / 520 test, root-domain normalized) with live RDAP (Kayıt Verisi Erişim Protokolü) domain age, adding domain age raised URL-lexical accuracy from 80.96% to 85.77% (Holm p = 0.0291; shrinking from +4.8 pp to about +1 pp under 20-shuffle controls), gave no detectable gain over domain similarity (p = 0.734), and exposed a real cost: false alarms on newly launched legitimate websites (<= 365 days old) rose from 13.8% to 20.2%.",
                    "Study 3 — E3 v3.3-benign (research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md): Our E3 v3.2 lab had only 12 benign login pages (0/12 false alarms, 95% Wilson CI [0.0%, 24.3%]), which was far too small to trust. Testing the unmodified production classifier passively on 155 real-world public login pages revealed 15/155 false positives = 9.68% (CI [6.0%, 15.4%])—every single one caused by hand-written DOM/URL rules (such as 'Sign in with Google' buttons or 'x.com' matching inside 'idefix.com').",
                    "Study 4 — E3 benign v2 (research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md): We fixed four specific hand-written rules in an isolated copy without retraining any ML model, locked 1,265 brand-new Tranco domains on GitHub BEFORE visiting a single site, and evaluated once on the held-out (ayrılmış test) set. The pool exhausted at N = 72 valid login pages, where false positives dropped from 11/72 (15.28%, CI [8.8%, 25.3%]) to 3/72 (4.17%, CI [1.4%, 11.6%])—8 fixed, 0 regressions, exact McNemar p = 0.0078. Meanwhile, a phishing safety check honestly revealed that our shipped URL-layer recall on 650 real PhishTank URLs is only ~53–54%.",
                ]},

                {"type": "heading2", "text": "0.4 The 5 Things to Remember If You Forget Everything Else"},
                {"type": "callout_key", "title": "The 5 Golden Rules of Defending CloakTrace-AI", "items": [
                    "1. What we ARE vs. what we are NOT: CloakTrace-AI proves first-visit browser evidence capture works against cloaking and ephemeral burn, and proves 4 rule fixes cut real-world benign-login false alarms (15.3% -> 4.2%, p = 0.0078). It does NOT prove high real-world phishing detection recall (~53–54% at the URL layer on PhishTank).",
                    "2. Never cite the dev-set number (15/155 -> 1/155) as the headline result: Because we designed the 4 fixes by looking at those 155 pages, citing 1/155 would be cheating (overfitting). ALWAYS cite the strictly unseen held-out Set R-v2 result: 11/72 (15.3%) -> 3/72 (4.2%, CI [1.4%, 11.6%], p = 0.0078).",
                    "3. Never say 'low FPR' or '0 lost phishing detections': On held-out Set R-v2, the 95% upper confidence bound is still 11.6%, so say 'substantially reduced, rate still imprecise'. On live passive E2 phishing pages, only n = 8 were reachable, which is way too small to claim '0 lost'.",
                    "4. Know the headless Chrome discovery cold: Chrome's modern --headless=new executes JavaScript properly, yet STILL sends 'HeadlessChrome' in its default User-Agent string, causing 0/20 capture on ua_cloak (0/10) and multi_cloak (0/10) (research/results/e3_v3/E3_V3_HEADLESS_REPORT.md).",
                    "5. Every mistake made the science stronger: We caught 0/12 underestimating real FPR, fixed E2 v3 age confounding in E2 v3.1, fixed p = 0.0 underflow, disclosed the Wi-Fi dropout in DEVIATIONS.md, and froze 4 independently checksummed bundles with pinned scikit-learn==1.9.0 and numpy==2.4.6 (REPRODUCTION.md).",
                ]},

                {"type": "callout_mistake", "title": "Common Mistake — Calling CloakTrace-AI a '100% Accurate Phishing Detector'", "text": "If a professor asks 'So your system detects 100% of phishing?', NEVER say yes! The 100.0% (72/72) figure in E3 v3.2 (research/results/e3_v3/E3_V3_REPORT.md) was measured inside our own controlled local cloaking lab to test capture fidelity against crawlers. On 650 real-world PhishTank URLs at the URL layer, our shipped classifier catches only 53.69% (v1) / 53.08% (v2) (research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md). Saying that honestly up front wins instant respect from any professor."},

                {"type": "check_yourself", "items": [
                    ("Q1: In one sentence, what problem does 'capture at first visit' solve?", "A1: It preserves rendered DOM and screenshot evidence at Visit #1 inside a real desktop browser before cloaking or single-use ephemeral URLs burn the phishing payload and leave a 404 decoy for post-hoc crawlers (E3 v3.2: 20/20 vs. 0/20, p = 1.91e-06)."),
                    ("Q2: Why must you cite 11/72 -> 3/72 (4.2%) instead of 15/155 -> 1/155 (0.65%) as the headline FP fix result?", "A2: Because the 155 Set R1 pages were the development set used to design the four rule fixes; only the pre-registered, unseen held-out Set R-v2 (N = 72, zero domain overlap) measures whether the fixes actually generalize."),
                    ("Q3: Name the two biggest open weaknesses of CloakTrace-AI.", "A3: (1) Real-world URL-layer phishing recall on 650 PhishTank URLs is only ~53–54% (and live passive full-DOM n = 8 is too small to judge); (2) the untouched external_form_action rule still flags 40/40 synthetic SSO pages and 2/3 remaining held-out FPs."),
                ]},
            ],
        },

        # =====================================================================
        # PART 1 — CHAPTER 1
        # =====================================================================
        {
            "part_banner": "PART 1 — FOUNDATIONS FROM ZERO",
            "chapter_num": 1,
            "title": "What Is Phishing?",
            "subtitle": "Understanding how phishing attacks work in real life, who gets hurt, and why login pages are the central battlefield.",
            "blocks": [
                {"type": "heading2", "text": "1.1 Everyday Analogy: The Fake Bank Counter"},
                {"type": "p", "text": "Imagine walking up to a building that looks exactly like your bank. The logo on the wall matches, the colors match, and the teller behind the glass wears the exact same uniform. You hand over your bank card and PIN—only to discover ten minutes later that the building was a rented pop-up storefront set up that very morning by thieves, and your account has been emptied."},
                {"type": "p", "text": "That is exactly what phishing (oltalama / kimlik avı) is on the internet. Instead of breaking into a bank's encrypted vault using Hollywood-style hacking, an attacker builds a look-alike website—most often a fake login page (sahte giriş sayfası)—and tricks a human victim into typing their username, password, SMS one-time code, or credit-card number."},

                {"type": "heading2", "text": "1.2 Step-by-Step Anatomy of a Real-World Phishing Attack"},
                {"type": "p", "text": "Most phishing attacks follow five simple steps that happen within minutes or hours:"},
                {"type": "bullets", "items": [
                    "Step 1 — Infrastructure setup (altyapı kurulumu): The attacker registers a cheap, brand-new domain name (alan adı) such as 'ziraatbank-giris.xyz' or 'paypal-verify-account.com', or breaks into an old neglected website (compromised domain — ele geçirilmiş alan adı) and uploads fake pages there.",
                    "Step 2 — Lure delivery (yem / tuzak gönderimi): The attacker sends thousands of urgent emails, SMS messages, or social-media links claiming 'Your account is suspended—verify immediately!' Urgency pushes victims to click before checking the address bar.",
                    "Step 3 — Credential harvesting (kimlik bilgisi toplama): The victim clicks the link. Their browser loads a webpage containing an HTML <input type='password'> field styled to imitate a bank, university portal, webmail service, or government portal like e-Devlet.",
                    "Step 4 — Exfiltration (veri sızdırma): When the victim clicks 'Sign In', the fake form sends the typed password straight to the attacker's server or Telegram bot, and then quietly redirects the victim to the real bank website so they suspect nothing.",
                    "Step 5 — Monetization and disappearance (paraya çevirme ve kaybolma): Within minutes, the attacker logs into the victim's real account, transfers money or steals corporate access, and shuts down or 'burns' the phishing URL before defenders can inspect it.",
                ]},

                {"type": "heading2", "text": "1.3 Who Gets Hurt—and Why Detection Is Harder Than It Looks"},
                {"type": "p", "text": "Phishing hurts individuals (stolen bank savings, identity theft), universities and hospitals (stolen student/patient portals and ransomware entry points), and companies (business email compromise). Yet stopping phishing is surprisingly tricky because legitimate websites ALSO have login pages with password fields, urgency messages ('Session expired—please sign in again'), and third-party brand logos ('Sign in with Google')."},
                {"type": "p", "text": "In fact, one of the most important lessons in CloakTrace-AI comes straight from our real-world benign-login audit (research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md): real, completely safe websites like Wise, Hilton, Lloyds Bank, and Marmara University legitimately contain words and layouts that naive anti-phishing rules mistake for attacks! That tension—catching real fakes without crying wolf on real login pages—is the core theme running through every chapter of this book."},

                {"type": "callout_key", "title": "Key Idea — Phishing Exploits Visual Trust, Not Software Bugs", "text": "Phishing (oltalama / kimlik avı) targets human trust by mimicking legitimate login pages. Because both real login pages and phishing pages contain password inputs and brand names, any detector must distinguish genuine services from look-alikes without producing unbearable false alarms on real websites."},

                {"type": "callout_mistake", "title": "Common Mistake — Thinking 'HTTPS Lock Icon Means Safe'", "text": "Many beginners assume a green padlock or 'https://' in the browser means a website is trustworthy. It does not! HTTPS (TLS encryption — taşıma katmanı güvenliği) only means your connection to that server is encrypted; attackers routinely obtain free automated TLS certificates for newly registered phishing domains within minutes."},

                {"type": "check_yourself", "items": [
                    ("Q1: Why is phishing easier for attackers than hacking a bank's database directly?", "A1: Banks harden their servers heavily, whereas phishing tricks a human victim into willingly handing over valid credentials on a cheap look-alike webpage."),
                    ("Q2: Why do legitimate login pages make phishing detection difficult?", "A2: Because legitimate sites also have <input type='password'> forms, brand logos ('Sign in with Google'), and security notices ('session expired'), causing naive rules to trigger false alarms."),
                    ("Q3: Does an 'https://' URL guarantee a site is not phishing?", "A3: No. HTTPS only encrypts traffic between your browser and whichever server owns the domain; attackers easily put valid HTTPS certificates on phishing domains."),
                ]},
            ],
        },

        # =====================================================================
        # PART 1 — CHAPTER 2
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 2,
            "title": "Phishing Kits and Cloaking: How Attackers Hide",
            "subtitle": "What a phishing kit is, why attackers hide from security scanners, and everyday stories for all six cloaking types tested in CloakTrace-AI.",
            "blocks": [
                {"type": "heading2", "text": "2.1 What Is a Phishing Kit?"},
                {"type": "p", "text": "A phishing kit (oltalama kiti) is a ready-made ZIP archive of HTML, CSS, JavaScript, and PHP scripts that attackers buy or download so they can launch a convincing fake bank or Microsoft login site in five minutes. Modern phishing kits do not just copy logos—they include built-in bouncers called cloaking (gizleme / kılık değiştirme) modules."},
                {"type": "p", "text": "Think of a secret underground casino behind a normal bakery door. When a police inspector walks up wearing a uniform, the bouncer keeps the back door locked and shows only loaves of bread. When a regular customer walks in giving the right secret knock, the bouncer opens the back room. In web security, the 'police inspector' is an automated security scanner or blocklist crawler, the 'loaves of bread' are a harmless benign decoy (zararsız yem sayfa) or a 404 error, and the 'back room' is the real credential-stealing phishing payload (oltalama yükü)."},

                {"type": "heading2", "text": "2.2 The Six Cloaking Types Tested in CloakTrace-AI"},
                {"type": "p", "text": "In our E3 v3.2 controlled cloaking lab (research/cloaking_lab.py and research/results/e3_v3/E3_V3_REPORT.md), we implemented and tested six specific cloaking mechanisms—plus uncloaked ('none') phishing pages as a baseline. Figure 2.1 below gives a visual cheat sheet, followed by an everyday story for each mechanism."},
                {"type": "figure", "path": "book/figures/fig_edu_cloaking_types.png", "caption": "Figure 2.1: Visual overview of the six cloaking mechanisms modeled in CloakTrace-AI's E3 v3.2 local cloaking lab (research/cloaking_lab.py; research/results/e3_v3/E3_V3_REPORT.md)."},

                {"type": "bullets", "items": [
                    "1. User-Agent Cloaking — ua_cloak (Kullanıcı Aracısı Gizlemesi): Every time a browser or script requests a webpage, it sends an ID badge called the User-Agent (kullanıcı aracısı) header, such as 'Chrome/159.0...' or 'python-requests/2.32'. Under ua_cloak, the phishing server checks that badge. If it sees a script name like 'python-requests', 'curl', OR even 'HeadlessChrome', it slams the door and serves a harmless decoy page! Story: A club bouncer who refuses anyone wearing a security-guard badge—even an undercover officer who forgot to take off their 'Headless' lanyard.",
                    "2. Referer Cloaking — referer_cloak (Yönlendiren Adres Gizlemesi): When you click a link on Page A to visit Page B, your browser sends a Referer (yönlendiren) header saying 'I came from Page A'. Under referer_cloak, if an analyst copies the phishing URL and pastes it directly into a scanner (no Referer), the server serves a harmless decoy. Only someone who actually clicked through the lure link sees the phishing form. Story: A speakeasy that only lets you in if you arrived through the alley door behind the coffee shop.",
                    "3. JavaScript Hydration Cloaking — js_cloak (JavaScript Yükleme Gizlemesi): Simple HTTP crawlers only download the raw initial HTML text—they do not run JavaScript (tarayıcı içi betik dili). Under js_cloak, the initial HTML is completely empty and innocent! Only after a real browser executes JavaScript does the page dynamically inject the fake password form into memory. Story: Sending a letter written in invisible ink that only appears when held over a warm lamp (the browser's JavaScript engine).",
                    "4. Fetch-Metadata Header Cloaking — header_cloak (Tarayıcı Üstbilgi Gizlemesi): Modern real browsers automatically send security headers called Fetch Metadata (Sec-Fetch-Mode, Sec-Fetch-Dest, Sec-Fetch-Site) on every navigation. Plain HTTP crawlers rarely send authentic combinations of these headers. Under header_cloak, missing or inconsistent Fetch Metadata triggers a benign decoy. Story: Checking whether a visitor has the exact stamp pattern from all three airport checkpoints.",
                    "5. Ephemeral Single-Use Cloaking — ephemeral_cloak (Tek Kullanımlık / Geçici Gizleme): The phishing link contains a unique one-time token (like '?token=abc123'). The VERY FIRST visitor (Visit #1 — the victim!) sees the real fake bank page. Immediately afterward, the server marks that token as 'burned'. Every second visit (Visit #2 — the security analyst re-crawling the link 30 seconds later) gets only a 404 Not Found or harmless page. Story: A Snapchat message or self-destructing Mission Impossible tape—once opened once, it is gone forever.",
                    "6. Multi-Layer Cloaking — multi_cloak (Çok Katmanlı Gizleme): Real sophisticated kits do not pick just one trick—they stack ALL of them at once! Under multi_cloak, the server checks User-Agent AND Referer AND Fetch-Metadata headers AND injects the form via JavaScript AND burns the token after Visit #1. A collector must pass EVERY single gate on Visit #1 simultaneously to capture the evidence.",
                ]},

                {"type": "heading2", "text": "2.3 What Our Lab Did NOT Model (Stay Honest!)"},
                {"type": "p", "text": "In your defense, a sharp professor might ask: 'Are those the ONLY cloaking techniques in the wild?' The honest answer is NO! As stated explicitly in research/results/e3_v3/E3_V3_REPORT.md (Section 8) and paper/main.tex (Section II), our local 127.0.0.1 lab does NOT model residential-IP / ASN geo-fencing (coğrafi IP kısıtlaması—showing a Turkish bank phish only to Turkish home internet IPs and blocking AWS/cloud scanner IPs) or interactive CAPTCHA cloaking (insan doğrulama bulmacaları like Cloudflare Turnstile). Admitting that scope boundary clearly shows scientific maturity."},

                {"type": "callout_key", "title": "Key Idea — Cloaking Turns One URL Into Two Completely Different Pages", "text": "The exact same URL can show a harmless 'Under Construction' page to a security scanner and a fake bank login form to a victim. In our E3 v3.2 lab, 5 of the 6 cloaking types (ua, referer, js, header, multi) defeat a standard HTTP crawler completely on Visit #1, while ephemeral_cloak defeats every post-hoc Visit #2 re-crawl."},

                {"type": "callout_mistake", "title": "Common Mistake — Confusing 'ephemeral_cloak' on Visit #1 vs. Visit #2", "text": "Notice in research/results/e3_v3/E3_V3_REPORT.md that on fair Visit #1 (when each collector gets its own fresh token), the HTTP crawler captures 100% (10/10) of ephemeral_cloak because Visit #1 has not been burned yet! Ephemeral cloaking kills the crawler on Visit #2 (re-crawl after the victim already visited), where the crawler drops to 0/20 (0.0%). Make sure you explain that distinction clearly!"},

                {"type": "check_yourself", "items": [
                    ("Q1: Why does js_cloak completely fool a plain Python requests HTTP crawler?", "A1: Because a plain HTTP crawler only downloads the raw static HTML shell and never executes JavaScript, so the dynamically injected password form never appears in its snapshot."),
                    ("Q2: What happens on Visit #2 of an ephemeral_cloak link?", "A2: The single-use token was already burned on Visit #1, so any post-hoc re-crawler receives only a 404 or benign decoy (0/20 true payloads preserved in E3 v3.2)."),
                    ("Q3: Name two real-world cloaking methods that our local 127.0.0.1 lab intentionally did NOT model.", "A3: Residential-IP / ASN geo-fencing and interactive CAPTCHA-gated cloaking (explicitly noted in research/results/e3_v3/E3_V3_REPORT.md and paper/main.tex)."),
                ]},
            ],
        },

        # =====================================================================
        # PART 1 — CHAPTER 3
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 3,
            "title": "Why Scanners Fail: Crawlers vs. Headless vs. Real Browsers",
            "subtitle": "Understanding the three ways security systems visit webpages—and our concrete discovery about Chrome's --headless=new User-Agent leak.",
            "blocks": [
                {"type": "heading2", "text": "3.1 Three Ways to Visit a Webpage"},
                {"type": "p", "text": "When a cybersecurity team wants to inspect a suspicious link automatically, they typically choose one of three tools. Understanding the difference between them is the heart of our E3 v3.2 experiment (research/results/e3_v3/E3_V3_REPORT.md)."},
                {"type": "table", "headers": ["Tool Type", "Everyday Analogy", "Runs JS?", "Sends Real Browser Headers?", "E3 v3.2 Payload Capture (n=72)"], "rows": [
                    ["1. Plain HTTP Crawler (düz HTTP tarayıcı bot, e.g., Python requests)", "Calling a restaurant by phone and asking them to read the raw recipe card", "No", "No (generic UA, no Fetch-Metadata)", "30.56% (22/72) [E3_V3_REPORT.md]"],
                    ["2. Headless Browser (başsız tarayıcı, Chrome --headless=new)", "Sending a robot wearing a realistic suit—but with a nametag that says 'ROBOT'", "Yes", "Mostly, BUT leaks 'HeadlessChrome' in default UA!", "72.22% (52/72) [E3_V3_HEADLESS_REPORT.md]"],
                    ["3. Real Desktop Browser + MV3 Extension (gerçek masaüstü tarayıcı, --headed Chrome)", "Being the actual human customer sitting in the restaurant", "Yes", "Yes — 100% authentic desktop Chrome headers, UA, Referer, JS", "100.0% (72/72) [E3_V3_REPORT.md]"],
                ]},

                {"type": "heading2", "text": "3.2 Why Plain HTTP Crawlers Are Fast—Yet Blind"},
                {"type": "p", "text": "A plain HTTP crawler (HTTP tarayıcı bot) is super fast: in E3 v3.2, our Python HTTP crawler averaged just 6.9 ms per page (p50 = 6.1 ms, research/results/e3_v3/E3_V3_REPORT.md). That speed is why security companies love crawlers for scanning millions of URLs. But speed comes at a massive cost: a plain HTTP crawler cannot run JavaScript, cannot take real browser screenshots, does not send authentic Fetch-Metadata headers, and screams 'I am a bot!' in its User-Agent."},
                {"type": "p", "text": "Even on real-world BENIGN login pages in our Set R1 study (research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md), the plain HTTP crawler failed to see the <input type='password'> field on 68 out of 155 real public websites (seeing password fields on only 87/155 vs. 155/155 in headed Chrome) because modern websites build their login forms using JavaScript frameworks like React, Vue, or Angular!"},

                {"type": "heading2", "text": "3.3 The Surprising Headless Chrome Fingerprinting Finding"},
                {"type": "p", "text": "Many engineers think: 'Okay, plain crawlers are bad, so I will just run Chrome in headless mode (--headless=new) on my cloud server—problem solved!' Headless mode (başsız kip) runs Chrome without drawing a visible desktop window on screen, making it popular for cloud automation."},
                {"type": "p", "text": "When we actually tested Google Chrome 159.0.8154.6 with --headless=new and our exact same MV3 extension in E3 v3.2 (research/results/e3_v3/E3_V3_HEADLESS_REPORT.md), we uncovered a crisp, concrete empirical finding: Chrome's modern --headless=new engine handles JavaScript, Referer, and Fetch-Metadata headers cleanly (capturing 10/10 on js_cloak, 10/10 on referer_cloak, and 10/10 on header_cloak), YET it STILL transmits the literal substring 'HeadlessChrome' inside its default User-Agent header!"},
                {"type": "p", "text": "Because phishing kits check for 'HeadlessChrome' in one line of server code, --headless=new dropped to 0.0% payload capture on ua_cloak (0/10) and 0.0% on multi_cloak (0/10), pulling its overall payload capture down from 100.0% to 72.22%. In contrast, real headed Desktop Chrome (--headed) sends a normal user's desktop User-Agent and achieved 100.0% (72/72) across every mechanism."},

                {"type": "callout_key", "title": "Key Idea — Running Inside the User's Real Browser Eliminates the Bot Fingerprint", "text": "You do not have to play cat-and-mouse trying to disguise a headless server robot when your collector runs as an extension inside the real desktop browser the victim is already using. That single architectural shift raised payload capture from 30.6% (HTTP crawler) and 72.2% (--headless=new) to 100.0% (Desktop Chrome + MV3) in E3 v3.2 (research/results/e3_v3/E3_V3_REPORT.md)."},

                {"type": "callout_mistake", "title": "Common Mistake — Saying '--headless=new Never Works'", "text": "Be precise! In E3 v3.2, --headless=new DID work on js_cloak (10/10), referer_cloak (10/10), header_cloak (10/10), none (12/12), and Visit #1 ephemeral_cloak (10/10). It specifically failed on ua_cloak (0/10) and multi_cloak (0/10) because of the default 'HeadlessChrome' User-Agent string (research/results/e3_v3/E3_V3_HEADLESS_REPORT.md)."},

                {"type": "check_yourself", "items": [
                    ("Q1: Why did --headless=new get 72.22% instead of 100.0% payload capture in E3 v3.2?", "A1: Because even in modern --headless=new mode, Chrome sends 'HeadlessChrome' in its default User-Agent header, causing 0/10 capture on ua_cloak and 0/10 on multi_cloak (20 missed out of 72 phishing visits)."),
                    ("Q2: On real-world benign login pages (Set R1, n = 155), why did the plain HTTP crawler miss password inputs on 68 pages?", "A2: Because modern legitimate websites render login forms dynamically with JavaScript or filter bot User-Agents, so the plain crawler only saw <input type='password'> on 87/155 pages (research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md)."),
                    ("Q3: What is the latency trade-off between an HTTP crawler and Desktop Chrome + MV3?", "A3: The HTTP crawler is tiny and fast (p50 = 6.1 ms), whereas Desktop Chrome direct capture + 250 ms JS settle + screenshot + Ed25519 sealing takes p50 = 398.6 ms (p95 = 456.3 ms across n = 76 direct runs, research/results/e3_v3/E3_V3_REPORT.md)—still under half a second for a human user."),
                ]},
            ],
        },

        # =====================================================================
        # PART 1 — CHAPTER 4
        # =====================================================================
        {
            "part_banner": None,
            "chapter_num": 4,
            "title": "Forensic Evidence and Why Capture at First Visit Matters",
            "subtitle": "What digital forensic evidence is, why takedown providers demand proof, and why a valid signature over a 404 page is useless.",
            "blocks": [
                {"type": "heading2", "text": "4.1 Everyday Analogy: The Hit-and-Run Dashcam"},
                {"type": "p", "text": "Suppose a reckless driver hits a parked car and speeds away. If a police officer arrives thirty minutes later and takes a crystal-clear, notarized photograph of an empty parking spot, the photo is 100% authentic—nobody photoshopped it!—but it is completely useless for proving who hit the car. What you actually needed was a tamper-proof dashcam recording at the exact moment of the crash."},
                {"type": "p", "text": "In cybersecurity, digital forensic evidence (adli bilişim delili) is the preserved proof showing exactly what a malicious webpage displayed, when it displayed it, and that nobody tampered with the files afterward. When a bank or university asks a domain registrar (alan adı kayıt kuruluşu) or hosting provider to take down (kapatmak) a phishing website, the provider will NOT shut down a customer's website just because someone emailed 'trust me, it was phishing.' They demand verifiable proof: the captured HTML source, the rendered DOM, a screenshot showing the impersonated brand, timestamps, and cryptographic proof that the evidence was not forged."},

                {"type": "heading2", "text": "4.2 The Ephemeral Evidence Paradox"},
                {"type": "p", "text": "In our E3 v3.2 ephemeral sub-experiment (research/results/e3_v3/E3_V3_REPORT.md, Section 5), we tested 20 single-use phishing visits (ephemeral_cloak and multi_cloak). Here is what happened:"},
                {"type": "bullets", "items": [
                    "Visit #1 — Capture-at-Visit (Desktop Chrome + MV3): Captured the real phishing HTML, rendered DOM, password form, and screenshot on 20 out of 20 visits (100.0%, 95% Wilson CI [83.9%, 100.0%]), and sealed every case with a valid Ed25519 signature.",
                    "Visit #2 — Post-Hoc Re-Crawl (HTTP Crawler): Immediately after Visit #1 burned the single-use URL, a post-hoc forensic crawler re-fetched the exact same URL. It preserved 0 out of 20 true phishing payloads (0.0%, CI [0.0%, 16.1%], exact McNemar p = 1.91e-06).",
                    "The Crucial Twist: On Visit #2, the crawler's Ed25519 evidence locker STILL reported 100.0% cryptographic integrity! Why? Because the crawler faithfully hashed and signed the '404 Not Found' decoy page it received! Cryptography proves nobody altered what you captured—it CANNOT bring back a payload that vanished before you arrived.",
                ]},

                {"type": "heading2", "text": "4.3 Why This Is CloakTrace-AI's Strongest Core Contribution"},
                {"type": "p", "text": "Think about what happens when your professor asks: 'Wait—if your URL classifier only catches ~54% of real PhishTank URLs, what is the point of your project?' Here is the exact, rock-solid answer: CloakTrace-AI is primarily a browser-side first-visit forensic evidence capture architecture and empirical measurement study. Even before improving any machine-learning model, moving capture from post-hoc crawlers to Visit #1 inside the user's real desktop browser solves two fundamental failures—cloaking blindness (30.6% -> 100.0% in lab) and ephemeral evidence loss (0/20 -> 20/20)—while cryptographically sealing the evidence so takedown teams can verify it offline."},

                {"type": "callout_key", "title": "Key Idea — Integrity Without Timing Is Signing an Empty Crime Scene", "text": "Cryptographic signatures (Ed25519) guarantee that captured evidence has not been tampered with after collection. Capture-at-first-visit (MV3 inside headed Desktop Chrome) guarantees there is actual phishing evidence inside the bundle to sign in the first place (E3 v3.2: 20/20 vs. 0/20, p = 1.91e-06)."},

                {"type": "callout_mistake", "title": "Common Mistake — Calling the 20-Case Ephemeral Test a 'Phishing Classification Test'", "text": "In research/results/e3_v3/E3_V3_REPORT.md (Section 5 & Section 8), we explicitly warn that the 20-case ephemeral experiment measures forensic evidence survival after a single-use URL burns—NOT general phishing classification accuracy. Keep those two claims cleanly separated when speaking to your professor."},

                {"type": "check_yourself", "items": [
                    ("Q1: Why did the post-hoc crawler achieve 100.0% Ed25519 integrity yet 0.0% payload preservation on Visit #2?", "A1: Because Ed25519 verifies that the stored bytes were not modified after sealing; the crawler validly signed the burned 404 decoy page it received after Visit #1 consumed the single-use token."),
                    ("Q2: What was the exact McNemar p-value for Visit #1 vs. Visit #2 ephemeral evidence survival in E3 v3.2?", "A2: Exact two-sided McNemar p = 1.91e-06 across 20 discordant pairs (20/20 vs. 0/20, research/results/e3_v3/E3_V3_REPORT.md)."),
                    ("Q3: Why do hosting providers and registrars care about sealed forensic evidence?", "A3: Because they require verifiable proof (rendered HTML, screenshot, timestamp, and tamper-evident integrity) before taking down a domain or hosting account."),
                ]},
            ],
        },
    ]
