# 📘 The Plain-English Book of AntiGravity-ForensicGuard
### *How to Detect Fake Websites, Unmask Scammers, and Lock Digital Evidence (From Zero to Hero)*

---

## 🌟 Prologue: Why This Book Exists

Imagine you are walking down the street, and you see what looks like your bank's branch office. It has the same logo, the same green banner, and a teller smiling behind a counter. 

You hand the teller your ATM card and whisper your PIN.

Ten minutes later, your phone buzzes: **all your money has been withdrawn.** You run back outside, and the "branch office" was just a cardboard cutout painted by a thief in a nearby alley.

In the physical world, building a fake bank is almost impossible: you need a physical building, permits, guards, and police would notice in minutes.

**On the Internet, building a fake bank takes 5 minutes and costs \$2.**

Every day, over **1.5 million fake websites** are launched worldwide. They look identical to Ziraat Bank, Garanti BBVA, E-Devlet, PayPal, Amazon, Netflix, and university student portals. 

This book explains **AntiGravity-ForensicGuard**—a software system designed to catch these fake sites automatically, explain *why* they are dangerous in plain English, and preserve court-ready digital evidence so criminals can be held accountable.

**You do not need a computer science degree to understand this book.** We will walk through every concept step-by-step using everyday analogies.

---

```mermaid
flowchart LR
    A["Target URL\n(Suspicious or Benign)"] --> B["Tier 1 Triage\n(Lexical & Network Check)\n<10 ms"]
    B -->|Clean Baseline| C["Verdict: Safe / Benign"]
    B -->|Flagged / Suspicious| D["Tier 2 Deep Scan\n(Playwright Headless Browser)\n2-4 sec"]
    D --> E["Explainable AI\n(CatBoost + SHAP Engine)"]
    E --> F["Risk Score & Top 3 Reasons"]
    F -->|Risk >= 70% or Force| G["Forensic Evidence Locker\n(Screenshot + DOM + SHA-256 Manifest)"]
```

---

## 📖 Table of Contents

1. [Chapter 1: The Con Artist's Playbook – How Fake Websites Work](#chapter-1-the-con-artists-playbook--how-fake-websites-work)
2. [Chapter 2: The Two-Tier Strategy – The Airport Security Analogy](#chapter-2-the-two-tier-strategy--the-airport-security-analogy)
3. [Chapter 3: The 35 Clues – What the AI Actually Looks For](#chapter-3-the-35-clues--what-the-ai-actually-looks-for)
4. [Chapter 4: The Machine Learning Brain – CatBoost & SHAP Explained](#chapter-4-the-machine-learning-brain--catboost--shap-explained)
5. [Chapter 5: The Police Evidence Locker – Cryptography & Chain of Custody](#chapter-5-the-police-evidence-locker--cryptography--chain-of-custody)
6. [Chapter 6: The User Interface – Inside the SOC & Classroom Dashboard](#chapter-6-the-user-interface--inside-the-soc--classroom-dashboard)
7. [Chapter 7: Hands-On Experiments & Quick Reference](#chapter-7-hands-on-experiments--quick-reference)

---

## Chapter 1: The Con Artist's Playbook – How Fake Websites Work

### 1.1 The Anatomy of an Online Trap
When a scammer wants to steal your bank password or identity, they don't hack the bank's fortified central mainframe. That is too hard.

Instead, they hack **you**. They send an SMS or email:
> *"URGENT: Your bank account will be suspended in 24 hours. Click here to verify your identity: `https://ziraat-online-sube-giris.vip`"*

You click the link. Your web browser opens. You see the official logo, the exact buttons, and the official fonts. 

You think: *"It looks just like Ziraat Bank! And look, there is a green padlock in my browser bar! It must be safe!"*

**You just fell into two major traps:**
1. **The "Green Padlock" Myth:** The padlock only means your connection is encrypted (nobody is eavesdropping between your computer and the server). It does **NOT** mean the server belongs to your real bank! Scammers get free SSL certificates in 30 seconds.
2. **Template Theft (Hotlinking):** The scammer didn't design that page from scratch. They right-clicked the real bank's website, saved the HTML, and hosted it on a cheap \$1 domain.

---

## Chapter 2: The Two-Tier Strategy – The Airport Security Analogy

Imagine an airport that receives **100,000 passengers an hour**.

If security officers strip-searched and disassembled every single passenger's luggage with a microscope, the airport would grind to a halt. Passengers would wait 4 days in line.

So airports use a **Two-Tier System**:
* **Tier 1 (The Fast Scanner):** Walk through a metal detector and show your boarding pass. It takes **3 seconds**. 95% of safe travelers walk straight through.
* **Tier 2 (The Deep Inspection):** If the metal detector beeps or a passport looks suspicious, the passenger is pulled aside for an X-ray luggage scan and chemical explosive swab.

AntiGravity-ForensicGuard works on the exact same principle:

```mermaid
flowchart TD
    U["Incoming Website URL"] --> T1["Tier 1: Fast Lexical & Network Triage\n- Checks URL characters, entropy, dots, hyphens\n- Checks WHOIS age and DNS records\n- Speed: <10 milliseconds"]
    T1 -->|Score < 0.35 (Clean)| SAFE["🟢 PASS: Verified Benign\nNo heavy browser launched"]
    T1 -->|Score >= 0.35 (Suspicious)| T2["Tier 2: Deep Playwright Visual Render\n- Launches Headless Chromium\n- Captures full-page screenshot\n- Inspects DOM tree, forms & hotlinking\n- Speed: 2 to 4 seconds"]
    T2 --> AI["Explainable AI Decision Engine"]
```

### Why This Matters
* If you run a headless Chrome browser on every single link on the internet, your server will melt.
* By using **Tier 1 triage**, safe sites like `https://google.com` or `https://www.firat.edu.tr` are screened in **milliseconds**.
* Only sites that exhibit warning signs trigger the full **Tier 2 Playwright headless engine**.

---

## Chapter 3: The 35 Clues – What the AI Actually Looks For

In digital forensics, a detective never relies on a single clue. A detective gathers clues from multiple angles. ForensicGuard looks at **35 clues** grouped into three categories:

### Clue Group 1: The Address Clues (URL Lexical Features)
These are clues hiding in the text of the web link itself:

1. **Shannon Entropy (Randomness):**
   * Normal words have rhythm: `university`, `portal`, `student`.
   * Scammer domains often use gibberish or algorithmically generated strings: `x9z-1q-lulitagood544305gw.workers.dev`.
   * The AI calculates a mathematical randomness score called **Shannon Entropy**. High entropy = red flag!
2. **Hyphen and Dot Counts:**
   * Legitimate: `firat.edu.tr` (1 or 2 dots, 0 hyphens).
   * Scammer: `ziraat-online-sube-giris-destek.com` (many hyphens designed to look like official subdomains).
3. **Suspicious Top-Level Domains (TLDs):**
   * Trusted: `.edu.tr`, `.gov.tr`, `.org`, `.com`.
   * High-Abuse TLDs: `.vip`, `.xyz`, `.top`, `.buzz`, `.club`, `.work`, `.rest`. These are frequently used because registries sell them for under \$1 with zero identity verification.
4. **Punycode / Homoglyph Attacks (`xn--`):**
   * Scammers replace Latin letters with identical-looking Cyrillic or Greek letters (e.g., `apple.com` using the Cyrillic `а`). To a computer, this starts with `xn--`. The AI catches this instantly.

---

### Clue Group 2: The Telephone Book Clues (Network & Infrastructure)
1. **Domain Age (WHOIS):**
   * Real Bank or University: Registered **15 to 25 years ago**.
   * Fake Phishing Site: Registered **3 days ago**.
2. **Mail Server (MX Record):**
   * Real organizations receive emails, so their domain always has an MX DNS record. Fake phishing sites rarely bother setting up a real mail server.
3. **TLS Certificate Authority:**
   * Enterprise banks use Organization-Validated (OV) or Extended-Validation (EV) certificates. Phishers almost exclusively use free automated certificates (Let's Encrypt, ZeroSSL, cPanel).

---

### Clue Group 3: The Crime Scene Clues (DOM & Visual Features)
This is where Tier 2 (Playwright Chromium) shines:

1. **External Asset Hotlinking Ratio (The #1 Biggest Clue!):**
   * When a thief copies the Ziraat Bank HTML, they don't copy all 500 images and CSS files to their server. Instead, their HTML code says:
     `<img src="https://www.ziraatbank.com.tr/assets/logo.png">`
   * The AI counts: *"How many images and stylesheets come from an outside server?"*
   * If **70% to 90%** of resources are hotlinked from the real bank, **it is a fake clone!**
2. **Cross-Domain Form Actions:**
   * If the website claims to be Bank A, but the `<form action="...">` submits your password to a foreign IP address or a Russian/Chinese server, it is caught in the act.
3. **Sensitive Credential Inputs:**
   * Counts the presence of password boxes, card number fields, CVV inputs, and IBAN fields.
4. **Brand Impersonation Mismatch:**
   * The website `<title>` says *"Türkiye Cumhuriyeti E-Devlet Kapısı"*, but the domain name is `e-devlet-yardim-basvuru.net`. The AI flags the impersonation immediately.

---

## Chapter 4: The Machine Learning Brain – CatBoost & SHAP Explained

```
           +-------------------------------------------------------------+
           |               35 MULTIMODAL FEATURES EXTRACTED              |
           +-------------------------------------------------------------+
                                          |
                                          v
           +-------------------------------------------------------------+
           |                CATBOOST GRADIENT BOOSTED TREES              |
           |             (Trained on Domain-Disjoint Splits)             |
           +-------------------------------------------------------------+
                                          |
                        +-----------------+-----------------+
                        |                                   |
                        v                                   v
             [ Risk Probability: 94.2% ]         [ SHAP TreeExplainer ]
             Verdict: HIGH_RISK_DECEPTIVE                   |
                                                            v
                                            +-------------------------------+
                                            | Top 3 Human Explanations:     |
                                            | 1. High Asset Hotlink (88%)   |
                                            | 2. Domain Age: 2 days old     |
                                            | 3. External Form Submission   |
                                            +-------------------------------+
```

### 4.1 What is CatBoost?
CatBoost is a machine learning algorithm based on **Gradient Boosted Decision Trees**. 

Think of it as **a committee of 300 cybersecurity detectives**. 
* Detective 1 asks: *"Is the domain age under 30 days?"*
* Detective 2 asks: *"Is the external resource ratio above 60%?"*
* Detective 3 asks: *"Are there password boxes?"*

Each detective votes, corrects the previous detective's mistakes, and together they produce an ultra-precise risk probability from `0.0%` to `100.0%`.

### 4.2 The Golden Rule: Domain-Disjoint Training
In many poorly designed AI projects, a researcher trains a model on `paypal-fake1.com` and tests it on `paypal-fake2.com`. The AI appears to have "100% accuracy", but it only memorized the word "paypal". When tested on a new brand, it fails completely.

AntiGravity-ForensicGuard enforces a strict **Domain-Disjoint Split** (`GroupShuffleSplit` on `registrable_domain`). 
* No domain that appears in the training set is **EVER** allowed in the test set.
* This proves the AI is not memorizing names—it is understanding deceptive behavior.

### 4.3 Why SHAP Matters (Explainable AI)
In a court of law, a prosecutor cannot say: *"The AI black box said this site is 98% malicious, but we don't know why."* A judge will throw the case out.

ForensicGuard integrates **SHAP (SHapley Additive exPlanations)** based on Nobel Prize-winning cooperative game theory. 
SHAP assigns an exact mathematical contribution to each clue:
* *"Asset Hotlinking added +0.36 to the risk score."*
* *"Domain registered 2 days ago added +0.22 to the risk score."*
* *"Form transmits data to foreign server added +0.18 to the risk score."*

This allows the system to produce human-readable, courtroom-ready explanations.

---

## Chapter 5: The Police Evidence Locker – Cryptography & Chain of Custody

```
                                  EVIDENCE PRESERVATION LOCKER
    +----------------------------------------------------------------------------------------+
    |                                                                                        |
    |  screenshot.png           dom_snapshot.html      network_and_features.json  report.md  |
    |       |                         |                           |                   |      |
    |   [SHA-256]                 [SHA-256]                   [SHA-256]           [SHA-256]  |
    |       \                         /                           \                   /      |
    |        +-----------------------+-----------------------------+-----------------+       |
    |                                                |                                       |
    |                                                v                                       |
    |                                     manifest.sha256 (Sealed)                           |
    +----------------------------------------------------------------------------------------+
```

### 5.1 What is Chain of Custody?
If police seize a weapon from a crime scene, they place it in a tamper-evident plastic bag, seal it with a barcode, and sign their name and timestamp. If the seal is torn or opened before trial, the evidence is thrown out.

In digital forensics, **web evidence changes constantly**. A scammer takes down their site 2 hours after an attack. If you only have a screenshot you took on your phone, the defense attorney will claim you photoshopped it.

### 5.2 How the Forensic Evidence Locker Works
When a website crosses the `forensic_lock_threshold` (or when `--force-preserve` is passed), AntiGravity locks the crime scene into a sealed directory:
`data/forensic_cases/CASE_<TIMESTAMP>_<DOMAIN>/`

Inside this folder are 5 crucial files:
1. `screenshot.png`: High-resolution full-page visual capture of the rendered page.
2. `dom_snapshot.html`: The exact raw HTML source code downloaded at that microsecond.
3. `network_and_features.json`: All 35 extracted metrics, HTTP redirect chains, headers, and SHAP values.
4. `case_report.md`: A structured human-readable forensic report.
5. `manifest.sha256`: The **cryptographic digital wax seal**.

### 5.3 What is SHA-256?
A cryptographic hash function converts any file into an immutable 64-character fingerprint.
* Even if someone changes **one single letter** or **one pixel** in `dom_snapshot.html`, the entire hash changes completely:
  * Original: `e02cf41c1a09b29513e0cce77aa93bb5...`
  * Altered:  `217f04babda38caf45222e3ba71f4872...`
* When `python scan.py --verify-case <folder>` is run, it recalculates every hash. If all match `manifest.sha256`, the evidence is 100% verified authentic.

---

## Chapter 6: The User Interface – Inside the SOC & Classroom Dashboard

The Streamlit web application (`app/dashboard.py`) turns complex backend code into an intuitive Security Operations Center (SOC) console with 3 tabs:

### Tab 1: Live URL Forensic Scanner
* Input any URL or pick a pre-loaded classroom demo (`https://www.firat.edu.tr`, Ziraat Bank Phish, E-Devlet Trap).
* **Speedometer Risk Gauge:** Real-time visual threat severity (`0% to 100%`).
* **SHAP Risk Breakdown:** Cards explaining the top 3 reasons in plain English.
* **Live DOM Preview:** Full-page rendered screenshot captured by Playwright.
* **Sealed Evidence Status:** Shows case folder path and SHA-256 verification status.

### Tab 2: Threat Feed Monitor
* Connects directly to global threat intelligence feeds (OpenPhish and URLhaus).
* Pulls live active attacks currently spreading across the internet.
* Allows batch-screening with one click.

### Tab 3: Ablation Study & Research Benchmarks
* Displays the academic benchmark table comparing **Model A (URL Lexical)** vs. **Model B (URL + Network)** vs. **Model C (Full Multimodal)**.
* Shows interactive bar charts proving why Multimodal DOM inspection outperforms simple URL filtering.

---

## Chapter 7: Hands-On Experiments & Quick Reference

### 7.1 Running the Experiments
All experiments can be triggered from your terminal:

```bash
cd ~/Downloads/AntiGravity

# Run all 4 educational experiments sequentially
./run_experiments.sh --all

# Or run individual experiments:
./run_experiments.sh --exp 1   # Forensic Tamper Attack Simulation
./run_experiments.sh --exp 2   # Real vs Fake Anatomy Comparison
./run_experiments.sh --exp 3   # Live OpenPhish Feed Triage
./run_experiments.sh --exp 4   # AI Model Feature Importance Weights
```

### 7.2 Running Scans via CLI
```bash
# Scan a live website
./run_scan.sh https://www.firat.edu.tr

# Force evidence locker preservation
./run_scan.sh https://www.firat.edu.tr --force-preserve

# Verify any sealed forensic evidence folder
./run_scan.sh --verify-case antigravity_forensic_guard/data/forensic_cases/CASE_20261130_165437_firat.edu.tr
```

### 7.3 Launching the Web Dashboard
```bash
./run_dashboard.sh
```
*Open your browser at `http://localhost:8501` to use the interactive GUI.*

---

## 💡 Glossary for Absolute Beginners

| Term | What It Means in Simple English |
| :--- | :--- |
| **Phishing / Deceptive Site** | A counterfeit website made by a scammer to trick you into revealing passwords or credit card numbers. |
| **URL (Uniform Resource Locator)** | The web address you type into a browser (e.g. `https://www.firat.edu.tr`). |
| **TLD (Top-Level Domain)** | The ending of a web address (`.edu.tr`, `.gov`, `.com`, `.vip`, `.xyz`). |
| **Entropy (Shannon Entropy)** | A mathematical score measuring how random or scrambled a string of letters is. |
| **DOM (Document Object Model)** | The underlying HTML code and skeleton that makes up a web page. |
| **Asset Hotlinking** | When a fake website steals images or styling directly from the real website by linking to the real site's servers. |
| **Playwright** | A headless (invisible) automated Chrome web browser that loads pages, executes JavaScript, and takes screenshots without a human having to click anything. |
| **CatBoost** | A high-performance Machine Learning algorithm using hundreds of decision trees to classify data. |
| **SHAP (TreeExplainer)** | A mathematical tool that explains *why* the AI made its decision by calculating the contribution of each individual clue. |
| **SHA-256** | A cryptographic formula that creates a unique 64-character digital fingerprint of a file. If even 1 byte changes, the fingerprint changes completely. |
| **Chain of Custody** | A strict legal procedure proving digital evidence has not been tampered with or altered between collection and court presentation. |

---

*Authored for the AntiGravity-ForensicGuard Threat Defense Project.*
