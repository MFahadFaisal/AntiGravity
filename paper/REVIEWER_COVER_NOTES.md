# CloakTrace-AI — Consolidated Reviewer Cover Notes (All 4 Frozen Bundles)

Copy-pasteable reviewer cover notes for all four frozen review bundles. All numbers, SHA-256 digests, confidence intervals, and caveats match the frozen artifacts on disk and the top-level [`REPRODUCTION.md`](../REPRODUCTION.md).

---

## Bundle 1 — E3 v3.2 (`cloaktrace_ai_e3_v3.2_review_bundle.zip`)

```text
Subject: E3 v3.2 review bundle: browser-side MV3 cloaking capture & forensic evidence preservation

Attached: cloaktrace_ai_e3_v3.2_review_bundle.zip (61 files, 0.96 MB).
Archive SHA-256: ba942291976d35c6ad63e1f4f8fba06bc12f6a0cc48c290ca97e953d86ff6fef

WHAT IT IS
A counterbalanced paired evaluation on two physically isolated local 127.0.0.1 cloaking-lab
servers (48 unique scenarios x 2 trials = 96 paired observations per collector: 72 phishing
across 6 cloaking mechanisms + uncloaked, 12 benign non-login, 12 benign login), comparing
three collectors: a real HTTP crawler, Headless Chrome (--headless=new) + MV3 extension, and
Desktop Chrome (--headed) + MV3 extension. A separate 20-observation sub-experiment tests
ephemeral single-use URL evidence survival (capture-at-visit vs. post-hoc re-crawl).

HEADLINE RESULTS
- Payload capture rate (n = 72 phishing): Desktop Chrome + MV3 100.0% (95% Wilson CI 94.9-100%)
  vs. Headless Chrome + MV3 72.2% (61.0-81.2%) vs. HTTP crawler 30.6% (21.1-42.0%).
  Desktop Chrome vs. HTTP crawler paired McNemar: detection p = 1.86e-09 (30 discordant pairs),
  content-verified payload fidelity p = 1.78e-15 (50 discordant pairs).
- Headless fingerprinting finding: Chrome's --headless=new still sends "HeadlessChrome" in its
  default User-Agent, causing 0.0% payload capture on ua_cloak (0/10) and multi_cloak (0/10),
  whereas headed Desktop Chrome + MV3 captures 100.0% (20/20).
- Ephemeral evidence preservation (n = 20): Capture-at-visit preserves 20/20 (100.0%, CI
  83.9-100%) true phishing payloads; post-hoc crawler re-crawl preserves 0/20 (0.0%, CI
  0.0-16.1%), exact McNemar p = 1.91e-06.
- Latency decomposition: direct navigation + 250ms settle + screenshot + Ed25519 seal runs at
  p50 = 398.6 ms / p95 = 456.3 ms (n = 76); the p95 = 10.45 s tail across all 96 runs comes
  exclusively from the two-step /launcher click harness used for referer_cloak/multi_cloak (n = 20).

BOUNDARIES (please read)
1. Controlled local lab scope: tests 6 deterministic server-side/client-side cloaking mechanisms
   on 127.0.0.1; does not cover residential-IP/ASN geo-fencing or interactive CAPTCHA cloaking.
2. Benign-login FPR: 0/12 (95% CI 0.0-24.3%) is a small-sample lab figure and is superseded by
   E3 v3.3-benign (9.7% on 155 real logins) and E3 benign v2 (4.2% on 72 held-out real logins).
3. Evidence-integrity verification scope: 3 sealed sample cases (clean, benign_login, cloaked_phish)
   and their externally pinned public key (no private key) are bundled and verify with strict=True.
   The 100.0% integrity rate across all 96/20 live-run cases is recorded from the original run
   (temporary case directories were not persisted).
4. Marker-invariance audit: raw HTML was not stored in raw_results.json (0/192 direct re-score);
   offline invariance is verified on 3/3 bundled sealed cases, 84/84 unique scenario HTML templates,
   and 2/2 pytest raw-HTML pairs (0 prediction/score changes).
5. Reproduction versions: pin scikit-learn==1.9.0 and numpy==2.4.6 (see REPRODUCTION.md).
```

---

## Bundle 2 — E2 v3.1 (`research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip`)

```text
Subject: E2 v3.1 review bundle: real-RDAP infrastructure ablation (pre-registered)

Attached: cloaktrace_ai_e2_v3_1_review_bundle.zip (1,317 files, 2.53 MB).
Archive SHA-256: b7dc3ba53d65f8338081e75aeafb6aa160accf50865e01bb6331fb26dcea1b32
E2 v3 is kept as an earlier pilot; v3.1 replaces it and fixes its design problems.

WHAT IT IS
A four-model ablation on 1,300 domains (650 phishing, 650 legitimate), with real live RDAP
responses persisted per domain. Models: A URL lexical; B A + domain similarity; C A + RDAP age;
D all three. Split by first-seen date (cutoff 2026-11-18): 780 train, 520 test, zero domain or
SLD-family overlap. URLs are normalized to root domains for both classes in the primary regime.
Primary age feature is age at first sighting (age_at_seen). Design, hypotheses, grid, and Holm
correction (m = 4) were written and hashed (PREREGISTRATION.sha256) before data collection.

HEADLINE RESULTS (PRIMARY ROOT-DOMAIN REGIME, TEST N = 520)
- C vs. A: accuracy 85.8% vs. 81.0%, McNemar raw p = 7.28e-03, Holm p = 2.91e-02.
- D vs. B: accuracy 83.5% vs. 82.7%, no detectable gain (raw p = 0.734, Holm p = 0.734).
- The RDAP age gain in C comes mainly from higher phishing recall (73.8% to 85.8%) at the cost
  of more false positives on newly launched legitimate sites (<= 365d FPR: 13.8% to 20.2%, n = 94).
  Old-phishing recall (> 3 years) drops to 18.2% (2/11), based on only 11 test cases.
- 20-shuffle control: Model C drops from 85.77% to 81.92% +/- 0.76% (-3.85 pp; seed-42 McNemar
  p = 0.0127), shrinking the +4.81 pp gain over Model A (80.96%) to about +1 pp and confirming
  most of the gain arises from real domain age.

BOUNDARIES (please read)
1. Reproducibility: shipped metrics were produced with scikit-learn==1.9.0 and numpy==2.4.6.
   Under newer versions (scikit-learn 1.9.1, numpy 2.5.4), Model D accuracy shifts slightly
   (83.46% to 83.65%) and D vs. C raw p shifts 0.036 to 0.052 (non-significant after Holm either
   way). Please pin the recorded versions (see REPRODUCTION.md).
2. Pre-registration is internal: PREREGISTRATION.sha256 proves the document was not edited after
   hashing, without a third-party timestamp (document date 11:48:00 UTC; hash file 11:47:31 UTC).
3. Data representativeness: legitimate domains come from Hacker News (Show HN + Tranco x HN
   Story, tech-skewed) and phishing comes from one feed (PhishTank). Complete-case sensitivity
   (n = 461 test, excluding 59 missing-RDAP rows) shows C vs. A raw p = 0.092 (Holm p = 0.370).
```

---

## Bundle 3 — E3 v3.3-benign (`research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip`)

```text
Subject: E3 v3.3-benign addendum: real-world false-positive measurement (pre-registered)

Attached: cloaktrace_ai_e3_v3_3_benign_review_bundle.zip (1,506 files, 41.78 MB).
Archive SHA-256: 15536a6a0b7739b4fa783cbbc172d895e976df3be9380db0c3c210bed5a6f7d9
E3 v3.2 stays frozen; this is a separate addendum. No production model, threshold, or classifier
logic was changed.

WHAT IT IS
Two benign-login sets, reported separately and never merged:
- Set L (lab, synthetic): 240 unseen-family test pages (48 families) plus 60 dev pages.
- Set R (real world): 155 public login pages across 10 sectors and 5 languages (Tranco Y82ZG
  candidates; 599 screened, 444 excluded pre-scoring), captured passively with headed Chrome.
  No credentials were ever submitted.
Pre-registration was hashed and pushed to remote GitHub (commit
b99f1ce749ff58b1333d11aeab792645ec05ee29 on preregistration/e3-v3.3-benign) before capture.
All 455 pages have persisted HTML, DOM, screenshot, and classifier output in the ZIP.

HEADLINE RESULTS
- Set R (real world): 15/155 false positives = 9.7% (95% Wilson CI 6.0-15.4%). This supersedes
  the 0/12 benign-login figure in E3 v3.2, which was a small-sample underestimate.
- Set L test (synthetic): 50/240 = 20.8% (CI 16.2-26.4%). By design, 40 pages carry legitimate
  external-SSO form actions and all 40 were flagged; excluding them, 10/200 = 5.0%. Set L is
  adversarial by construction and must not be read as a real-world rate.
- Root-cause audit on Set R: all 15 real-world FPs came from hand-written DOM/URL rules, not the
  learned models: 7 brand-title mismatch (e.g., "Sign in with Google"), 4 domain-similarity
  substring matches (e.g., "x.com" inside idefix.com/proxmox.com; "meta" in metafilter.com),
  and 4 urgency-keyword hits (e.g., "acil" inside "facility").
- Descriptive crawler comparison on Set R: plain HTTP crawler 40/155 = 25.8% (37 verdict
  disagreements vs. Chrome), largely because it saw <input type="password"> on only 87/155 pages.

BOUNDARIES (please read)
1. Passive non-bot-walled sample: 444/599 candidates were excluded pre-scoring (174 HTTP/nav
   errors, 135 no password input rendered, 80 robots.txt, 35 bot walls/CAPTCHAs, 20 phish feeds).
2. Capture path: on Set R, 54/155 DOMs came from the MV3 extension and 101/155 from CDP fallback.
3. Sealed cases: all 455 pages were sealed on disk; 12/455 sampled cases are bundled in the ZIP
   and verify with strict=True. Offline re-scoring of all 455 HTML pages yields 0 differences.
4. Reproduction versions: pin scikit-learn==1.9.0 and numpy==2.4.6 (see REPRODUCTION.md).
```

---

## Bundle 4 — E3 Benign v2 (`research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip`)

```text
Subject: E3 benign v2 review bundle: rule-level FP fixes on a pre-registered held-out set

Attached: cloaktrace_ai_e3_benign_v2_review_bundle.zip (363 files, 16.54 MB).
Archive SHA-256: 5f51288497d0874e17b6ee32f32e7db4dfe75fef5c9025eddf3c255d2deeb21d
All prior frozen bundles (E3 v3.2, E2 v3.1, E3 v3.3-benign) and production code/models remain
untouched.

WHAT IT IS
Four hand-written rule fixes (third-party OAuth brand-title mismatch, token-boundary domain
similarity, word-boundary urgency heuristics, and first-party render.com free-hosting exclusion)
implemented in an isolated classifier copy (classifier_v2, zero model retraining). Rules were
developed strictly on the frozen dev sets (155 Set R1 + 300 Set L), then evaluated once on a
pre-registered held-out real-world set (Set R-v2) drawn from a locked pool of 1,265 Tranco Top-1M
(Y82ZG) domains across 11 sectors with zero overlap against the 896 earlier domains. The
pre-registration document and locked candidate list were hashed (PREREGISTRATION.sha256) and
pushed to remote GitHub (commit 1084423be32f1c49f898f0d504ebd9bc54f2cccb on
preregistration/e3-benign-v2) before capture began.

HEADLINE RESULT (HELD-OUT SET R-v2 ONLY, N = 72)
- classifier_v1 (shipped production): 11/72 false positives = 15.3% (95% Wilson CI 8.8-25.3%).
- classifier_v2 (4 isolated rule fixes): 3/72 false positives = 4.2% (95% Wilson CI 1.4-11.6%).
- Paired comparison: 8 FPs fixed, 0 regressions, exact two-sided McNemar p = 0.0078.
- Claim strength: false positives were substantially reduced without regressions, though the rate
  remains imprecise (CI upper bound 11.6%). The dev-set drop (15/155 to 1/155) is excluded from
  the headline claim because the rules were fitted to those pages.
- Remaining 3 held-out FPs: two external_form_action hits (connect.secure.wellsfargo.com,
  auth.fandom.com — same rule that flagged 40/40 SSO pages in Set L, untouched in v2) and
  login.microsoftonline.com missing from the brand allowlist.

BOUNDARIES & CAVEATS (please read)
1. Sample size and curation skew: the locked 1,265-domain pool exhausted at N = 72 valid passive
   password-input pages (1,193 excluded before scoring: 774 HTTP/navigation errors including 1
   remaining network dropout, 238 no password input rendered, 96 robots.txt, 49 bot walls/CAPTCHAs,
   36 phishing-feed hits). Per pre-registration, no candidates were added after capture began.
   62/72 included pages came from the 598 curated seed login URLs and 10/72 from the 667
   rule-generated candidates, so well-known login endpoints are over-represented.
2. Interrupted first pass (DEVIATIONS.md): an initial pass hit a host Wi-Fi dropout after 31 pages
   (v1 6/31, v2 1/31), and those numbers were seen before restarting. Two harness-only changes were
   made (waiting for network recovery on ERR_INTERNET_DISCONNECTED and forwarding robots.txt-allowed
   HTTP 403 URLs to Chrome, which can affect inclusion). Zero changes were made to the locked
   candidate list or classifier rules.
3. Capture path and sealed cases: 36/72 DOMs came from the MV3 extension and 36/72 from the CDP
   fallback. All 72 pages have persisted HTML/DOM/PNG in the ZIP and were sealed on disk under one
   throwaway Ed25519 key whose private half was discarded (production locker uses a local collector key that is never shipped); 12/72 sealed cases are bundled in the ZIP for strict verification.
4. Phishing safety check (major limitation):
   - E3 cloaking lab: 84/84 detected by both versions (0 lost), but this is our own lab.
   - E2 PhishTank URLs (URL layer only): 349/650 (53.7%) -> 345/650 (53.1%), 4 lost detections.
     Three had previously matched only via raw substring "x.com" (including portel-stpmex.com, a
     real bank spoof caught previously for the wrong reason).
   - Live passive E2 pages: only 8/160 were reachable (1/8 detected by both); too small to support
     any "0 lost" claim. Overall ~54% URL-layer recall on real PhishTank URLs is an open weakness.
5. Reproduction versions: pin scikit-learn==1.9.0 and numpy==2.4.6 (see REPRODUCTION.md).
```
