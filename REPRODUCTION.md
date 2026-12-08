# CloakTrace-AI — Unified Artifact Reproduction & Verification Guide

This document is the single canonical reproduction guide across all four frozen experimental bundles supporting the CloakTrace-AI conference submission. **None of the four frozen ZIP archives should be modified.**

---

## 1. Pinned Software Environment (Required for Exact Reproduction)

Pin the following versions before running any offline re-scoring, model re-training, or test script:

| Dependency | Pinned Version | Notes |
| :--- | :---: | :--- |
| **Python** | `3.14.6` | Tested on macOS (`Darwin 27.0.0`, `arm64`) |
| **`scikit-learn`** | **`1.9.0`** | **Must be pinned.** Under `1.9.1`, E2 v3.1 Model D accuracy shifts `83.46% → 83.65%` and `D vs C` raw `p` shifts `0.036 → 0.052` (still non-significant after Holm). |
| **`numpy`** | **`2.4.6`** | **Must be pinned** alongside `scikit-learn==1.9.0`. |
| **`pandas`** | `3.0.5` | Used in E2 v3.1 and E3 feature pipelines. |
| **`pytest`** | `9.1.1` | Standalone and full-repository test runner. |
| **`cryptography`** | Installed | Strict Ed25519 signature & custody-anchor verification (`verify_case(..., strict=True)`). |
| **Google Chrome** | `Chrome/159.0.8154.6` | Required **only** for live browser re-runs (`E3 v3.2`, `Set R`, `Set R-v2`); NOT needed for offline ZIP verification. |

```zsh
python3 -m pip install "scikit-learn==1.9.0" "numpy==2.4.6" "pandas==3.0.5" cryptography joblib requests certifi pillow websockets pytest
```

> **Model Pickle Version Note:** `ai_engine/antigravity_url_model.pkl` was serialized under `scikit-learn==1.9.0`, whereas `ai_engine/antigravity_text_model.pkl` was serialized under `scikit-learn==1.9.1`. Loading the text model under the pinned `1.9.0` runtime emits an `InconsistentVersionWarning` with **zero prediction differences** across all offline re-scoring checks (`0/455` diffs on E3 v3.3-benign; `0/72` diffs on E3 benign v2 for both `v1` and `v2`).

---

## 2. Frozen Artifact Bundle Index

| Bundle | Archive Path | Files | Size | Archive SHA-256 | Core Empirical Role |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **E3 v3.2** | `cloaktrace_ai_e3_v3.2_review_bundle.zip` | 61 | 0.96 MB | `ba942291976d35c6ad63e1f4f8fba06bc12f6a0cc48c290ca97e953d86ff6fef` | Three-way cloaking lab (HTTP crawler vs. `--headless=new` vs. `--headed` Chrome + MV3), headless fingerprinting, ephemeral evidence survival (`20/20` vs. `0/20`), strict Ed25519 verification (`3` sample cases). |
| **E2 v3.1** | `research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip` | 1,317 | 2.53 MB | `b7dc3ba53d65f8338081e75aeafb6aa160accf50865e01bb6331fb26dcea1b32` | Pre-registered 4-model live-RDAP ablation (`n = 1,300`, `780` train / `520` test temporal split, root-domain normalized, `age_at_seen`, `20`-shuffle control). |
| **E3 v3.3-benign** | `research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip` | 1,506 | 41.78 MB | `15536a6a0b7739b4fa783cbbc172d895e976df3be9380db0c3c210bed5a6f7d9` | Pre-registered real-world (`Set R`, `n = 155`) & synthetic (`Set L`, `n = 240` test + `60` dev) benign-login FPR baseline for unmodified production classifier (`v1`). |
| **E3 benign v2** | `research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip` | 363 | 16.54 MB | `5f51288497d0874e17b6ee32f32e7db4dfe75fef5c9025eddf3c255d2deeb21d` | Four isolated hand-written rule fixes (`classifier_v2`) evaluated once on a pre-registered held-out real-world set (`Set R-v2`, `N = 72`) + phishing safety check. |

---

## 3. Standalone Offline Verification Commands (Per Bundle)

Each archive extracts into a fresh temporary directory and can be verified completely offline without modifying the repository or accessing the network.

### 3.1 Verify Integrity, Checksums & Zero Private Keys (All 4 Bundles)
Run from the repository root (checks `testzip()`, `environment.json` SHA-256s, and zero `.key` / `PRIVATE KEY` leaks):

```zsh
python3 -c "
import hashlib, json, zipfile
from pathlib import Path

bundles = [
    ('E3 v3.2', 'cloaktrace_ai_e3_v3.2_review_bundle.zip', 'research/results/e3_v3/environment.json'),
    ('E2 v3.1', 'research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip', 'research/results/e2_v3_1/environment.json'),
    ('E3 v3.3-benign', 'research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip', 'research/results/e3_benign_addendum/environment.json'),
    ('E3 benign v2', 'research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip', 'research/results/e3_benign_v2/environment.json'),
]
for name, zrel, erel in bundles:
    with zipfile.ZipFile(zrel, 'r') as zf:
        assert zf.testzip() is None, f'{name} corrupt'
        names = zf.namelist()
        priv = [n for n in names if n.endswith('.key') or b'PRIVATE KEY' in zf.read(n)]
        assert not priv, f'{name} key leak: {priv}'
        env = json.loads(zf.read(erel).decode('utf-8'))
        ck = env['artifact_sha256_checksums']
        bad = [k for k, v in ck.items() if hashlib.sha256(zf.read(k)).hexdigest() != v]
        assert not bad, f'{name} checksum mismatch: {bad[:5]}'
        print(f'[PASS] {name}: {len(names)} files, {len(ck)}/{len(ck)} checksums OK, 0 private keys')
"
```

### 3.2 E3 v3.2 Offline Verification (From Extracted `cloaktrace_ai_e3_v3.2_review_bundle.zip`)
```zsh
python3 -m pytest -v tests/test_research_suite.py
python3 research/e3_v3/marker_ablation_rerun.py
python3 -c "from pathlib import Path; import sys; sys.path.insert(0, 'antigravity_forensic_guard'); from src.forensics.evidence_locker import verify_case; pub = Path('research/results/e3_v3/sample_sealed_cases/pinned_collector_public.pem').read_text(); print([(d.name, verify_case(d, trusted_public_key_pem=pub, strict=True)['is_valid']) for d in sorted(Path('research/results/e3_v3/sample_sealed_cases').iterdir()) if d.is_dir()])"
```

### 3.3 E2 v3.1 Offline Reproduction (From Extracted `cloaktrace_ai_e2_v3_1_review_bundle.zip`)
```zsh
python3 research/e2_v3_1/run_e2_v3_1.py --offline
python3 -m pytest -v research/e2_v3_1/test_e2_v3_1.py
```

### 3.4 E3 v3.3-benign Offline Verification (From Extracted `cloaktrace_ai_e3_v3_3_benign_review_bundle.zip`)
```zsh
python3 research/e3_benign_addendum/rescore_offline.py
python3 -m pytest -v research/e3_benign_addendum/test_benign_addendum.py
```

### 3.5 E3 Benign v2 Offline Verification (From Extracted `cloaktrace_ai_e3_benign_v2_review_bundle.zip`)
```zsh
python3 research/e3_benign_v2/rescore_offline_v2.py
python3 -m pytest -v research/e3_benign_v2/test_benign_v2.py
```

### 3.6 Full Repository Test Suite (From Repository Root)
```zsh
python3 -m pytest -q tests/ research/e2_v3/test_e2_v3.py research/e2_v3_1/test_e2_v3_1.py research/e3_benign_addendum/test_benign_addendum.py research/e3_benign_v2/test_benign_v2.py
```
Expected result: **`68 passed, 0 skipped`** (`45` repo tests + `4` E2 v3 pilot + `6` E2 v3.1 + `6` E3 v3.3-benign + `7` E3 benign v2).

---

## 4. Static-ZIP Verification Scope (What Requires Live Execution or External Checks)

- **Remote Git Pre-Registration Timestamps:** Confirming that `preregistration/e3-v3.3-benign` (`b99f1ce749ff58b1333d11aeab792645ec05ee29`) and `preregistration/e3-benign-v2` (`1084423be32f1c49f898f0d504ebd9bc54f2cccb`) were pushed before capture requires checking the remote GitHub repository (`E2 v3.1` pre-registration is an internal SHA-256 hash only).
- **Live Browser & Network Capture:** Re-running live Google Chrome (`E3 v3.2` 96 paired runs, `Set R` 155 live sites, `Set R-v2` 72 live sites) or live RDAP queries (`E2 v3.1` 1,300 domains) requires active network access and reflects web state at the original capture timestamp (`2026-12-06` to `2026-12-07` UTC).
- **Sampled vs. Full Sealed Evidence Cases:** Cryptographic strict Ed25519 verification from the static ZIP covers the bundled sample cases (`3` in E3 v3.2, `12` in E3 v3.3-benign, `12` in E3 benign v2). All `455` raw HTML/DOM/PNG files in E3 v3.3-benign and all `72` raw HTML/DOM/PNG files in E3 benign v2 are bundled for 100% offline classifier re-scoring.
- **Double-Blind Anonymity Note:** Because the signed Ed25519 manifests record the build machine hostname and the frozen E3 v3.2 `README.md` references the source repository URL, do **not** attach the raw frozen ZIPs to a double-blind conference submission (editing manifests would invalidate their signatures). Release them post-acceptance or during non-blind Artifact Evaluation.
