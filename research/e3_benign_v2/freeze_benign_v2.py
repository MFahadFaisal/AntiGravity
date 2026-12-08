#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — PART 4: Sampled Sealed Cases, Environment Manifest & Review ZIP
=======================================================================================
Generates:
  - research/results/e3_benign_v2/sampled_sealed_cases/ (>= 12 sealed Ed25519 cases)
  - research/results/e3_benign_v2/environment.json (exact versions + SHA-256 checksums)
  - research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip
"""

from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import platform
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
CODE_DIR = ROOT_DIR / "research" / "e3_benign_v2"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_v2"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _pkg_version(name: str) -> str:
    try:
        return md.version(name)
    except Exception:
        return "not-installed"


def _select_sampled_cases(records: List[Dict[str, Any]], k: int = 12) -> List[Path]:
    out_root = RESULTS_DIR / "sampled_sealed_cases"
    if out_root.exists():
        shutil.rmtree(out_root)
    out_root.mkdir(parents=True, exist_ok=True)

    picked: List[Dict[str, Any]] = []
    seen = set()
    # Prioritize ALL remaining v2 FPs first (up to 6), then v1-only FPs fixed by v2, then diverse TNs
    for pool in (
        [r for r in records if r["v2_decision"]["pred"] == 1][:6],
        [r for r in records if r["v1_decision"]["pred"] == 1 and r["v2_decision"]["pred"] == 0][:4],
        [r for r in records if r["v2_decision"]["pred"] == 0],
    ):
        for r in pool:
            if len(picked) >= k:
                break
            if r["page_id"] not in seen:
                picked.append(r)
                seen.add(r["page_id"])

    files: List[Path] = []
    for r in picked:
        src_dir = ROOT_DIR / r["evidence"]["case_dir_rel"]
        dst_dir = out_root / r["page_id"]
        shutil.copytree(src_dir, dst_dir)
        for fp in sorted(dst_dir.iterdir()):
            if fp.is_file():
                files.append(fp)
    return files


def freeze_benign_v2() -> Path:
    metrics = json.loads((RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))
    records = json.loads((RESULTS_DIR / "set_r_v2_results.json").read_text(encoding="utf-8"))

    sampled_files = _select_sampled_cases(records, k=12)

    core_files: List[str] = [
        "research/e3_benign_v2/PREREGISTRATION.md",
        "research/e3_benign_v2/PREREGISTRATION.sha256",
        "research/e3_benign_v2/candidates_locked.json",
        "research/e3_benign_v2/__init__.py",
        "research/e3_benign_v2/build_candidates.py",
        "research/e3_benign_v2/classifier_v2/__init__.py",
        "research/e3_benign_v2/classifier_v2/rules_v2.py",
        "research/e3_benign_v2/dev_and_safety_eval.py",
        "research/e3_benign_v2/chrome_capture_v2.py",
        "research/e3_benign_v2/run_heldout_v2.py",
        "research/e3_benign_v2/rescore_offline_v2.py",
        "research/e3_benign_v2/freeze_benign_v2.py",
        "research/e3_benign_v2/test_benign_v2.py",
        # Read-only dependencies for standalone offline re-scoring & strict verification from ZIP
        "research/cloaking_lab.py",
        "research/run_experiments_e1_to_e5.py",
        "research/e3_v3/chrome_runner.py",
        "research/e3_benign_addendum/chrome_capture.py",
        "research/e3_benign_addendum/run_benign_addendum.py",
        "research/e3_benign_addendum/set_r_catalog.py",
        "research/e3_benign_addendum/set_l_generator.py",
        "ai_engine/feature_extractor.py",
        "ai_engine/domain_intel.py",
        "ai_engine/visual_detector.py",
        "ai_engine/antigravity_url_model.pkl",
        "ai_engine/antigravity_text_model.pkl",
        "antigravity_forensic_guard/src/forensics/evidence_locker.py",
        "browser_agent/manifest.json",
        "browser_agent/background.js",
        "browser_agent/content.js",
        "requirements.txt",
        # Held-out results & pinned public key (NO private key!)
        "research/results/e3_benign_v2/pinned_collector_public.pem",
        "research/results/e3_benign_v2/dev_rule_ablation.json",
        "research/results/e3_benign_v2/phishing_safety_check.json",
        "research/results/e3_benign_v2/set_r_v2_results.json",
        "research/results/e3_benign_v2/set_r_v2_exclusions.json",
        "research/results/e3_benign_v2/metrics.json",
        "research/results/e3_benign_v2/E3_BENIGN_V2_REPORT.md",
    ]
    if (CODE_DIR / "DEVIATIONS.md").is_file():
        core_files.insert(3, "research/e3_benign_v2/DEVIATIONS.md")

    persisted_media: List[str] = []
    for sub in ("html", "dom", "screenshots"):
        d = RESULTS_DIR / sub
        if d.is_dir():
            for fp in sorted(d.iterdir()):
                if fp.is_file():
                    persisted_media.append(str(fp.relative_to(ROOT_DIR)))

    sampled_rel = sorted(str(fp.relative_to(ROOT_DIR)) for fp in sampled_files)
    all_hashed_files = core_files + persisted_media + sampled_rel

    checksums: Dict[str, str] = {}
    for rel in all_hashed_files:
        fp = ROOT_DIR / rel
        assert fp.is_file(), f"Missing expected artifact: {rel}"
        checksums[rel] = _sha256(fp)

    n_sampled = len([d for d in (RESULTS_DIR / "sampled_sealed_cases").iterdir() if d.is_dir()])
    env_doc = {
        "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": "E3_benign_v2",
        "preregistration_sha256": metrics["preregistration_sha256"],
        "candidates_locked_sha256": metrics["candidates_locked_sha256"],
        "preregistration_remote_git_commit": metrics["preregistration_remote_git_commit"],
        "preregistration_remote_git_branch": metrics["preregistration_remote_git_branch"],
        "browser": metrics["browser"],
        "host_environment": {
            "os": f"{platform.system()} {platform.release()}",
            "machine": platform.machine(),
            "platform_full": platform.platform(),
            "python_version": platform.python_version(),
        },
        "pinned_reproduction_versions": {
            "scikit-learn": "1.9.0",
            "numpy": "2.4.6",
        },
        "python_dependencies": {
            pkg: _pkg_version(pkg)
            for pkg in (
                "requests", "certifi", "scikit-learn", "pandas", "numpy", "joblib",
                "websockets", "pillow", "cryptography", "onnxruntime", "pytest",
            )
        },
        "counts": {
            "locked_candidates": metrics["heldout_exclusions_summary"]["total_candidates_in_locked_pool"],
            "screened_candidates": metrics["heldout_exclusions_summary"]["total_candidates_screened"],
            "heldout_set_r_v2_n": metrics["heldout_set_r_v2"]["n"],
            "heldout_excluded_n": metrics["heldout_exclusions_summary"]["total_excluded"],
            "sampled_sealed_cases_bundled": n_sampled,
        },
        "evidence_verification_scope": {
            "all_cases_sealed_on_disk": metrics["heldout_set_r_v2"]["n"],
            "sampled_sealed_cases_bundled_in_zip": n_sampled,
            "pinned_public_key": "research/results/e3_benign_v2/pinned_collector_public.pem",
            "private_key_bundled": False,
        },
        "reproduction_commands": {
            "step1_dev_and_safety_offline": "python3 research/e3_benign_v2/dev_and_safety_eval.py",
            "step2_heldout_live_capture": "python3 research/e3_benign_v2/run_heldout_v2.py",
            "step3_offline_rescore_all_html": "python3 research/e3_benign_v2/rescore_offline_v2.py",
            "step4_run_v2_tests": "python3 -m pytest -v research/e3_benign_v2/test_benign_v2.py",
            "step5_verify_sampled_sealed_cases": (
                "python3 -c \"from pathlib import Path; import sys; sys.path.insert(0, 'antigravity_forensic_guard'); "
                "from src.forensics.evidence_locker import verify_case; "
                "pub = Path('research/results/e3_benign_v2/pinned_collector_public.pem').read_text(); "
                "print([(d.name, verify_case(d, trusted_public_key_pem=pub, strict=True)['is_valid']) "
                "for d in sorted(Path('research/results/e3_benign_v2/sampled_sealed_cases').iterdir()) if d.is_dir()])\""
            ),
        },
        "artifact_sha256_checksums": checksums,
    }

    env_path = RESULTS_DIR / "environment.json"
    env_path.write_text(json.dumps(env_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    final_zip_files = all_hashed_files + ["research/results/e3_benign_v2/environment.json"]
    out_zip = RESULTS_DIR / "cloaktrace_ai_e3_benign_v2_review_bundle.zip"
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in final_zip_files:
            zf.write(ROOT_DIR / rel, arcname=rel)

    print(f"[✓] Frozen E3 Benign v2: {len(all_hashed_files)} artifacts hashed, {n_sampled} sampled sealed cases bundled")
    print(f"[✓] Created {out_zip}: {out_zip.stat().st_size / (1024 * 1024):.2f} MB ({len(final_zip_files)} files)")
    return out_zip


if __name__ == "__main__":
    freeze_benign_v2()
