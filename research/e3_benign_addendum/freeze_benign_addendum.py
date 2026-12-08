#!/usr/bin/env python3
"""
E3 v3.3-benign — PART 4: Sampled Sealed Cases, Environment Manifest & Review ZIP
================================================================================
Generates:
  - research/results/e3_benign_addendum/sampled_sealed_cases/ (>= 12 sealed Ed25519 cases)
  - research/results/e3_benign_addendum/environment.json (exact versions + SHA-256 checksums)
  - research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip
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
CODE_DIR = ROOT_DIR / "research" / "e3_benign_addendum"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_addendum"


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


def _select_sampled_sealed_cases(
    set_l: List[Dict[str, Any]],
    set_r: List[Dict[str, Any]],
    n_each: int = 6,
) -> List[Path]:
    """
    Copies >= 12 representative sealed evidence cases (6 Set L + 6 Set R, prioritizing
    any false positives + diverse sectors/languages) into sampled_sealed_cases/.
    """
    out_root = RESULTS_DIR / "sampled_sealed_cases"
    if out_root.exists():
        shutil.rmtree(out_root)
    out_root.mkdir(parents=True, exist_ok=True)

    def _pick(records: List[Dict[str, Any]], k: int) -> List[Dict[str, Any]]:
        fps = [r for r in records if r["chrome_decision"]["pred"] == 1]
        tns = [r for r in records if r["chrome_decision"]["pred"] == 0]
        picked: List[Dict[str, Any]] = []
        seen_ids = set()
        # Include up to 3 FPs first so reviewers can inspect real FP sealed bundles directly
        for r in fps[:3]:
            picked.append(r)
            seen_ids.add(r["page_id"])
        # Fill remaining with diverse sectors
        seen_sectors = {r["sector"] for r in picked}
        for r in tns:
            if len(picked) >= k:
                break
            if r["page_id"] not in seen_ids and r["sector"] not in seen_sectors:
                picked.append(r)
                seen_ids.add(r["page_id"])
                seen_sectors.add(r["sector"])
        for r in tns:
            if len(picked) >= k:
                break
            if r["page_id"] not in seen_ids:
                picked.append(r)
                seen_ids.add(r["page_id"])
        return picked

    set_l_test = [r for r in set_l if r.get("split") == "test"]
    chosen = _pick(set_l_test, n_each) + _pick(set_r, n_each)
    copied_files: List[Path] = []
    for r in chosen:
        src_dir = ROOT_DIR / r["evidence"]["case_dir_rel"]
        dst_dir = out_root / r["page_id"]
        shutil.copytree(src_dir, dst_dir)
        for fp in sorted(dst_dir.iterdir()):
            if fp.is_file():
                copied_files.append(fp)
    return copied_files


def freeze_benign_addendum() -> Path:
    metrics = json.loads((RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))
    set_l = json.loads((RESULTS_DIR / "set_l_results.json").read_text(encoding="utf-8"))
    set_r = json.loads((RESULTS_DIR / "set_r_results.json").read_text(encoding="utf-8"))

    sampled_case_files = _select_sampled_sealed_cases(set_l, set_r, n_each=6)

    core_files: List[str] = [
        "research/e3_benign_addendum/PREREGISTRATION.md",
        "research/e3_benign_addendum/PREREGISTRATION.sha256",
        "research/e3_benign_addendum/__init__.py",
        "research/e3_benign_addendum/set_l_generator.py",
        "research/e3_benign_addendum/set_r_catalog.py",
        "research/e3_benign_addendum/chrome_capture.py",
        "research/e3_benign_addendum/run_benign_addendum.py",
        "research/e3_benign_addendum/topup_set_r.py",
        "research/e3_benign_addendum/rescore_offline.py",
        "research/e3_benign_addendum/freeze_benign_addendum.py",
        "research/e3_benign_addendum/test_benign_addendum.py",
        # Read-only dependencies for 100% standalone offline re-scoring & Ed25519 verification from ZIP
        "research/cloaking_lab.py",
        "research/run_experiments_e1_to_e5.py",
        "research/e3_v3/chrome_runner.py",
        "research/e3_v3/dom_comparator.py",
        "research/e3_v3/evidence_validator.py",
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
        # Addendum outputs & pinned public key (NO private key!)
        "research/results/e3_benign_addendum/pinned_collector_public.pem",
        "research/results/e3_benign_addendum/set_l_results.json",
        "research/results/e3_benign_addendum/set_r_results.json",
        "research/results/e3_benign_addendum/set_r_exclusions.json",
        "research/results/e3_benign_addendum/metrics.json",
        "research/results/e3_benign_addendum/E3_BENIGN_ADDENDUM_REPORT.md",
    ]
    if (CODE_DIR / "DEVIATIONS.md").is_file():
        core_files.insert(2, "research/e3_benign_addendum/DEVIATIONS.md")

    # Include ALL persisted HTML, DOM JSON, and PNG screenshots for Set L and Set R
    persisted_media: List[str] = []
    for sub in ("html/set_l", "html/set_r", "dom/set_l", "dom/set_r", "screenshots/set_l", "screenshots/set_r"):
        d = RESULTS_DIR / sub
        if d.is_dir():
            for fp in sorted(d.iterdir()):
                if fp.is_file():
                    persisted_media.append(str(fp.relative_to(ROOT_DIR)))

    sampled_rel = sorted(str(fp.relative_to(ROOT_DIR)) for fp in sampled_case_files)
    all_hashed_files = core_files + persisted_media + sampled_rel

    checksums: Dict[str, str] = {}
    for rel in all_hashed_files:
        fp = ROOT_DIR / rel
        assert fp.is_file(), f"Missing expected artifact: {rel}"
        checksums[rel] = _sha256(fp)

    env_doc = {
        "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": "E3_v3.3-benign",
        "preregistration_sha256": metrics["preregistration_sha256"],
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
            "note": (
                "antigravity_url_model.pkl was serialized with scikit-learn==1.9.0 and "
                "antigravity_text_model.pkl with scikit-learn==1.9.1; recorded evaluation "
                "ran on scikit-learn==1.9.0 and numpy==2.4.6."
            ),
        },
        "python_dependencies": {
            pkg: _pkg_version(pkg)
            for pkg in (
                "requests", "certifi", "scikit-learn", "pandas", "numpy", "joblib",
                "websockets", "pillow", "cryptography", "onnxruntime", "pytest",
            )
        },
        "counts": {
            "set_l_test_n": metrics["set_l_test"]["n"],
            "set_l_template_dev_n": metrics["set_l_template_dev"]["n"],
            "set_r_real_world_n": metrics["set_r_real_world"]["n"],
            "set_r_excluded_n": metrics["set_r_exclusions_summary"]["total_excluded"],
            "sampled_sealed_cases_bundled": len([d for d in (RESULTS_DIR / "sampled_sealed_cases").iterdir() if d.is_dir()]),
        },
        "evidence_verification_scope": {
            "all_cases_sealed_on_disk": metrics["set_l_test"]["n"] + metrics["set_l_template_dev"]["n"] + metrics["set_r_real_world"]["n"],
            "sampled_sealed_cases_bundled_in_zip": len([d for d in (RESULTS_DIR / "sampled_sealed_cases").iterdir() if d.is_dir()]),
            "pinned_public_key": "research/results/e3_benign_addendum/pinned_collector_public.pem",
            "private_key_bundled": False,
        },
        "reproduction_commands": {
            "full_live_capture_and_scoring": "python3 research/e3_benign_addendum/run_benign_addendum.py",
            "offline_rescore_all_persisted_html": "python3 research/e3_benign_addendum/rescore_offline.py",
            "run_addendum_tests": "python3 -m pytest -v research/e3_benign_addendum/test_benign_addendum.py",
            "verify_sampled_sealed_cases": (
                "python3 -c \"from pathlib import Path; import sys; sys.path.insert(0, 'antigravity_forensic_guard'); "
                "from src.forensics.evidence_locker import verify_case; "
                "pub = Path('research/results/e3_benign_addendum/pinned_collector_public.pem').read_text(); "
                "print([(d.name, verify_case(d, trusted_public_key_pem=pub, strict=True)['is_valid']) "
                "for d in sorted(Path('research/results/e3_benign_addendum/sampled_sealed_cases').iterdir()) if d.is_dir()])\""
            ),
        },
        "artifact_sha256_checksums": checksums,
    }

    env_path = RESULTS_DIR / "environment.json"
    env_path.write_text(json.dumps(env_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    final_zip_files = all_hashed_files + ["research/results/e3_benign_addendum/environment.json"]
    out_zip = RESULTS_DIR / "cloaktrace_ai_e3_v3_3_benign_review_bundle.zip"
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in final_zip_files:
            zf.write(ROOT_DIR / rel, arcname=rel)

    print(f"[✓] Frozen E3 v3.3-benign: {len(all_hashed_files)} artifacts hashed, {env_doc['counts']['sampled_sealed_cases_bundled']} sampled sealed cases bundled")
    print(f"[✓] Created {out_zip}: {out_zip.stat().st_size / (1024 * 1024):.2f} MB ({len(final_zip_files)} files)")
    return out_zip


if __name__ == "__main__":
    freeze_benign_addendum()
