#!/usr/bin/env python3
"""
E2 v3 — PART 6: Freeze Environment Manifest, SHA-256 Checksums & Review Bundle ZIP
==================================================================================
Generates:
  - research/results/e2_v3/environment.json
  - research/results/e2_v3/cloaktrace_ai_e2_v3_review_bundle.zip

Contains all E2 v3 code, provenance, raw RDAP responses (rdap_raw/), metrics,
report, dependency versions, reproduction commands, and pytest suite — with ZERO
private keys and ZERO modifications to E3 v3 or v2_archive/.
"""

from __future__ import annotations

import hashlib
import importlib.metadata as md
import json
import platform
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"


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


def freeze_e2_v3() -> Path:
    metrics = json.loads((RESULTS_DIR / "metrics.json").read_text(encoding="utf-8"))
    rdap_summary = json.loads((RESULTS_DIR / "rdap_summary.json").read_text(encoding="utf-8"))

    code_and_result_files: List[str] = [
        "research/e2_v3/__init__.py",
        "research/e2_v3/collect_dataset.py",
        "research/e2_v3/rdap_collector.py",
        "research/e2_v3/run_e2_v3.py",
        "research/e2_v3/freeze_e2_v3.py",
        "research/e2_v3/test_e2_v3.py",
        "research/results/e2_v3/domains_provenance.json",
        "research/results/e2_v3/rdap_summary.json",
        "research/results/e2_v3/metrics.json",
        "research/results/e2_v3/E2_V3_REPORT.md",
        # Read-only dependencies imported by E2 v3 scripts so tests & run_e2_v3.py run standalone from ZIP
        "ai_engine/domain_intel.py",
        "ai_engine/feature_extractor.py",
        "ai_engine/rdap_bootstrap.json",
        "requirements.txt",
    ]

    rdap_raw_rel = sorted(
        str(fp.relative_to(ROOT_DIR)) for fp in RDAP_RAW_DIR.glob("*.json") if fp.is_file()
    )
    all_hashed_files = code_and_result_files + rdap_raw_rel

    checksums = {}
    for rel in all_hashed_files:
        fp = ROOT_DIR / rel
        assert fp.is_file(), f"Missing expected E2 v3 artifact: {rel}"
        checksums[rel] = _sha256(fp)

    env_doc = {
        "frozen_utc": datetime.now(timezone.utc).isoformat(),
        "package_version": "E2_v3",
        "host_environment": {
            "os": f"{platform.system()} {platform.release()}",
            "machine": platform.machine(),
            "platform_full": platform.platform(),
            "python_version": platform.python_version(),
        },
        "python_dependencies": {
            pkg: _pkg_version(pkg)
            for pkg in (
                "requests", "certifi", "scikit-learn", "pandas", "numpy",
                "tldextract", "pytest",
            )
        },
        "collection_window": metrics["collection_window"],
        "rdap_query_window": rdap_summary["rdap_query_window"],
        "rdap_raw_file_count": len(rdap_raw_rel),
        "primary_evaluation_mode": metrics["primary_evaluation_mode"],
        "secondary_evaluation_mode": metrics["secondary_evaluation_mode"],
        "split_integrity": metrics["split_integrity"],
        "reproduction_commands": {
            "step1_collect_live_feeds": "python3 research/e2_v3/collect_dataset.py",
            "step2_query_live_rdap": "python3 research/e2_v3/rdap_collector.py",
            "step3_run_4model_ablation_offline": "python3 research/e2_v3/run_e2_v3.py",
            "step4_run_e2_v3_tests": "python3 -m pytest -v research/e2_v3/test_e2_v3.py",
        },
        "artifact_sha256_checksums": checksums,
    }

    env_path = RESULTS_DIR / "environment.json"
    env_path.write_text(json.dumps(env_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    final_zip_files = all_hashed_files + ["research/results/e2_v3/environment.json"]
    out_zip = RESULTS_DIR / "cloaktrace_ai_e2_v3_review_bundle.zip"
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in final_zip_files:
            zf.write(ROOT_DIR / rel, arcname=rel)

    print(f"[✓] Frozen E2 v3: {len(rdap_raw_rel)} raw RDAP files hashed")
    print(f"[✓] Created {out_zip}: {out_zip.stat().st_size / 1024:.1f} KB ({len(final_zip_files)} files)")
    return out_zip


if __name__ == "__main__":
    freeze_e2_v3()
