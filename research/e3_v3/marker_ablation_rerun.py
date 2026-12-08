#!/usr/bin/env python3
"""
Marker Ablation Re-Evaluation Check for E3 v3.2
===============================================
Reads research/results/e3_v3/raw_results.json (strictly read-only) and attempts
to strip `data-lab-artifact` / `served_phish_payload` from all 192 observations
(96 Chrome MV3 + 96 HTTP Crawler) and re-run evaluate_page_decision().

Honesty guarantee:
  - If raw_results.json does NOT store captured raw HTML/DOM text (and the
    referenced temporary case_dir paths do not exist on disk), this script
    does NOT fabricate a 192-observation rerun. Instead it reports n_compared=0,
    explicitly documents what is missing vs. what is stored in raw_results.json,
    and runs clearly separated supplementary marker-stripping checks on artifacts
    that ARE persisted (the 3 bundled sample_sealed_cases dom_snapshot.html files
    and the 48 unique E3 lab scenario HTML templates).

Writes:
  research/results/e3_v3/marker_ablation_check.json
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
E3_DIR = ROOT_DIR / "research" / "results" / "e3_v3"
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import build_lab_scenarios, parse_dom_signals
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models

_MARKER_ATTR_RE = re.compile(r'\s*data-lab-artifact\s*=\s*["\'][^"\']*["\']', re.IGNORECASE)


def strip_lab_markers(html: str) -> str:
    """Removes any data-lab-artifact attribute from raw HTML."""
    return _MARKER_ATTR_RE.sub("", html)


def _extract_stored_html(obs: Dict[str, Any]) -> Optional[str]:
    """Returns captured raw HTML if stored inline in raw_results.json or on disk in case_dir."""
    for key in ("html_source", "html", "rendered_html", "dom_snapshot_html"):
        val = obs.get(key)
        if isinstance(val, str) and val.strip():
            return val
    case_dir = obs.get("evidence", {}).get("case_dir")
    if case_dir:
        snap = Path(case_dir) / "dom_snapshot.html"
        if snap.is_file():
            return snap.read_text(encoding="utf-8", errors="replace")
    return None


def run_marker_ablation_check(
    raw_results_path: Path = E3_DIR / "raw_results.json",
    output_path: Path = E3_DIR / "marker_ablation_check.json",
) -> Dict[str, Any]:
    raw = json.loads(raw_results_path.read_text(encoding="utf-8"))
    ch_runs: List[Dict[str, Any]] = raw.get("chrome_mv3_runs", [])
    cr_runs: List[Dict[str, Any]] = raw.get("http_crawler_runs", [])
    all_obs: List[Dict[str, Any]] = ch_runs + cr_runs

    sc_map = {s.scenario_id: s for s in build_lab_scenarios()}
    url_pkl = AI_ENGINE_DIR / "antigravity_url_model.pkl"
    text_pkl = AI_ENGINE_DIR / "antigravity_text_model.pkl"
    models_available = url_pkl.exists() and text_pkl.exists()
    url_model, text_model = load_production_models() if models_available else (None, None)

    # ------------------------------------------------------------------
    # PRIMARY CHECK: Direct re-evaluation of the 192 observations in raw_results.json
    # ------------------------------------------------------------------
    n_compared = 0
    n_changed = 0
    changed_ids: List[str] = []
    n_html_inline = 0
    n_case_dir_present = 0

    for obs in all_obs:
        if any(isinstance(obs.get(k), str) and obs.get(k).strip() for k in ("html_source", "html", "rendered_html", "dom_snapshot_html")):
            n_html_inline += 1
        cd = obs.get("evidence", {}).get("case_dir")
        if cd and (Path(cd) / "dom_snapshot.html").is_file():
            n_case_dir_present += 1

        stored_html = _extract_stored_html(obs)
        if stored_html is None or not models_available:
            continue

        sc = sc_map.get(obs["scenario_id"])
        if sc is None:
            continue

        cleaned_html = strip_lab_markers(stored_html)
        dom = parse_dom_signals(cleaned_html, page_domain=sc.simulated_domain)
        dom.pop("served_phish_payload", None)

        res = evaluate_page_decision(
            sc.simulated_url,
            sc.simulated_domain,
            dom,
            url_model,
            text_model,
            use_dom_nlp=True,
            use_forensics=True,
        )
        n_compared += 1
        if res["pred"] != obs["pred"] or res["score"] != obs["score"]:
            n_changed += 1
            changed_ids.append(f"{obs['collector']}:T{obs['trial_num']}:{obs['scenario_id']}")

    direct_possible = n_compared == len(all_obs) and len(all_obs) > 0

    stored_schema = {
        "chrome_mv3_runs_count": len(ch_runs),
        "http_crawler_runs_count": len(cr_runs),
        "chrome_mv3_run_keys": sorted(ch_runs[0].keys()) if ch_runs else [],
        "http_crawler_run_keys": sorted(cr_runs[0].keys()) if cr_runs else [],
        "fidelity_keys": sorted(ch_runs[0].get("fidelity", {}).keys()) if ch_runs else [],
        "evidence_keys": sorted(ch_runs[0].get("evidence", {}).keys()) if ch_runs else [],
    }

    missing_fields = [
        "captured raw HTML (html_source / rendered_html / dom_snapshot_html) is not stored in raw_results.json",
        "extracted DOM text fields (page_title, page_text, form_actions) are not stored in raw_results.json",
        "original evidence.case_dir paths pointed to temporary OS directories (/var/folders/.../T/cloaktrace_e3v3_cases_*) that were deleted after the live run and are not bundled",
    ]

    # ------------------------------------------------------------------
    # SUPPLEMENTARY CHECK A: 3 persisted sample_sealed_cases/*/dom_snapshot.html
    # (NOT a rerun of all 192 live captures — clearly separated)
    # ------------------------------------------------------------------
    sample_cases_check: Dict[str, Any] = {
        "is_direct_rerun_of_192_live_captures": False,
        "scope": "3 persisted sample_sealed_cases/*/dom_snapshot.html bundles packaged in the ZIP",
        "models_loaded": models_available,
        "n_compared": 0,
        "n_changed_vs_marked": 0,
        "n_changed_vs_recorded": 0,
        "changed_case_ids": [],
        "cases": [],
    }
    sample_root = E3_DIR / "sample_sealed_cases"
    if models_available and sample_root.is_dir():
        recorded_by_sc = {(r["scenario_id"], r["trial_num"]): r for r in ch_runs}
        for case_dir in sorted(d for d in sample_root.iterdir() if d.is_dir()):
            snap_path = case_dir / "dom_snapshot.html"
            manifest_path = case_dir / "manifest.json"
            if not (snap_path.is_file() and manifest_path.is_file()):
                continue
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            acq = manifest.get("acquisition", {}) or manifest.get("acquisition_metadata", {})
            sc_id = acq.get("scenario_id")
            trial_num = acq.get("trial_num")
            sc = sc_map.get(sc_id)
            if sc is None:
                continue

            raw_html = snap_path.read_text(encoding="utf-8", errors="replace")
            stripped_html = strip_lab_markers(raw_html)
            dom_orig = parse_dom_signals(raw_html, page_domain=sc.simulated_domain)
            dom_stripped = parse_dom_signals(stripped_html, page_domain=sc.simulated_domain)
            dom_stripped.pop("served_phish_payload", None)

            res_orig = evaluate_page_decision(
                sc.simulated_url, sc.simulated_domain, dom_orig, url_model, text_model, use_dom_nlp=True, use_forensics=True
            )
            res_stripped = evaluate_page_decision(
                sc.simulated_url, sc.simulated_domain, dom_stripped, url_model, text_model, use_dom_nlp=True, use_forensics=True
            )
            rec = recorded_by_sc.get((sc_id, trial_num))
            changed_vs_marked = res_orig != res_stripped
            changed_vs_rec = bool(rec is not None and (res_stripped["pred"] != rec["pred"] or res_stripped["score"] != rec["score"]))
            sample_cases_check["n_compared"] += 1
            if changed_vs_marked:
                sample_cases_check["n_changed_vs_marked"] += 1
            if changed_vs_rec:
                sample_cases_check["n_changed_vs_recorded"] += 1
            if changed_vs_marked or changed_vs_rec:
                sample_cases_check["changed_case_ids"].append(case_dir.name)
            sample_cases_check["cases"].append(
                {
                    "case_name": case_dir.name,
                    "scenario_id": sc_id,
                    "had_marker_in_snapshot": 'data-lab-artifact="phishing_payload"' in raw_html,
                    "res_with_original_html": res_orig,
                    "res_with_marker_stripped": res_stripped,
                    "recorded_pred": rec["pred"] if rec else None,
                    "recorded_score": rec["score"] if rec else None,
                    "identical_after_stripping": not changed_vs_marked,
                    "matches_recorded_prediction": not changed_vs_rec,
                }
            )

    # ------------------------------------------------------------------
    # SUPPLEMENTARY CHECK B: All 48 unique E3 lab scenario HTML templates
    # (Tests generator templates with vs. without data-lab-artifact; NOT the
    # unpersisted raw Chrome/crawler responses from the live run)
    # ------------------------------------------------------------------
    unique_sc_ids = sorted({r["scenario_id"] for r in ch_runs})
    template_check: Dict[str, Any] = {
        "is_direct_rerun_of_192_live_captures": False,
        "scope": "48 unique E3 lab scenario HTML templates (phish_body + benign_decoy_body) from build_lab_scenarios()",
        "models_loaded": models_available,
        "n_unique_scenarios": len(unique_sc_ids),
        "n_template_bodies_tested": 0,
        "n_changed": 0,
        "changed_template_ids": [],
    }
    if models_available:
        for sc_id in unique_sc_ids:
            sc = sc_map.get(sc_id)
            if sc is None:
                continue
            for body_kind, html_body in (("phish_body", sc.phish_body), ("benign_decoy_body", sc.benign_decoy_body)):
                if not html_body:
                    continue
                stripped = strip_lab_markers(html_body)
                marked = stripped.replace("<body>", '<body data-lab-artifact="phishing_payload">', 1)
                if 'data-lab-artifact="phishing_payload"' not in marked:
                    marked = stripped + '<div data-lab-artifact="phishing_payload"></div>'

                dom_marked = parse_dom_signals(marked, page_domain=sc.simulated_domain)
                dom_stripped = parse_dom_signals(stripped, page_domain=sc.simulated_domain)
                dom_stripped.pop("served_phish_payload", None)

                res_marked = evaluate_page_decision(
                    sc.simulated_url, sc.simulated_domain, dom_marked, url_model, text_model, use_dom_nlp=True, use_forensics=True
                )
                res_stripped = evaluate_page_decision(
                    sc.simulated_url, sc.simulated_domain, dom_stripped, url_model, text_model, use_dom_nlp=True, use_forensics=True
                )
                template_check["n_template_bodies_tested"] += 1
                if res_marked != res_stripped:
                    template_check["n_changed"] += 1
                    template_check["changed_template_ids"].append(f"{sc_id}:{body_kind}")

    report: Dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "raw_results_file": str(raw_results_path.relative_to(ROOT_DIR)),
        "status": "direct_rerun_completed" if direct_possible else "cannot_rerun_directly_from_raw_results_json",
        "direct_rerun_possible": direct_possible,
        "n_total_observations": len(all_obs),
        "n_compared": n_compared,
        "n_changed": n_changed if direct_possible else None,
        "changed_observation_ids": changed_ids,
        "raw_html_audit": {
            "observations_with_inline_html": n_html_inline,
            "observations_with_existing_case_dir_on_disk": n_case_dir_present,
            "missing_from_raw_results_json": missing_fields,
            "stored_in_raw_results_json_instead": stored_schema,
        },
        "supplementary_bundled_sample_cases": sample_cases_check,
        "supplementary_lab_scenario_templates": template_check,
    }

    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main() -> None:
    report = run_marker_ablation_check()
    print(f"[marker_ablation_rerun] status={report['status']}")
    print(
        f"  Direct raw_results.json rerun: n_compared={report['n_compared']}/{report['n_total_observations']}, "
        f"n_changed={report['n_changed']}"
    )
    sc = report["supplementary_bundled_sample_cases"]
    print(
        f"  Supplementary bundled sample_sealed_cases: n_compared={sc['n_compared']}, "
        f"n_changed_vs_marked={sc['n_changed_vs_marked']}, n_changed_vs_recorded={sc['n_changed_vs_recorded']}"
    )
    tc = report["supplementary_lab_scenario_templates"]
    print(
        f"  Supplementary 48 lab scenario templates: n_tested={tc['n_template_bodies_tested']}, "
        f"n_changed={tc['n_changed']}"
    )


if __name__ == "__main__":
    main()
