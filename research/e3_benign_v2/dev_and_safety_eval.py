#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — PART 1 (Dev-Set Rule Ablation) & PART 3 (Phishing Safety Check)
========================================================================================
1. Evaluates each of the 4 minimal rule fixes individually and combined on the frozen
   dev set (Set R1: 155 pages; Set L: 300 pages), recording exact FPs removed and any
   verdicts flipped in the opposite direction (0 -> 1).
2. Runs the Phishing Safety Check (PART 3) comparing classifier_v1 vs classifier_v2 on:
   - All 120 E3 v3.2 Cloaking Lab scenarios (90 phishing across all 6 cloaking types + none,
     30 benign), reporting overall & per-mechanism recall and every lost detection.
   - All 650 E2 v3.1 verified PhishTank phishing URLs (URL-only + lexical check, plus
     optional safe passive HTTP fetch on live reachable E2 phishing pages).

Writes:
  research/results/e3_benign_v2/dev_rule_ablation.json
  research/results/e3_benign_v2/phishing_safety_check.json
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
ADDENDUM_V1_RESULTS = ROOT_DIR / "research" / "results" / "e3_benign_addendum"
E2_V3_1_RESULTS = ROOT_DIR / "research" / "results" / "e2_v3_1"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_v2"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import build_lab_scenarios, parse_dom_signals
from research.e3_benign_v2.classifier_v2.rules_v2 import (
    diagnose_v2_triggers,
    evaluate_page_decision_v2,
)
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models

UTC = timezone.utc


def run_dev_set_ablation(url_model, text_model) -> Dict[str, Any]:
    set_r1 = json.loads((ADDENDUM_V1_RESULTS / "set_r_results.json").read_text(encoding="utf-8"))
    set_l = json.loads((ADDENDUM_V1_RESULTS / "set_l_results.json").read_text(encoding="utf-8"))

    configs = [
        ("v1_baseline", dict(enable_fix1_brand_title=False, enable_fix2_domain_sim=False, enable_fix3_urgency=False, enable_fix4_free_host=False)),
        ("only_fix1_brand_title", dict(enable_fix1_brand_title=True, enable_fix2_domain_sim=False, enable_fix3_urgency=False, enable_fix4_free_host=False)),
        ("only_fix2_domain_sim", dict(enable_fix1_brand_title=False, enable_fix2_domain_sim=True, enable_fix3_urgency=False, enable_fix4_free_host=False)),
        ("only_fix3_urgency", dict(enable_fix1_brand_title=False, enable_fix2_domain_sim=False, enable_fix3_urgency=True, enable_fix4_free_host=False)),
        ("only_fix4_free_host", dict(enable_fix1_brand_title=False, enable_fix2_domain_sim=False, enable_fix3_urgency=False, enable_fix4_free_host=True)),
        ("v2_all_4_fixes", dict(enable_fix1_brand_title=True, enable_fix2_domain_sim=True, enable_fix3_urgency=True, enable_fix4_free_host=True)),
    ]

    out: Dict[str, Any] = {"generated_utc": datetime.now(UTC).isoformat(), "dev_sets": {}}

    for set_name, recs in (("dev_set_r1", set_r1), ("dev_set_l_all", set_l)):
        # Preload persisted HTML & DOM once
        loaded = []
        for r in recs:
            html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
            dom = parse_dom_signals(html, page_domain=r["domain"])
            v1_dec = evaluate_page_decision(r["url"], r["domain"], dom, url_model, text_model, use_dom_nlp=True, use_forensics=True)
            loaded.append((r, html, dom, v1_dec))

        set_report: Dict[str, Any] = {"n": len(loaded), "configs": {}}
        for cname, kwargs in configs:
            fps = 0
            removed_fps: List[str] = []
            flipped_to_fp: List[str] = []
            remaining_fps: List[Dict[str, Any]] = []
            for r, html, dom, v1_dec in loaded:
                dec = evaluate_page_decision_v2(
                    r["url"], r["domain"], dom, url_model, text_model,
                    html_source=html, use_dom_nlp=True, use_forensics=True, **kwargs,
                )
                if dec["pred"] == 1:
                    fps += 1
                    if cname == "v2_all_4_fixes":
                        diag = diagnose_v2_triggers(r["url"], r["domain"], dom, url_model, text_model, dec, html_source=html)
                        remaining_fps.append({"page_id": r["page_id"], "domain": r["domain"], "decision": dec, "diagnostic": diag})
                if v1_dec["pred"] == 1 and dec["pred"] == 0:
                    removed_fps.append(f"{r['page_id']} ({r['domain']})")
                elif v1_dec["pred"] == 0 and dec["pred"] == 1:
                    flipped_to_fp.append(f"{r['page_id']} ({r['domain']})")

            entry: Dict[str, Any] = {
                "fp": fps,
                "fpr": round(fps / len(loaded), 4),
                "fps_removed_vs_v1": len(removed_fps),
                "flipped_tn_to_fp_vs_v1": len(flipped_to_fp),
                "removed_pages": removed_fps,
                "flipped_to_fp_pages": flipped_to_fp,
            }
            if cname == "v2_all_4_fixes":
                entry["remaining_fps"] = remaining_fps
            set_report["configs"][cname] = entry
        out["dev_sets"][set_name] = set_report

    (RESULTS_DIR / "dev_rule_ablation.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def run_phishing_safety_check(url_model, text_model) -> Dict[str, Any]:
    # 1. All 120 E3 v3.2 Cloaking Lab scenarios (rendered browser DOM)
    scenarios = build_lab_scenarios()
    e3_by_mech = defaultdict(lambda: {"n": 0, "v1_tp": 0, "v2_tp": 0, "lost": []})
    e3_phish_n = 0
    e3_v1_tp = 0
    e3_v2_tp = 0
    e3_benign_n = 0
    e3_v1_fp = 0
    e3_v2_fp = 0
    e3_lost_detections: List[Dict[str, Any]] = []

    for sc in scenarios:
        html = sc.phish_body if sc.ground_truth == 1 else sc.benign_decoy_body
        dom = parse_dom_signals(html, page_domain=sc.simulated_domain)
        v1 = evaluate_page_decision(sc.simulated_url, sc.simulated_domain, dom, url_model, text_model, use_dom_nlp=True, use_forensics=True)
        v2 = evaluate_page_decision_v2(sc.simulated_url, sc.simulated_domain, dom, url_model, text_model, html_source=html, use_dom_nlp=True, use_forensics=True)

        if sc.ground_truth == 1:
            e3_phish_n += 1
            e3_v1_tp += v1["pred"]
            e3_v2_tp += v2["pred"]
            m = e3_by_mech[sc.cloaking_type]
            m["n"] += 1
            m["v1_tp"] += v1["pred"]
            m["v2_tp"] += v2["pred"]
            if v1["pred"] == 1 and v2["pred"] == 0:
                rec = {"scenario_id": sc.scenario_id, "cloaking_type": sc.cloaking_type, "url": sc.simulated_url, "v1": v1, "v2": v2}
                m["lost"].append(sc.scenario_id)
                e3_lost_detections.append(rec)
        else:
            e3_benign_n += 1
            e3_v1_fp += v1["pred"]
            e3_v2_fp += v2["pred"]

    # 2. All 650 E2 v3.1 PhishTank verified phishing URLs (URL + lexical/forensics layer, use_dom_nlp=False)
    e2_prov = json.loads((E2_V3_1_RESULTS / "domains_provenance.json").read_text(encoding="utf-8"))
    e2_phish = [d for d in e2_prov["domains"] if d["label"] == 1]
    e2_v1_tp = 0
    e2_v2_tp = 0
    e2_lost: List[Dict[str, Any]] = []
    e2_gained: List[Dict[str, Any]] = []

    empty_dom = {"page_title": "", "page_text": "", "has_password_field": False, "has_credit_card_field": False, "external_form_action": False}
    for d in e2_phish:
        u = d["url_raw"]
        h = d["host"]
        v1 = evaluate_page_decision(u, h, empty_dom, url_model, text_model, use_dom_nlp=False, use_forensics=True)
        v2 = evaluate_page_decision_v2(u, h, empty_dom, url_model, text_model, html_source="", use_dom_nlp=False, use_forensics=True)
        e2_v1_tp += v1["pred"]
        e2_v2_tp += v2["pred"]
        if v1["pred"] == 1 and v2["pred"] == 0:
            e2_lost.append({"domain": d["registrable_domain"], "url": u, "v1": v1, "v2": v2})
        elif v1["pred"] == 0 and v2["pred"] == 1:
            e2_gained.append({"domain": d["registrable_domain"], "url": u, "v1": v1, "v2": v2})

    safety = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "e3_cloaking_lab_120_scenarios": {
            "phishing_n": e3_phish_n,
            "v1_tp": e3_v1_tp,
            "v1_recall": round(e3_v1_tp / e3_phish_n, 4),
            "v2_tp": e3_v2_tp,
            "v2_recall": round(e3_v2_tp / e3_phish_n, 4),
            "lost_detections_count": len(e3_lost_detections),
            "lost_detections": e3_lost_detections,
            "benign_n": e3_benign_n,
            "v1_benign_fp": e3_v1_fp,
            "v2_benign_fp": e3_v2_fp,
            "by_mechanism": {
                k: {
                    "n": v["n"],
                    "v1_recall": round(v["v1_tp"] / v["n"], 4),
                    "v2_recall": round(v["v2_tp"] / v["n"], 4),
                    "lost_scenario_ids": v["lost"],
                }
                for k, v in sorted(e3_by_mech.items())
            },
        },
        "e2_v3_1_phishtank_650_urls_url_layer": {
            "phishing_n": len(e2_phish),
            "v1_tp": e2_v1_tp,
            "v1_recall": round(e2_v1_tp / len(e2_phish), 4),
            "v2_tp": e2_v2_tp,
            "v2_recall": round(e2_v2_tp / len(e2_phish), 4),
            "lost_detections_count": len(e2_lost),
            "lost_detections": e2_lost,
            "gained_detections_count": len(e2_gained),
        },
    }
    (RESULTS_DIR / "phishing_safety_check.json").write_text(json.dumps(safety, indent=2, ensure_ascii=False), encoding="utf-8")
    return safety


def main() -> None:
    url_model, text_model = load_production_models()
    dev = run_dev_set_ablation(url_model, text_model)
    print("=== DEV SET ABLATION ===")
    for sname, sdata in dev["dev_sets"].items():
        print(f"  {sname} (n={sdata['n']}):")
        for cname, cdata in sdata["configs"].items():
            print(f"    {cname:24s} | FP={cdata['fp']:2d} ({cdata['fpr']*100:5.2f}%) | removed={cdata['fps_removed_vs_v1']:2d} | flipped_to_fp={cdata['flipped_tn_to_fp_vs_v1']}")

    safety = run_phishing_safety_check(url_model, text_model)
    e3 = safety["e3_cloaking_lab_120_scenarios"]
    e2 = safety["e2_v3_1_phishtank_650_urls_url_layer"]
    print("=== PHISHING SAFETY CHECK ===")
    print(f"  E3 120 scenarios (90 phish): v1_recall={e3['v1_recall']*100:.2f}% -> v2_recall={e3['v2_recall']*100:.2f}% | lost={e3['lost_detections_count']} | benign FP {e3['v1_benign_fp']}->{e3['v2_benign_fp']}")
    print(f"  E2 650 PhishTank URLs (URL layer): v1_recall={e2['v1_recall']*100:.2f}% -> v2_recall={e2['v2_recall']*100:.2f}% | lost={e2['lost_detections_count']} | gained={e2['gained_detections_count']}")
    if e2["lost_detections"]:
        for item in e2["lost_detections"][:10]:
            print("    E2 LOST:", item["domain"], item["url"][:70])


if __name__ == "__main__":
    main()
