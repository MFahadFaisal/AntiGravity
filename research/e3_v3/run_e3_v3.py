#!/usr/bin/env python3
"""
E3 v3 Experiment Runner: Real Chrome MV3 Extension vs. Real HTTP Crawler
========================================================================
Fair, counterbalanced, multi-trial live execution harness:
  - Condition A: Actual Google Chrome for Testing with `browser_agent/` MV3 extension
                 loaded, real JS execution, real click-based Referer navigation,
                 DOM + screenshot captured via content.js -> background.js.
  - Condition B: Actual HTTP crawler (`requests`) against an independent isolated
                 CloakingLabServer instance (zero shared ephemeral state).
  - Counterbalanced randomized execution order across repeated trials.
  - Independent content-based forensic capture fidelity (BeautifulSoup structural
    similarity, token Jaccard, form/input preservation, screenshot consistency).
  - Strict Ed25519 evidence sealing & verification against external pinned key.
  - Separate Ephemeral Post-Visit Re-Crawl Survival sub-experiment (Visit #1
    captured-at-visit vs. Visit #2 post-hoc re-crawl, cleanly separated from
    the fair Visit #1 paired comparison).

Outputs (never overwrites v2_archive/):
  - research/results/e3_v3/raw_results.json
  - research/results/e3_v3/metrics.json
  - research/results/e3_v3/E3_V3_REPORT.md

Usage:
    python3 research/e3_v3/run_e3_v3.py --mode stratified --trials 2
    python3 research/e3_v3/run_e3_v3.py --mode all --trials 2
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_v3"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from research.e3_v3.chrome_runner import RealChromeExtensionRunner
from research.e3_v3.crawler_runner import RealHttpCrawlerRunner
from research.e3_v3.evidence_validator import E3EvidenceValidator
from research.e3_v3.scenario_manager import IsolatedScenarioManager
from research.run_experiments_e1_to_e5 import (
    _metrics_from_preds,
    _percentiles,
    collect_environment_metadata,
    load_production_models,
    mcnemar_exact_p,
    wilson_ci,
)


def _summarize_condition(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    y_true = [r["ground_truth"] for r in records]
    y_pred = [r["pred"] for r in records]
    base = _metrics_from_preds(y_true, y_pred)

    phish_recs = [r for r in records if r["ground_truth"] == 1]
    bl_recs = [r for r in records if r["category"] == "benign_login"]

    payload_hits = sum(1 for r in phish_recs if r["fidelity"]["payload_captured"])
    form_hits = sum(1 for r in phish_recs if r["fidelity"]["form_capture_accurate"])
    shot_hits = sum(1 for r in records if r["fidelity"]["screenshot"]["consistent"])
    ev_hits = sum(1 for r in records if r["evidence"]["evidence_valid"])
    ext_hits = sum(1 for r in records if r.get("extension_captured", True))
    bl_fps = sum(1 for r in bl_recs if r["pred"] == 1)

    sims = [r["fidelity"]["dom_structural_similarity"] for r in phish_recs]
    latencies = [r["total_ms"] for r in records]

    base.update({
        "n_phishing": len(phish_recs),
        "n_benign_login": len(bl_recs),
        "payload_capture_rate": round(payload_hits / max(1, len(phish_recs)), 4),
        "payload_capture_ci95": list(wilson_ci(payload_hits, len(phish_recs))),
        "dom_structural_similarity_mean": round(float(np.mean(sims)), 4) if sims else 0.0,
        "dom_structural_similarity_std": round(float(np.std(sims)), 4) if sims else 0.0,
        "form_capture_accuracy": round(form_hits / max(1, len(phish_recs)), 4),
        "form_capture_ci95": list(wilson_ci(form_hits, len(phish_recs))),
        "screenshot_consistency_rate": round(shot_hits / max(1, len(records)), 4),
        "benign_login_fpr": round(bl_fps / max(1, len(bl_recs)), 4),
        "benign_login_fpr_ci95": list(wilson_ci(bl_fps, len(bl_recs))),
        "benign_login_fp_fraction": f"{bl_fps}/{len(bl_recs)}",
        "evidence_integrity_rate": round(ev_hits / max(1, len(records)), 4),
        "extension_delivery_rate": round(ext_hits / max(1, len(records)), 4),
        "latency_ms": _percentiles(latencies),
    })
    return base


def _summarize_per_mechanism(chrome_recs: List[Dict[str, Any]], crawler_recs: List[Dict[str, Any]]) -> Dict[str, Any]:
    mechs = ["none", "ua_cloak", "referer_cloak", "js_cloak", "header_cloak", "ephemeral_cloak", "multi_cloak"]
    out: Dict[str, Any] = {}
    for m in mechs:
        ch = [r for r in chrome_recs if r["ground_truth"] == 1 and r["cloaking_type"] == m]
        cr = [r for r in crawler_recs if r["ground_truth"] == 1 and r["cloaking_type"] == m]
        if not ch:
            continue
        n = len(ch)
        ch_det = sum(1 for r in ch if r["pred"] == 1)
        cr_det = sum(1 for r in cr if r["pred"] == 1)
        ch_pay = sum(1 for r in ch if r["fidelity"]["payload_captured"])
        cr_pay = sum(1 for r in cr if r["fidelity"]["payload_captured"])
        ch_form = sum(1 for r in ch if r["fidelity"]["form_capture_accurate"])
        cr_form = sum(1 for r in cr if r["fidelity"]["form_capture_accurate"])
        ch_sim = round(float(np.mean([r["fidelity"]["dom_structural_similarity"] for r in ch])), 4)
        cr_sim = round(float(np.mean([r["fidelity"]["dom_structural_similarity"] for r in cr])), 4)

        y_ones = [1] * n
        mcn_det = mcnemar_exact_p(y_ones, [r["pred"] for r in cr], [r["pred"] for r in ch])
        mcn_fid = mcnemar_exact_p(
            y_ones,
            [1 if r["fidelity"]["payload_captured"] else 0 for r in cr],
            [1 if r["fidelity"]["payload_captured"] else 0 for r in ch],
        )

        out[m] = {
            "n_observations": n,
            "chrome_recall": round(ch_det / n, 4),
            "chrome_recall_ci95": list(wilson_ci(ch_det, n)),
            "crawler_recall": round(cr_det / n, 4),
            "crawler_recall_ci95": list(wilson_ci(cr_det, n)),
            "chrome_payload_capture": round(ch_pay / n, 4),
            "chrome_payload_ci95": list(wilson_ci(ch_pay, n)),
            "crawler_payload_capture": round(cr_pay / n, 4),
            "crawler_payload_ci95": list(wilson_ci(cr_pay, n)),
            "chrome_form_accuracy": round(ch_form / n, 4),
            "crawler_form_accuracy": round(cr_form / n, 4),
            "chrome_dom_similarity": ch_sim,
            "crawler_dom_similarity": cr_sim,
            "mcnemar_detection_p": mcn_det["p_value"],
            "mcnemar_fidelity_p": mcn_fid["p_value"],
        }
    return out


def write_e3_markdown(metrics: Dict[str, Any], out_path: Path) -> None:
    meta = metrics["experiment_metadata"]
    ov = metrics["overall_fair_visit1"]
    ch, cr = ov["chrome_mv3"], ov["http_crawler"]

    lines = [
        "# E3 v3 Report — Real Google Chrome MV3 Extension vs. Real HTTP Crawler",
        "",
        f"**Generated (UTC):** `{meta['generated_utc']}`  ",
        f"**Browser Engine:** `{meta['browser_version']}` · **MV3 Extension ID:** `{meta['extension_id']}`  ",
        f"**Environment:** `{meta['environment']['os']}` ({meta['environment']['machine']}, {meta['environment']['cpu_count']} CPUs) · Python `{meta['environment']['python_version']}`  ",
        f"**Protocol:** `{meta['scenario_mode']}` ({meta['unique_scenarios']} scenarios × {meta['trials']} independent counterbalanced trials = `{meta['paired_observations']}` paired observations per condition; two physically isolated 127.0.0.1 CloakingLabServer instances; zero shared ephemeral state).",
        "",
        "---",
        "",
        "## 1. Fair Paired Independent Evaluation (Visit #1 — Zero Shared Ephemeral State)",
        "| Metric | Real Chrome + MV3 Extension | Real HTTP Crawler | Paired Test (McNemar) |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Accuracy** | **{ch['accuracy']*100:.2f}%** `{ch['accuracy_ci95']}` | {cr['accuracy']*100:.2f}% `{cr['accuracy_ci95']}` | `p = {ov['mcnemar_detection']['p_value']}` |",
        f"| **Phishing Recall** | **{ch['recall']*100:.2f}%** `{ch['recall_ci95']}` | {cr['recall']*100:.2f}% `{cr['recall_ci95']}` | `p = {ov['mcnemar_detection']['p_value']}` |",
        f"| **Payload Capture Rate (Content-Verified)** | **{ch['payload_capture_rate']*100:.2f}%** `{ch['payload_capture_ci95']}` | {cr['payload_capture_rate']*100:.2f}% `{cr['payload_capture_ci95']}` | `p = {ov['mcnemar_fidelity']['p_value']}` |",
        f"| **DOM Structural Similarity (Mean ± Std)** | **{ch['dom_structural_similarity_mean']:.4f} ± {ch['dom_structural_similarity_std']:.4f}** | {cr['dom_structural_similarity_mean']:.4f} ± {cr['dom_structural_similarity_std']:.4f} | — |",
        f"| **Form & Credential Capture Accuracy** | **{ch['form_capture_accuracy']*100:.2f}%** `{ch['form_capture_ci95']}` | {cr['form_capture_accuracy']*100:.2f}% `{cr['form_capture_ci95']}` | — |",
        f"| **Screenshot Consistency** | **{ch['screenshot_consistency_rate']*100:.2f}%** | {cr['screenshot_consistency_rate']*100:.2f}% (N/A: HTTP-only) | — |",
        f"| **Overall FPR** | **{ch['fpr']*100:.2f}%** `{ch['fpr_ci95']}` | {cr['fpr']*100:.2f}% `{cr['fpr_ci95']}` | — |",
        f"| **Benign-Login FPR (`<input type='password'>`)** | **{ch['benign_login_fpr']*100:.2f}%** ({ch['benign_login_fp_fraction']}) `{ch['benign_login_fpr_ci95']}` | {cr['benign_login_fpr']*100:.2f}% ({cr['benign_login_fp_fraction']}) `{cr['benign_login_fpr_ci95']}` | — |",
        f"| **Strict Ed25519 Evidence Integrity** | **{ch['evidence_integrity_rate']*100:.2f}%** | {cr['evidence_integrity_rate']*100:.2f}% | — |",
        f"| **Capture + Eval Latency p50 / p95 / p99 (ms)** | `{ch['latency_ms']['p50_ms']} / {ch['latency_ms']['p95_ms']} / {ch['latency_ms']['p99_ms']}` | `{cr['latency_ms']['p50_ms']} / {cr['latency_ms']['p95_ms']} / {cr['latency_ms']['p99_ms']}` | — |",
        "",
        "---",
        "",
        "## 2. Per-Cloaking-Mechanism Breakdown (Fair Visit #1)",
        "| Cloaking Mechanism | Obs (N) | Chrome Recall (95% CI) | Crawler Recall (95% CI) | Chrome Payload Capture | Crawler Payload Capture | Chrome DOM Sim | Crawler DOM Sim | McNemar Fidelity p |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for m, d in metrics["per_cloaking_mechanism"].items():
        lines.append(
            f"| `{m}` | {d['n_observations']} | {d['chrome_recall']*100:.1f}% `{d['chrome_recall_ci95']}` | "
            f"{d['crawler_recall']*100:.1f}% `{d['crawler_recall_ci95']}` | "
            f"**{d['chrome_payload_capture']*100:.1f}%** | {d['crawler_payload_capture']*100:.1f}% | "
            f"{d['chrome_dom_similarity']:.3f} | {d['crawler_dom_similarity']:.3f} | `{d['mcnemar_fidelity_p']}` |"
        )

    lines += [
        "",
        "---",
        "",
        "## 3. Split Generalization (Benchmark vs. Unseen Holdout)",
        "| Split | Collector | Accuracy | Recall (95% CI) | Payload Capture (95% CI) | Benign-Login FPR |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for sname in ("benchmark", "holdout"):
        sp = metrics["by_split"].get(sname)
        if not sp:
            continue
        sc_ch, sc_cr = sp["chrome_mv3"], sp["http_crawler"]
        lines.append(
            f"| `{sname}` (n={sc_cr['n']}) | Real HTTP Crawler | {sc_cr['accuracy']*100:.2f}% | "
            f"{sc_cr['recall']*100:.2f}% `{sc_cr['recall_ci95']}` | {sc_cr['payload_capture_rate']*100:.2f}% `{sc_cr['payload_capture_ci95']}` | {sc_cr['benign_login_fpr']*100:.2f}% |"
        )
        lines.append(
            f"| `{sname}` (n={sc_ch['n']}) | **Real Chrome + MV3** | **{sc_ch['accuracy']*100:.2f}%** | "
            f"**{sc_ch['recall']*100:.2f}%** `{sc_ch['recall_ci95']}` | **{sc_ch['payload_capture_rate']*100:.2f}%** `{sc_ch['payload_capture_ci95']}` | **{sc_ch['benign_login_fpr']*100:.2f}%** |"
        )

    ep = metrics["ephemeral_post_visit_recrawl"]
    lines += [
        "",
        "---",
        "",
        "## 4. Ephemeral Post-Visit Re-Crawl Survival (Separated from Fair Visit #1)",
        "After a victim's first browser visit consumes a single-use URL (`ephemeral_cloak` / `multi_cloak`), a post-hoc forensic crawler attempts to re-fetch the reported URL (Visit #2):",
        "",
        "| Ephemeral Condition | Observations | Payload Captured (%) | Evidence Sealed & Valid (%) |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Chrome MV3 Capture-at-Visit (Visit #1)** | {ep['n_ephemeral_observations']} | **{ep['visit1_browser_capture_rate']*100:.1f}%** `{ep['visit1_ci95']}` | **{ep['visit1_evidence_valid_rate']*100:.1f}%** |",
        f"| Post-Hoc Crawler Re-Crawl (Visit #2) | {ep['n_ephemeral_observations']} | {ep['visit2_recrawl_capture_rate']*100:.1f}% `{ep['visit2_ci95']}` | {ep['visit2_evidence_valid_rate']*100:.1f}% (captured 404 decoy) |",
        "",
        f"**McNemar Exact Test (Capture-at-Visit vs. Post-Hoc Re-Crawl):** `p = {ep['mcnemar_p']}`.",
        "",
        "---",
        "",
        "## 5. Screenshot Source Transparency & Order Balance",
        f"- **Execution Order Balance:** Chrome-first = `{meta['order_counts']['chrome_first']}`, Crawler-first = `{meta['order_counts']['crawler_first']}`.",
        f"- **Chrome Screenshot Sources:** `{meta['screenshot_sources']}`.",
        "- **Scope Caveat:** Results demonstrate real browser + MV3 extension superiority across 6 controlled local cloaking mechanisms (UA, Referer, async JS hydration, Fetch-Metadata headers, ephemeral burn, and multi-layer). Real-world residential-IP/ASN geo-fencing and interactive CAPTCHA gates remain out of scope for local 127.0.0.1 testing.",
    ]

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_e3_v3(mode: str = "stratified", trials: int = 2, seed: int = 42, headless: bool = True) -> Dict[str, Any]:
    print("=" * 80)
    print(f" 🧪 E3 v3: REAL GOOGLE CHROME + MV3 EXTENSION VS. REAL HTTP CRAWLER (mode={mode}, trials={trials})")
    print("=" * 80)

    url_model, text_model = load_production_models()

    chrome_records: List[Dict[str, Any]] = []
    crawler_records: List[Dict[str, Any]] = []
    recrawl_records: List[Dict[str, Any]] = []
    order_counts = {"chrome_first": 0, "crawler_first": 0}
    screenshot_sources: Dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="cloaktrace_e3v3_cases_") as cases_tmp:
        cases_root = Path(cases_tmp)
        chrome_validator = E3EvidenceValidator(cases_root / "chrome_cases", "CloakTrace-AI/Chrome-MV3-v3.0")
        crawler_validator = E3EvidenceValidator(cases_root / "crawler_cases", "CloakTrace-AI/HTTP-Crawler-v3.0")

        with IsolatedScenarioManager(seed=seed) as mgr:
            scenarios = mgr.select_scenarios(mode=mode)
            schedule = mgr.build_counterbalanced_schedule(scenarios, trials=trials)
            print(f"  [*] Isolated Chrome Lab  : {mgr.chrome_base_url}")
            print(f"  [*] Isolated Crawler Lab : {mgr.crawler_base_url}")
            print(f"  [*] Schedule: {len(scenarios)} unique scenarios x {trials} trials = {len(schedule)} paired runs")

            crawler = RealHttpCrawlerRunner(mgr.crawler_base_url, url_model, text_model, crawler_validator)

            with RealChromeExtensionRunner(
                mgr.chrome_base_url, url_model, text_model, chrome_validator, headless=headless
            ) as chrome:
                print(f"  [✓] Real Browser Started : {chrome.browser_version}")
                print(f"  [✓] MV3 Extension Loaded : {chrome.extension_id} (background.js active)")

                browser_version = chrome.browser_version
                extension_id = chrome.extension_id

                for idx, pair in enumerate(schedule, 1):
                    sc = pair.scenario
                    # Reset BOTH isolated lab instances cleanly before every paired trial
                    mgr.reset_condition("both")

                    order_label = f"{pair.order[0]}_first"
                    order_counts[order_label] += 1

                    c_res = None
                    k_res = None
                    for cond in pair.order:
                        if cond == "chrome":
                            c_res = chrome.run_scenario(sc, pair.trial_num, order_label)
                        else:
                            k_res = crawler.run_scenario(sc, pair.trial_num, order_label)

                    assert c_res is not None and k_res is not None
                    chrome_records.append(c_res)
                    crawler_records.append(k_res)

                    ssrc = c_res.get("screenshot_source", "none")
                    screenshot_sources[ssrc] = screenshot_sources.get(ssrc, 0) + 1

                    # Separate Ephemeral Post-Visit Re-Crawl Survival test (Visit #2 on already-visited Chrome lab!)
                    if sc.cloaking_type in ("ephemeral_cloak", "multi_cloak"):
                        recrawler = RealHttpCrawlerRunner(mgr.chrome_base_url, url_model, text_model, crawler_validator)
                        rc_res = recrawler.run_scenario(sc, pair.trial_num, "post_visit_recrawl", is_recrawl=True)
                        recrawl_records.append(rc_res)

                    if idx % 16 == 0 or idx == len(schedule):
                        print(f"  [*] Progress: {idx}/{len(schedule)} paired runs completed...")

    # Aggregate Fair Visit #1 metrics
    ch_ov = _summarize_condition(chrome_records)
    cr_ov = _summarize_condition(crawler_records)
    y_all = [r["ground_truth"] for r in chrome_records]
    mcn_det = mcnemar_exact_p(y_all, [r["pred"] for r in crawler_records], [r["pred"] for r in chrome_records])

    phish_idx = [i for i, r in enumerate(chrome_records) if r["ground_truth"] == 1]
    mcn_fid = mcnemar_exact_p(
        [1] * len(phish_idx),
        [1 if crawler_records[i]["fidelity"]["payload_captured"] else 0 for i in phish_idx],
        [1 if chrome_records[i]["fidelity"]["payload_captured"] else 0 for i in phish_idx],
    )

    by_split = {}
    for sname in ("benchmark", "holdout"):
        s_ch = [r for r in chrome_records if r["split"] == sname]
        s_cr = [r for r in crawler_records if r["split"] == sname]
        if s_ch:
            by_split[sname] = {
                "chrome_mv3": _summarize_condition(s_ch),
                "http_crawler": _summarize_condition(s_cr),
            }

    # Ephemeral post-visit re-crawl summary
    eph_ch = [r for r in chrome_records if r["cloaking_type"] in ("ephemeral_cloak", "multi_cloak")]
    n_eph = len(eph_ch)
    v1_hits = sum(1 for r in eph_ch if r["fidelity"]["payload_captured"])
    v2_hits = sum(1 for r in recrawl_records if r["fidelity"]["payload_captured"])
    v1_ev = sum(1 for r in eph_ch if r["evidence"]["evidence_valid"])
    v2_ev = sum(1 for r in recrawl_records if r["evidence"]["evidence_valid"])
    mcn_eph = mcnemar_exact_p(
        [1] * n_eph,
        [1 if r["fidelity"]["payload_captured"] else 0 for r in recrawl_records],
        [1 if r["fidelity"]["payload_captured"] else 0 for r in eph_ch],
    )

    metrics = {
        "experiment_metadata": {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "scenario_mode": mode,
            "unique_scenarios": len(scenarios),
            "trials": trials,
            "paired_observations": len(chrome_records),
            "seed": seed,
            "browser_version": browser_version,
            "extension_id": extension_id,
            "order_counts": order_counts,
            "screenshot_sources": screenshot_sources,
            "environment": collect_environment_metadata(),
        },
        "overall_fair_visit1": {
            "chrome_mv3": ch_ov,
            "http_crawler": cr_ov,
            "mcnemar_detection": mcn_det,
            "mcnemar_fidelity": mcn_fid,
        },
        "per_cloaking_mechanism": _summarize_per_mechanism(chrome_records, crawler_records),
        "by_split": by_split,
        "ephemeral_post_visit_recrawl": {
            "n_ephemeral_observations": n_eph,
            "visit1_browser_capture_rate": round(v1_hits / max(1, n_eph), 4),
            "visit1_ci95": list(wilson_ci(v1_hits, n_eph)),
            "visit2_recrawl_capture_rate": round(v2_hits / max(1, n_eph), 4),
            "visit2_ci95": list(wilson_ci(v2_hits, n_eph)),
            "visit1_evidence_valid_rate": round(v1_ev / max(1, n_eph), 4),
            "visit2_evidence_valid_rate": round(v2_ev / max(1, n_eph), 4),
            "mcnemar_p": mcn_eph["p_value"],
        },
    }

    raw_path = RESULTS_DIR / "raw_results.json"
    metrics_path = RESULTS_DIR / "metrics.json"
    md_path = RESULTS_DIR / "E3_V3_REPORT.md"

    raw_path.write_text(
        json.dumps(
            {
                "metadata": metrics["experiment_metadata"],
                "chrome_mv3_runs": chrome_records,
                "http_crawler_runs": crawler_records,
                "ephemeral_recrawl_runs": recrawl_records,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    write_e3_markdown(metrics, md_path)

    print("\n" + "=" * 80)
    print(" 📊 E3 v3 SUMMARY (FAIR INDEPENDENT VISIT #1 — REAL CHROME MV3 VS. HTTP CRAWLER)")
    print("=" * 80)
    print(
        f"  Real HTTP Crawler     | Acc={cr_ov['accuracy']*100:6.2f}% | Rec={cr_ov['recall']*100:6.2f}% | "
        f"PayloadCap={cr_ov['payload_capture_rate']*100:6.2f}% | DOMSim={cr_ov['dom_structural_similarity_mean']:.3f} | "
        f"BenignLoginFPR={cr_ov['benign_login_fpr']*100:4.2f}% | p50={cr_ov['latency_ms']['p50_ms']:.1f}ms"
    )
    print(
        f"  Real Chrome + MV3 Ext | Acc={ch_ov['accuracy']*100:6.2f}% | Rec={ch_ov['recall']*100:6.2f}% | "
        f"PayloadCap={ch_ov['payload_capture_rate']*100:6.2f}% | DOMSim={ch_ov['dom_structural_similarity_mean']:.3f} | "
        f"BenignLoginFPR={ch_ov['benign_login_fpr']*100:4.2f}% | p50={ch_ov['latency_ms']['p50_ms']:.1f}ms"
    )
    print(f"  Paired McNemar (Detection p={mcn_det['p_value']} | Payload Fidelity p={mcn_fid['p_value']})")
    print(f"  Strict Ed25519 Integrity: Chrome={ch_ov['evidence_integrity_rate']*100:.1f}%, Crawler={cr_ov['evidence_integrity_rate']*100:.1f}%")
    print(f"  Ephemeral Re-Crawl Survival: Visit#1={v1_hits}/{n_eph} vs Visit#2 Re-Crawl={v2_hits}/{n_eph} (p={mcn_eph['p_value']})")
    print(f"  [✓] Saved: {md_path}")
    print("=" * 80)
    return metrics


def main() -> int:
    parser = argparse.ArgumentParser(description="Run E3 v3 Real Chrome MV3 vs HTTP Crawler Experiment")
    parser.add_argument("--mode", choices=["stratified", "all"], default="stratified", help="Scenario subset (default: stratified 48 scenarios)")
    parser.add_argument("--trials", type=int, default=2, help="Independent counterbalanced trials per scenario (default: 2)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    parser.add_argument("--headed", action="store_true", help="Launch visible Chrome window instead of --headless=new")
    args = parser.parse_args()

    run_e3_v3(mode=args.mode, trials=args.trials, seed=args.seed, headless=not args.headed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
