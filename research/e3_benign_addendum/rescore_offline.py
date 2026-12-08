#!/usr/bin/env python3
"""
E3 v3.3-benign — Offline Re-Scoring Verification Script
=======================================================
Loads the exact shipped production models via load_production_models(), reads EVERY
persisted HTML file for Set L and Set R from disk (zero network, zero Chrome),
re-runs parse_dom_signals() -> evaluate_page_decision(), and compares against every
recorded prediction and score. Lists every difference (if any) and by how much.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_addendum"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import parse_dom_signals
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models


def rescore_all_persisted_html() -> Dict[str, Any]:
    url_model, text_model = load_production_models()
    summary: Dict[str, Any] = {"sets": {}, "total_checked": 0, "total_diffs": 0, "diffs": []}

    for set_name, json_file in (("set_l", "set_l_results.json"), ("set_r", "set_r_results.json")):
        recs = json.loads((RESULTS_DIR / json_file).read_text(encoding="utf-8"))
        n_checked = 0
        n_diffs = 0
        for r in recs:
            html_path = ROOT_DIR / r["persisted_files"]["html"]
            html = html_path.read_text(encoding="utf-8", errors="replace")
            dom = parse_dom_signals(html, page_domain=r["domain"])
            new_dec = evaluate_page_decision(
                r["url"], r["domain"], dom, url_model, text_model,
                use_dom_nlp=True, use_forensics=True,
            )
            old_dec = r["chrome_decision"]
            n_checked += 1
            if new_dec != old_dec:
                n_diffs += 1
                delta = {
                    k: (new_dec.get(k) - old_dec.get(k))
                    if isinstance(new_dec.get(k), (int, float)) and isinstance(old_dec.get(k), (int, float))
                    else (old_dec.get(k), new_dec.get(k))
                    for k in sorted(set(old_dec) | set(new_dec))
                    if new_dec.get(k) != old_dec.get(k)
                }
                summary["diffs"].append({
                    "set": set_name,
                    "page_id": r["page_id"],
                    "domain": r["domain"],
                    "recorded": old_dec,
                    "rescored": new_dec,
                    "delta": delta,
                })
        summary["sets"][set_name] = {"checked": n_checked, "diffs": n_diffs}
        summary["total_checked"] += n_checked
        summary["total_diffs"] += n_diffs

    return summary


def main() -> None:
    res = rescore_all_persisted_html()
    print(f"[rescore_offline] Total persisted HTML pages re-scored: {res['total_checked']} | Total diffs: {res['total_diffs']}")
    for sname, sinfo in res["sets"].items():
        print(f"  {sname}: checked={sinfo['checked']}, diffs={sinfo['diffs']}")
    for d in res["diffs"][:20]:
        print("  DIFF:", d)
    if res["total_diffs"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
