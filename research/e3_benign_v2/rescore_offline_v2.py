#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — Offline Re-Scoring Verification Script
==============================================================
Re-scores EVERY persisted HTML file in held-out Set R-v2 using BOTH:
  - classifier_v1 (shipped unmodified evaluate_page_decision)
  - classifier_v2 (isolated 4-rule evaluate_page_decision_v2)
with the bundled production .pkl models (zero network, zero Chrome), and reports
exact agreement or lists every difference and by how much.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_v2"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from research.cloaking_lab import parse_dom_signals
from research.e3_benign_v2.classifier_v2.rules_v2 import evaluate_page_decision_v2
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models


def rescore_all_heldout_v2() -> Dict[str, Any]:
    url_model, text_model = load_production_models()
    recs = json.loads((RESULTS_DIR / "set_r_v2_results.json").read_text(encoding="utf-8"))

    n_checked = 0
    v1_diffs = []
    v2_diffs = []
    for r in recs:
        html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        dom = parse_dom_signals(html, page_domain=r["domain"])
        new_v1 = evaluate_page_decision(r["url"], r["domain"], dom, url_model, text_model, use_dom_nlp=True, use_forensics=True)
        new_v2 = evaluate_page_decision_v2(
            r["url"], r["domain"], dom, url_model, text_model, html_source=html, use_dom_nlp=True, use_forensics=True
        )
        n_checked += 1
        if new_v1 != r["v1_decision"]:
            v1_diffs.append({"page_id": r["page_id"], "recorded": r["v1_decision"], "rescored": new_v1})
        if new_v2 != r["v2_decision"]:
            v2_diffs.append({"page_id": r["page_id"], "recorded": r["v2_decision"], "rescored": new_v2})

    return {
        "n_checked": n_checked,
        "v1_diffs_count": len(v1_diffs),
        "v2_diffs_count": len(v2_diffs),
        "v1_diffs": v1_diffs,
        "v2_diffs": v2_diffs,
    }


def main() -> None:
    res = rescore_all_heldout_v2()
    print(f"[rescore_offline_v2] Checked={res['n_checked']} | v1_diffs={res['v1_diffs_count']} | v2_diffs={res['v2_diffs_count']}")
    for d in (res["v1_diffs"] + res["v2_diffs"])[:20]:
        print("  DIFF:", d)
    if res["v1_diffs_count"] > 0 or res["v2_diffs_count"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
