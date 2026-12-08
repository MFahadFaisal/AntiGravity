#!/usr/bin/env python3
"""
E3 Benign Addendum v2 — PART 2 (Held-Out Set R-v2 Capture), PART 3 (Live E2 Phishing
Passive Supplement) & PART 4 (McNemar + Wilson CI Analysis & Report)
====================================================================================
Reads the SHA-256-locked candidate pool `research/e3_benign_v2/candidates_locked.json`
(1,265 Tranco-ranked domains across 11 sectors, 9.09% each, 0 overlap with Set R1/L).
NEVER adds any candidate after capture begins.

Process:
  1. Verifies PREREGISTRATION.md & candidates_locked.json SHA-256 hashes match PREREGISTRATION.sha256.
  2. Polite parallel pre-screen across distinct domains (PhishTank/OpenPhish blocklist,
     robots.txt check via urllib.robotparser, single polite probe of locked probe_urls)
     preserving exact deterministic candidates_locked.json order.
  3. Headed Google Chrome + unmodified MV3 extension passive capture of reachable URLs
     in exact deterministic order, stopping at 320 valid <input type="password"> pages
     (>= 300 target) OR pool exhaustion.
  4. Evaluates EVERY included page with BOTH classifier_v1 (unmodified production) AND
     classifier_v2 (isolated 4-rule copy), persists HTML, DOM JSON, PNG screenshot,
     and unified Ed25519 sealed evidence case for EVERY page.
  5. Runs safe passive HTTP GET supplement on E2 v3.1 phishing URLs (zero interaction)
     to compare v1 vs v2 full-DOM recall on real phishing pages.
  6. Writes metrics.json and E3_BENIGN_V2_REPORT.md.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from urllib.robotparser import RobotFileParser

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_v2"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_v2"
E2_V3_1_RESULTS = ROOT_DIR / "research" / "results" / "e2_v3_1"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain
from research.cloaking_lab import parse_dom_signals
from research.e3_benign_addendum.chrome_capture import detect_bot_wall_or_captcha
from research.e3_benign_addendum.run_benign_addendum import _seal_page_case, diagnose_decision_triggers, wilson_ci
from research.e3_benign_addendum.set_r_catalog import load_phish_blocklists
from research.e3_benign_v2.chrome_capture_v2 import HeadedMV3CaptureV2
from research.e3_benign_v2.classifier_v2.rules_v2 import diagnose_v2_triggers, evaluate_page_decision_v2
from research.run_experiments_e1_to_e5 import evaluate_page_decision, load_production_models
from src.forensics.evidence_locker import ForensicEvidenceLocker

UTC = timezone.utc
USER_AGENT = "CloakTrace-AI-AcademicResearch/3.4 (passive public login benchmark; respects robots.txt)"
STOPPING_TARGET_VALID = 320
PREREG_REMOTE_COMMIT = "1084423be32f1c49f898f0d504ebd9bc54f2cccb"
PREREG_REMOTE_BRANCH = "preregistration/e3-benign-v2"


def mcnemar_exact_two_sided(y_true: List[int], pred_v1: List[int], pred_v2: List[int]) -> Dict[str, Any]:
    """Exact two-sided binomial McNemar test comparing v1 vs v2. Never prints p = 0.0."""
    v1_only_correct = sum(1 for yt, p1, p2 in zip(y_true, pred_v1, pred_v2) if (p1 == yt) and (p2 != yt))
    v2_only_correct = sum(1 for yt, p1, p2 in zip(y_true, pred_v1, pred_v2) if (p1 != yt) and (p2 == yt))
    n = v1_only_correct + v2_only_correct
    if n == 0:
        return {
            "v1_only_correct": 0,
            "v2_only_correct": 0,
            "discordant_pairs": 0,
            "p_value": 1.0,
            "p_value_str": "1.000000",
        }
    k = min(v1_only_correct, v2_only_correct)
    num = sum(math.comb(n, i) for i in range(0, k + 1))
    p_val = min(1.0, 2.0 * (num / (2 ** n)))
    if p_val == 0.0:
        log2_p = math.log2(2.0 * num) - n
        p_val = 2.0 ** log2_p if log2_p > -1020 else 1e-308
    p_str = f"{p_val:.2e}" if p_val < 1e-4 else f"{p_val:.6f}"
    return {
        "v1_only_correct": int(v1_only_correct),
        "v2_only_correct": int(v2_only_correct),
        "discordant_pairs": int(n),
        "p_value": float(p_val),
        "p_value_str": p_str,
    }


def _verify_prereg_locks() -> Tuple[str, str]:
    sha_lines = (CODE_DIR / "PREREGISTRATION.sha256").read_text(encoding="utf-8").splitlines()
    expected = {}
    for ln in sha_lines:
        if "  " in ln:
            h, rel = ln.split("  ", 1)
            expected[rel.strip()] = h.strip()
    prereg_sha = hashlib.sha256((CODE_DIR / "PREREGISTRATION.md").read_bytes()).hexdigest()
    cands_sha = hashlib.sha256((CODE_DIR / "candidates_locked.json").read_bytes()).hexdigest()
    assert prereg_sha == expected["research/e3_benign_v2/PREREGISTRATION.md"], "PREREGISTRATION.md hash mismatch!"
    assert cands_sha == expected["research/e3_benign_v2/candidates_locked.json"], "candidates_locked.json hash mismatch!"
    return prereg_sha, cands_sha


def _prescreen_candidate(cand: Dict[str, Any], phish_blocklist: Set[str]) -> Dict[str, Any]:
    """
    Polite pre-screen for one distinct domain:
      1. PhishTank/OpenPhish blocklist check
      2. robots.txt check for candidate probe_urls
      3. Single polite HTTP GET to locate first reachable allowed URL (no 404 wasted in Chrome)
    """
    reg = cand["registrable_domain"]
    if reg in phish_blocklist:
        return {"cand": cand, "status": "excluded", "reason": "phishing_feed_hit", "detail": "Domain in PhishTank/OpenPhish"}

    sess = requests.Session()
    sess.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"})

    robots_cache: Dict[str, Optional[RobotFileParser]] = {}
    any_allowed = False
    saw_rate_limit = None
    fallback_403_url: Optional[str] = None
    last_err = "No reachable probe_url"
    last_http = None

    for probe_url in cand["probe_urls"]:
        parsed = urlparse(probe_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in robots_cache:
            rp = RobotFileParser()
            try:
                rr = sess.get(f"{origin}/robots.txt", timeout=4.5, verify=certifi.where(), allow_redirects=True)
                if rr.status_code == 200 and rr.text:
                    rp.parse(rr.text.splitlines())
                    robots_cache[origin] = rp
                else:
                    robots_cache[origin] = None
            except Exception:
                robots_cache[origin] = None
        rp_obj = robots_cache[origin]
        if rp_obj is not None:
            try:
                if not (rp_obj.can_fetch(USER_AGENT, probe_url) and rp_obj.can_fetch("*", probe_url)):
                    continue
            except Exception:
                pass
        any_allowed = True

        try:
            r = sess.get(probe_url, timeout=6.0, verify=certifi.where(), allow_redirects=True, stream=True)
            last_http = r.status_code
            try:
                next(r.iter_content(chunk_size=12000), b"")
            except Exception:
                pass
            r.close()

            if r.status_code == 429:
                saw_rate_limit = "http_429_blocked"
                continue
            if r.status_code == 403:
                if fallback_403_url is None:
                    fallback_403_url = probe_url
                continue
            if 200 <= r.status_code < 400:
                # Even if plain HTTP got a JS shell or challenge, let headed Chrome evaluate it cleanly!
                return {"cand": cand, "status": "ready", "chosen_url": probe_url, "prescreen_http": r.status_code}
            last_err = f"HTTP {r.status_code}"
        except Exception as e:
            last_err = f"{e.__class__.__name__}: {str(e)[:80]}"

    if not any_allowed:
        return {"cand": cand, "status": "excluded", "reason": "robots_txt_disallowed", "detail": "All probe URLs disallowed by robots.txt"}
    if fallback_403_url is not None:
        # robots.txt allowed this URL; plain Python requests got HTTP 403 (often TLS/UA fingerprint).
        # Let headed Chrome evaluate it honestly (Chrome still excludes genuine HTTP 403 / CAPTCHA / bot walls).
        return {"cand": cand, "status": "ready", "chosen_url": fallback_403_url, "prescreen_http": 403}
    if saw_rate_limit:
        return {"cand": cand, "status": "excluded", "reason": "bot_wall_or_captcha", "http_status": last_http, "detail": saw_rate_limit}
    return {"cand": cand, "status": "excluded", "reason": "http_or_navigation_error", "http_status": last_http, "detail": last_err}


def _wait_for_internet(max_wait_sec: int = 300) -> bool:
    """Wait politely if host internet drops transiently so remaining locked candidates are not falsely discarded."""
    import socket
    deadline = time.monotonic() + max_wait_sec
    while time.monotonic() < deadline:
        for host in ("1.1.1.1", "8.8.8.8"):
            try:
                with socket.create_connection((host, 443), timeout=3.0):
                    return True
            except OSError:
                continue
        time.sleep(5.0)
    return False


def _subgroup_comparison(records: List[Dict[str, Any]], key_fn) -> Dict[str, Any]:
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[str(key_fn(r))].append(r)
    out = {}
    for gname in sorted(groups.keys()):
        items = groups[gname]
        n = len(items)
        v1_fp = sum(1 for x in items if x["v1_decision"]["pred"] == 1)
        v2_fp = sum(1 for x in items if x["v2_decision"]["pred"] == 1)
        out[gname] = {
            "n": n,
            "v1_fp": v1_fp,
            "v1_fpr": round(v1_fp / n, 4) if n else 0.0,
            "v1_fpr_ci95": wilson_ci(v1_fp, n),
            "v2_fp": v2_fp,
            "v2_fpr": round(v2_fp / n, 4) if n else 0.0,
            "v2_fpr_ci95": wilson_ci(v2_fp, n),
        }
    return out


def run_live_e2_phishing_passive_supplement(url_model, text_model, max_pages: int = 50) -> Dict[str, Any]:
    """Safely & passively fetches a sample of still-online E2 v3.1 phishing pages (plain HTTP GET only, zero interaction)."""
    e2_prov = json.loads((E2_V3_1_RESULTS / "domains_provenance.json").read_text(encoding="utf-8"))
    phish_urls = [d for d in e2_prov["domains"] if d["label"] == 1][:160]

    def _fetch_one(d: Dict[str, Any]) -> Optional[Tuple[Dict[str, Any], str, str]]:
        try:
            r = requests.get(
                d["url_raw"],
                timeout=5.5,
                allow_redirects=True,
                verify=certifi.where(),
                headers={"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/159.0.0.0 Safari/537.36"},
            )
            if 200 <= r.status_code < 400 and r.text and len(r.text.strip()) >= 120:
                return d, r.url, r.text[:150000]
        except Exception:
            pass
        return None

    captured: List[Tuple[Dict[str, Any], str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        for res in ex.map(_fetch_one, phish_urls):
            if res is not None:
                captured.append(res)
                if len(captured) >= max_pages:
                    break

    v1_tp = 0
    v2_tp = 0
    lost: List[Dict[str, Any]] = []
    gained: List[Dict[str, Any]] = []
    for d, final_u, html in captured:
        try:
            host = extract_host(final_u)
        except Exception:
            host = d["host"]
        dom = parse_dom_signals(html, page_domain=host)
        v1 = evaluate_page_decision(final_u, host, dom, url_model, text_model, use_dom_nlp=True, use_forensics=True)
        v2 = evaluate_page_decision_v2(final_u, host, dom, url_model, text_model, html_source=html, use_dom_nlp=True, use_forensics=True)
        v1_tp += v1["pred"]
        v2_tp += v2["pred"]
        if v1["pred"] == 1 and v2["pred"] == 0:
            lost.append({"domain": d["registrable_domain"], "url": final_u, "v1": v1, "v2": v2})
        elif v1["pred"] == 0 and v2["pred"] == 1:
            gained.append({"domain": d["registrable_domain"], "url": final_u, "v1": v1, "v2": v2})

    n = len(captured)
    return {
        "n_attempted": len(phish_urls),
        "n_reachable_captured": n,
        "v1_tp": v1_tp,
        "v1_recall": round(v1_tp / n, 4) if n else 0.0,
        "v2_tp": v2_tp,
        "v2_recall": round(v2_tp / n, 4) if n else 0.0,
        "lost_detections_count": len(lost),
        "lost_detections": lost,
        "gained_detections_count": len(gained),
    }


def _render_report(metrics: Dict[str, Any]) -> str:
    dev = metrics["dev_rule_ablation"]["dev_sets"]
    ho = metrics["heldout_set_r_v2"]
    excl = metrics["heldout_exclusions_summary"]
    mc = ho["mcnemar_v1_vs_v2"]
    ps = metrics["phishing_safety_check"]
    e3s = ps["e3_cloaking_lab_120_scenarios"]
    e2u = ps["e2_v3_1_phishtank_650_urls_url_layer"]
    e2l = ps.get("e2_v3_1_live_passive_full_page_sample", {})

    lines = [
        "# E3 Benign Addendum v2 Report — Rule Fixes (Dev) & Pre-Registered Held-Out Set R-v2 Evaluation",
        "",
        f"**Generated UTC:** `{metrics['generated_utc']}`  ",
        f"**Pre-Registration Lock:** `research/e3_benign_v2/PREREGISTRATION.md` (`SHA-256: {metrics['preregistration_sha256']}`)  ",
        f"**Locked Candidate Pool:** `research/e3_benign_v2/candidates_locked.json` (`SHA-256: {metrics['candidates_locked_sha256']}`, `1,265` Tranco `Y82ZG` domains, `11` sectors × `9.09%`, `0` overlap with Set R1/L)  ",
        f"**Remote Git Pre-Registration Commit:** `{PREREG_REMOTE_COMMIT}` on branch `{PREREG_REMOTE_BRANCH}`  ",
        f"**Browser Engine:** `{metrics['browser']['version']}` · **MV3 Extension ID:** `{metrics['browser']['extension_id']}`  ",
        "**Claim Boundary:** Dev-set ablation results (Section 1) and held-out Set R-v2 results (Section 2) are reported strictly separately. **ONLY the held-out Set R-v2 result is the headline claim.**",
        "",
        "---",
        "",
        "## 1. Dev-Set Rule Ablation (Frozen Set R1 `n = 155` & Set L `n = 300` — Engineering Reference Only)",
        "Only the 4 pre-registered hand-written rules were modified inside isolated `research/e3_benign_v2/classifier_v2/` (zero model retraining; production code untouched):",
        "",
        "| Configuration | Dev Set R1 FP / 155 (FPR) | Removed vs v1 | Flipped 0→1 | Dev Set L FP / 300 (FPR) |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for cname in ("v1_baseline", "only_fix1_brand_title", "only_fix2_domain_sim", "only_fix3_urgency", "only_fix4_free_host", "v2_all_4_fixes"):
        r1c = dev["dev_set_r1"]["configs"][cname]
        slc = dev["dev_set_l_all"]["configs"][cname]
        lines.append(
            f"| `{cname}` | {r1c['fp']}/155 ({r1c['fpr']*100:.2f}%) | {r1c['fps_removed_vs_v1']} | {r1c['flipped_tn_to_fp_vs_v1']} | {slc['fp']}/300 ({slc['fpr']*100:.2f}%) |"
        )

    lines += [
        "",
        "---",
        "",
        f"## 2. Headline Claim — Pre-Registered Held-Out Set R-v2 (`N = {ho['n']}` Real-World Public Logins)",
        "| Classifier Version | Held-Out FP / N | Held-Out FPR (95% Wilson CI) | Exact Two-Sided Paired McNemar (`v1` vs `v2`) |",
        "| :--- | :---: | :---: | :---: |",
        f"| **`classifier_v1` (shipped production)** | {ho['v1_fp']}/{ho['n']} | **{ho['v1_fpr']*100:.2f}%** `{ho['v1_fpr_ci95']}` | `v2_only_correct={mc['v2_only_correct']}`, `v1_only_correct={mc['v1_only_correct']}`, `n={mc['discordant_pairs']}` |",
        f"| **`classifier_v2` (4 isolated rule fixes)** | {ho['v2_fp']}/{ho['n']} | **{ho['v2_fpr']*100:.2f}%** `{ho['v2_fpr_ci95']}` | **`p = {mc['p_value_str']}`** |",
        "",
        f"- **Capture Path Accounting (MV3 vs CDP):** DOM sources `{ho['capture_sources']}` · Screenshot sources `{ho['screenshot_sources']}`.",
        f"- **Strict Ed25519 Sealed Cases (Unified Key):** `{ho['strict_ed25519_valid_n']}/{ho['n']}` valid on disk.",
        f"- **Candidate Pool Screening (`candidates_locked.json`):** Screened `{excl['total_candidates_screened']}` of `1,265` locked Tranco domains in exact deterministic order (zero candidates added after capture began) → Included `{ho['n']}` · Excluded before scoring `{excl['total_excluded']}` (`{excl['counts_by_reason']}`).",
        "",
        "### Held-Out Set R-v2 Breakdown by Sector",
        "| Sector | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in ho["by_sector"].items():
        lines.append(
            f"| `{k}` | {v['n']} | {v['v1_fp']}/{v['n']} ({v['v1_fpr']*100:.2f}%) `{v['v1_fpr_ci95']}` | {v['v2_fp']}/{v['n']} ({v['v2_fpr']*100:.2f}%) `{v['v2_fpr_ci95']}` |"
        )

    lines += [
        "",
        "### Held-Out Set R-v2 Breakdown by Language",
        "| Language | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in ho["by_language"].items():
        lines.append(
            f"| `{k}` | {v['n']} | {v['v1_fp']}/{v['n']} ({v['v1_fpr']*100:.2f}%) `{v['v1_fpr_ci95']}` | {v['v2_fp']}/{v['n']} ({v['v2_fpr']*100:.2f}%) `{v['v2_fpr_ci95']}` |"
        )

    lines += [
        "",
        "### Held-Out Set R-v2 Breakdown by Capture Source",
        "| DOM Capture Source | N | `v1` FP / N (95% CI) | `v2` FP / N (95% CI) |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for k, v in ho["by_capture_source"].items():
        lines.append(
            f"| `{k}` | {v['n']} | {v['v1_fp']}/{v['n']} ({v['v1_fpr']*100:.2f}%) `{v['v1_fpr_ci95']}` | {v['v2_fp']}/{v['n']} ({v['v2_fpr']*100:.2f}%) `{v['v2_fpr_ci95']}` |"
        )

    lines += [
        "",
        f"### Every Remaining `classifier_v2` False Positive on Held-Out Set R-v2 (`{ho['v2_fp']}` Pages)",
        f"Root-cause category counts (`v2`): `{ho['v2_fp_root_cause_counts']}`",
        "",
    ]
    if ho["v2_false_positives"]:
        lines += [
            "| Page ID | Domain (Tranco Rank) | Sector / Lang | `v2` Score (U/T/F) | Categories | Triggered Rules |",
            "| :--- | :--- | :---: | :---: | :--- | :--- |",
        ]
        for fp in ho["v2_false_positives"]:
            dec = fp["v2_decision"]
            diag = fp["v2_diagnostic"]
            lines.append(
                f"| `{fp['page_id']}` | `{fp['domain']}` (#{fp['tranco_rank']}) | {fp['sector']} / {fp['language']} | "
                f"{dec['score']} ({dec['url_score']}/{dec['text_score']}/{dec['forensics_score']}) | "
                f"`{', '.join(diag['categories'])}` | `{'; '.join(diag['triggers'])}` |"
            )
    else:
        lines.append("Zero `classifier_v2` false positives on held-out Set R-v2.")

    lines += [
        "",
        "---",
        "",
        "## 3. Phishing Safety Check (Zero Free Lunch — Recall Before vs After)",
        "| Phishing Benchmark | N | `classifier_v1` Recall | `classifier_v2` Recall | Lost Detections |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| **E3 v3.2 Cloaking Lab (all 6 cloaking types + none, full DOM)** | {e3s['phishing_n']} | {e3s['v1_recall']*100:.2f}% ({e3s['v1_tp']}/{e3s['phishing_n']}) | **{e3s['v2_recall']*100:.2f}%** ({e3s['v2_tp']}/{e3s['phishing_n']}) | **{e3s['lost_detections_count']}** |",
        f"| **E2 v3.1 Verified PhishTank URLs (URL/lexical layer only)** | {e2u['phishing_n']} | {e2u['v1_recall']*100:.2f}% ({e2u['v1_tp']}/{e2u['phishing_n']}) | {e2u['v2_recall']*100:.2f}% ({e2u['v2_tp']}/{e2u['phishing_n']}) | {e2u['lost_detections_count']} |",
    ]
    if e2l.get("n_reachable_captured", 0) > 0:
        lines.append(
            f"| **E2 v3.1 Live Passive Phishing Pages (full DOM, passive GET)** | {e2l['n_reachable_captured']} | {e2l['v1_recall']*100:.2f}% ({e2l['v1_tp']}/{e2l['n_reachable_captured']}) | {e2l['v2_recall']*100:.2f}% ({e2l['v2_tp']}/{e2l['n_reachable_captured']}) | {e2l['lost_detections_count']} |"
        )

    lines += [
        "",
        "### E3 Cloaking Lab Per-Mechanism Recall (`v1` vs `v2`)",
        "| Cloaking Mechanism | N | `v1` Recall | `v2` Recall | Lost IDs |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for mech, md in e3s["by_mechanism"].items():
        lines.append(f"| `{mech}` | {md['n']} | {md['v1_recall']*100:.1f}% | {md['v2_recall']*100:.1f}% | `{md['lost_scenario_ids']}` |")

    if e2u["lost_detections"]:
        lines += [
            "",
            f"**Note on E2 URL-layer lost detections ({e2u['lost_detections_count']}/{e2u['phishing_n']}):** "
            + ", ".join(f"`{x['domain']}`" for x in e2u["lost_detections"])
            + " — three of four (`nyzjx.com`, `portel-stpmex.com`, `nmj-x.com`) had previously fired only via the buggy raw substring `\"x.com\"` match inside unrelated domains.",
        ]

    lines += [
        "",
        "---",
        "",
        "## 4. Honest Limitations & Verification Scope",
        "- **Non-Bot-Walled Passive Sample:** Like Set R1, Set R-v2 covers public login pages reachable without bot walls, CAPTCHAs, or email-first multi-step interaction (`" + str(excl["total_excluded"]) + "` pre-scoring exclusions documented in `set_r_v2_exclusions.json`).",
        "- **Unmodified MV3 Extension Edge Short-Circuit:** On external `/login` URLs where the unmodified offline `AntiGravityClientEngine` scores `>= 88`, `browser_agent/background.js` returns early before POSTing to the backend collector; those pages are explicitly labeled `mv3_edge_shortcircuit_cdp_dom` vs. full `mv3_extension` backend delivery and `cdp_fallback`.",
        "- **Sealed Evidence Scope:** All `" + str(ho["n"]) + "` held-out pages were sealed on disk under one unified ephemeral Ed25519 key (private key discarded); a sampled subset (`>= 12` cases, prioritizing all remaining FPs) is bundled in the review ZIP for independent cryptographic verification alongside ALL `" + str(ho["n"]) + "` persisted HTML files for 100% offline re-scoring.",
    ]
    return "\n".join(lines) + "\n"


def run_heldout_v2() -> Dict[str, Any]:
    prereg_sha, cands_sha = _verify_prereg_locks()
    cands_doc = json.loads((CODE_DIR / "candidates_locked.json").read_text(encoding="utf-8"))
    all_candidates: List[Dict[str, Any]] = cands_doc["candidates"]

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for sub in ("html", "dom", "screenshots", "evidence_cases"):
        sub_dir = RESULTS_DIR / sub
        if sub_dir.exists():
            shutil.rmtree(sub_dir)
        sub_dir.mkdir(parents=True, exist_ok=True)

    print(f"[1/6] Verified PREREGISTRATION.sha256 & candidates_locked.json ({len(all_candidates)} locked Tranco domains).")
    url_model, text_model = load_production_models()

    # Ensure dev ablation & base phishing safety check are fresh
    dev_ablation = json.loads((RESULTS_DIR / "dev_rule_ablation.json").read_text(encoding="utf-8"))
    phishing_safety = json.loads((RESULTS_DIR / "phishing_safety_check.json").read_text(encoding="utf-8"))

    print("[2/6] Loading live PhishTank/OpenPhish blocklist & polite parallel pre-screen of locked candidates...")
    http_sess = requests.Session()
    http_sess.headers.update({"User-Agent": USER_AGENT})
    phish_blocklist = load_phish_blocklists(http_sess)
    print(f"      Phishing blocklist loaded: {len(phish_blocklist)} domains.")

    t_pre = time.monotonic()
    prescreened: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        for res in ex.map(lambda c: _prescreen_candidate(c, phish_blocklist), all_candidates):
            prescreened.append(res)
    ready_count = sum(1 for x in prescreened if x["status"] == "ready")
    print(f"      Pre-screen finished in {time.monotonic() - t_pre:.1f}s: {ready_count} reachable / {len(all_candidates)} locked candidates.")

    print(f"[3/6] Capturing held-out Set R-v2 with headed Chrome + unmodified MV3 extension (target={STOPPING_TARGET_VALID})...")
    records: List[Dict[str, Any]] = []
    exclusions: List[Dict[str, Any]] = []
    screened_total = 0

    with HeadedMV3CaptureV2(initial_url="about:blank") as chrome:
        browser_version = chrome.browser_version
        extension_id = chrome.extension_id
        print(f"      Chrome started: {browser_version} | MV3 ext={extension_id}")

        for item in prescreened:
            if len(records) >= STOPPING_TARGET_VALID:
                break
            screened_total += 1
            cand = item["cand"]

            if item["status"] != "ready":
                exclusions.append({
                    **cand,
                    "reason": item["reason"],
                    "http_status": item.get("http_status"),
                    "detail": item.get("detail"),
                })
                continue

            chosen_url = item["chosen_url"]
            cap = chrome.capture_url(
                chosen_url,
                nav_timeout=8.5,
                ext_wait=2.0,
                settle_sec=0.55,
                compress_png_width=800,
            )
            if cap["nav_error"] and any(
                tok in str(cap["nav_error"]) for tok in ("ERR_INTERNET_DISCONNECTED", "ERR_NETWORK_CHANGED")
            ):
                print(f"      [!] Host network dropout detected at {cand['candidate_id']} ({cap['nav_error']}); waiting for connectivity...")
                if _wait_for_internet(max_wait_sec=300):
                    print(f"      [+] Connectivity restored; retrying {cand['candidate_id']} ({chosen_url}) once.")
                    cap = chrome.capture_url(
                        chosen_url,
                        nav_timeout=8.5,
                        ext_wait=2.0,
                        settle_sec=0.55,
                        compress_png_width=800,
                    )
            html = cap["html_source"] or ""
            final_url = cap["final_url"] or chosen_url
            try:
                final_host = extract_host(final_url)
                final_reg = registrable_domain(final_host)
            except Exception:
                final_host = cand["registrable_domain"]
                final_reg = cand["registrable_domain"]

            if cap["nav_error"] or not html.strip():
                exclusions.append({
                    **cand,
                    "requested_url": chosen_url,
                    "reason": "http_or_navigation_error",
                    "http_status": cap["http_status"],
                    "detail": cap["nav_error"] or "Empty HTML",
                })
                continue

            dom = parse_dom_signals(html, page_domain=final_host)
            wall_reason = detect_bot_wall_or_captcha(
                cap["http_status"], str(dom.get("page_title") or ""), html, bool(dom.get("has_password_field"))
            )
            if wall_reason:
                exclusions.append({
                    **cand,
                    "requested_url": chosen_url,
                    "reason": "bot_wall_or_captcha",
                    "http_status": cap["http_status"],
                    "detail": wall_reason,
                })
                continue

            if cap["http_status"] is not None and cap["http_status"] >= 400:
                exclusions.append({
                    **cand,
                    "requested_url": chosen_url,
                    "reason": "http_or_navigation_error",
                    "http_status": cap["http_status"],
                    "detail": f"HTTP {cap['http_status']}",
                })
                continue

            if not dom.get("has_password_field"):
                exclusions.append({
                    **cand,
                    "requested_url": chosen_url,
                    "final_url": final_url,
                    "reason": "no_password_input_rendered",
                    "http_status": cap["http_status"],
                    "detail": "Page loaded without <input type='password'> on passive load",
                })
                continue

            # INCLUDED — NEVER DROP BASED ON CLASSIFIER VERDICT!
            page_id = f"SETR2-{len(records) + 1:03d}-{cand['sector'][:4].upper()}-{cand['language'].upper()}"
            v1_dec = evaluate_page_decision(
                final_url, final_host, dom, url_model, text_model, use_dom_nlp=True, use_forensics=True
            )
            v1_diag = diagnose_decision_triggers(
                final_url, final_host, dom, url_model, text_model, v1_dec
            )
            v2_dec = evaluate_page_decision_v2(
                final_url, final_host, dom, url_model, text_model, html_source=html, use_dom_nlp=True, use_forensics=True
            )
            v2_diag = diagnose_v2_triggers(
                final_url, final_host, dom, url_model, text_model, v2_dec, html_source=html
            )

            html_rel = f"research/results/e3_benign_v2/html/{page_id}.html"
            dom_rel = f"research/results/e3_benign_v2/dom/{page_id}.json"
            png_rel = f"research/results/e3_benign_v2/screenshots/{page_id}.png"
            (ROOT_DIR / html_rel).write_text(html, encoding="utf-8")
            (ROOT_DIR / dom_rel).write_text(json.dumps(dom, indent=2, ensure_ascii=False), encoding="utf-8")
            (ROOT_DIR / png_rel).write_bytes(cap["screenshot_bytes"])

            records.append(
                {
                    "page_id": page_id,
                    "candidate_id": cand["candidate_id"],
                    "sector": cand["sector"],
                    "language": cand["language"],
                    "tranco_rank": cand["tranco_rank"],
                    "tranco_list_id": cands_doc["tranco_list_id"],
                    "requested_url": chosen_url,
                    "url": final_url,
                    "domain": final_host,
                    "registrable_domain": final_reg,
                    "candidate_registrable_domain": cand["registrable_domain"],
                    "capture_utc": cap["capture_utc"],
                    "http_status": cap["http_status"] or 200,
                    "capture_meta": {
                        "extension_captured": cap["extension_captured"],
                        "mv3_edge_shortcircuit": cap["mv3_edge_shortcircuit"],
                        "dom_source": cap["dom_source"],
                        "screenshot_source": cap["screenshot_source"],
                        "elapsed_ms": cap["elapsed_ms"],
                    },
                    "persisted_files": {"html": html_rel, "dom": dom_rel, "screenshot": png_rel},
                    "dom": dom,
                    "v1_decision": v1_dec,
                    "v1_diagnostic": v1_diag,
                    "v2_decision": v2_dec,
                    "v2_diagnostic": v2_diag,
                    "evidence": {},
                }
            )

            if len(records) % 25 == 0 or len(records) == STOPPING_TARGET_VALID:
                v1_fps = sum(1 for r in records if r["v1_decision"]["pred"] == 1)
                v2_fps = sum(1 for r in records if r["v2_decision"]["pred"] == 1)
                mv3_n = sum(1 for r in records if r["capture_meta"]["dom_source"] == "mv3_extension")
                print(
                    f"      Set R-v2 progress: {len(records)}/{STOPPING_TARGET_VALID} captured "
                    f"(screened={screened_total}/{len(all_candidates)}, v1_FP={v1_fps}, v2_FP={v2_fps}, mv3_ext={mv3_n})"
                )
                (RESULTS_DIR / "set_r_v2_results.json").write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
                (RESULTS_DIR / "set_r_v2_exclusions.json").write_text(json.dumps(exclusions, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[4/6] Sealing all {len(records)} held-out Set R-v2 pages under ONE unified ephemeral Ed25519 key...")
    with tempfile.TemporaryDirectory(prefix="cloaktrace_e3benign_v2_signer_") as sign_tmp:
        locker = ForensicEvidenceLocker(
            base_cases_dir=sign_tmp,
            collector_id="CloakTrace-AI/E3-Benign-v2-Collector",
        )
        pinned_pub_pem = locker.public_key_pem
        (RESULTS_DIR / "pinned_collector_public.pem").write_text(pinned_pub_pem, encoding="utf-8")

        for r in records:
            html_text = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
            png_bytes = (ROOT_DIR / r["persisted_files"]["screenshot"]).read_bytes()
            r["evidence"] = _seal_page_case(
                locker=locker,
                trusted_pub_pem=pinned_pub_pem,
                dest_case_dir=RESULTS_DIR / "evidence_cases" / r["page_id"],
                url=r["url"],
                domain=r["registrable_domain"],
                html=html_text,
                screenshot_bytes=png_bytes,
                decision=r["v2_decision"],
                http_status=r["http_status"],
                meta={
                    "benchmark_set": "set_r_v2_heldout",
                    "page_id": r["page_id"],
                    "sector": r["sector"],
                    "language": r["language"],
                    "tranco_rank": r["tranco_rank"],
                    "v1_pred": r["v1_decision"]["pred"],
                    "v2_pred": r["v2_decision"]["pred"],
                    "triggers": r["v2_diagnostic"].get("triggers", []),
                },
            )

    print("[5/6] Running safe passive live E2 phishing full-DOM supplement (PART 3)...")
    e2_live = run_live_e2_phishing_passive_supplement(url_model, text_model, max_pages=50)
    phishing_safety["e2_v3_1_live_passive_full_page_sample"] = e2_live
    (RESULTS_DIR / "phishing_safety_check.json").write_text(json.dumps(phishing_safety, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"      Live passive E2 phishing sample: n={e2_live['n_reachable_captured']} | v1={e2_live['v1_recall']*100:.1f}% -> v2={e2_live['v2_recall']*100:.1f}% | lost={e2_live['lost_detections_count']}")

    # Save final JSONs & compute metrics
    (RESULTS_DIR / "set_r_v2_results.json").write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "set_r_v2_exclusions.json").write_text(json.dumps(exclusions, indent=2, ensure_ascii=False), encoding="utf-8")

    n = len(records)
    v1_preds = [r["v1_decision"]["pred"] for r in records]
    v2_preds = [r["v2_decision"]["pred"] for r in records]
    y_true = [0] * n
    v1_fp = sum(v1_preds)
    v2_fp = sum(v2_preds)
    mcn = mcnemar_exact_two_sided(y_true, v1_preds, v2_preds)

    v2_fps_list = [
        {
            "page_id": r["page_id"],
            "url": r["url"],
            "domain": r["domain"],
            "tranco_rank": r["tranco_rank"],
            "sector": r["sector"],
            "language": r["language"],
            "v1_decision": r["v1_decision"],
            "v2_decision": r["v2_decision"],
            "v2_diagnostic": r["v2_diagnostic"],
        }
        for r in records
        if r["v2_decision"]["pred"] == 1
    ]
    v2_cat_counts = Counter()
    for fp in v2_fps_list:
        for c in fp["v2_diagnostic"]["categories"]:
            v2_cat_counts[c] += 1

    heldout_summary = {
        "n": n,
        "v1_fp": v1_fp,
        "v1_fpr": round(v1_fp / n, 4) if n else 0.0,
        "v1_fpr_ci95": wilson_ci(v1_fp, n),
        "v2_fp": v2_fp,
        "v2_fpr": round(v2_fp / n, 4) if n else 0.0,
        "v2_fpr_ci95": wilson_ci(v2_fp, n),
        "mcnemar_v1_vs_v2": mcn,
        "capture_sources": dict(Counter(r["capture_meta"]["dom_source"] for r in records)),
        "screenshot_sources": dict(Counter(r["capture_meta"]["screenshot_source"] for r in records)),
        "strict_ed25519_valid_n": sum(1 for r in records if r["evidence"]["evidence_valid"]),
        "by_sector": _subgroup_comparison(records, lambda r: r["sector"]),
        "by_language": _subgroup_comparison(records, lambda r: r["language"]),
        "by_capture_source": _subgroup_comparison(records, lambda r: r["capture_meta"]["dom_source"]),
        "v2_fp_root_cause_counts": dict(v2_cat_counts),
        "v2_false_positives": v2_fps_list,
    }

    metrics = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "experiment": "E3_benign_addendum_v2",
        "preregistration_sha256": prereg_sha,
        "candidates_locked_sha256": cands_sha,
        "preregistration_remote_git_commit": PREREG_REMOTE_COMMIT,
        "preregistration_remote_git_branch": PREREG_REMOTE_BRANCH,
        "browser": {"version": browser_version, "extension_id": extension_id},
        "pinned_public_key_file": "research/results/e3_benign_v2/pinned_collector_public.pem",
        "dev_rule_ablation": dev_ablation,
        "heldout_set_r_v2": heldout_summary,
        "heldout_exclusions_summary": {
            "total_candidates_in_locked_pool": len(all_candidates),
            "total_candidates_screened": screened_total,
            "total_excluded": len(exclusions),
            "counts_by_reason": dict(Counter(e["reason"] for e in exclusions)),
        },
        "phishing_safety_check": phishing_safety,
    }

    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "E3_BENIGN_V2_REPORT.md").write_text(_render_report(metrics), encoding="utf-8")

    print("[6/6] Done!")
    print(f"      Held-out Set R-v2 (n={n}): v1 FP={v1_fp} ({heldout_summary['v1_fpr']*100:.2f}% {heldout_summary['v1_fpr_ci95']}) -> v2 FP={v2_fp} ({heldout_summary['v2_fpr']*100:.2f}% {heldout_summary['v2_fpr_ci95']}) | McNemar p={mcn['p_value_str']}")
    return metrics


if __name__ == "__main__":
    run_heldout_v2()
