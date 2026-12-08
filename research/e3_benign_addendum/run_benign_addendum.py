#!/usr/bin/env python3
"""
E3 v3.3-benign — Full Capture, Sealing, Scoring, Attribution & Report Pipeline
==============================================================================
Evaluates the EXACT shipped CloakTrace-AI production classifier
(`load_production_models()` + `evaluate_page_decision()`, ZERO modifications,
ZERO retraining, ZERO threshold tuning) on TWO strictly separate benign-login sets:
  - Set L (Lab Synthetic): 300 pages across 60 distinct template families
    (`template_dev`: 12 families / 60 pages; `test`: 48 unseen families / 240 pages)
  - Set R (Real World): >= 150 public login pages from Tranco / public services
    across >= 8 sectors and >= 4 languages (en, tr, de, es, + fr), respecting
    robots.txt, polite throttling, passive load ONLY (zero credential submission).

Persists permanently under research/results/e3_benign_addendum/:
  - html/{set_l,set_r}/<page_id>.html
  - dom/{set_l,set_r}/<page_id>.json
  - screenshots/{set_l,set_r}/<page_id>.png
  - evidence_cases/{set_l,set_r}/<page_id>/  (Ed25519 sealed; NO private key kept)
  - pinned_collector_public.pem
  - set_l_results.json, set_r_results.json, set_r_exclusions.json
  - metrics.json, E3_BENIGN_ADDENDUM_REPORT.md
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import shutil
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
CODE_DIR = ROOT_DIR / "research" / "e3_benign_addendum"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e3_benign_addendum"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR), str(FORENSIC_GUARD_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, lexical_signals, registrable_domain
from feature_extractor import (
    FEATURE_NAMES,
    check_brand_spoofing,
    check_free_hosting,
    check_punycode,
    extract_features_dict,
    extract_features_vector,
)
import pandas as pd
from research.cloaking_lab import parse_dom_signals
from research.e3_benign_addendum.chrome_capture import (
    HeadedMV3CaptureSession,
    detect_bot_wall_or_captcha,
    plain_http_fetch,
)
from research.e3_benign_addendum.set_l_generator import SetLLabServer, SetLPage, build_set_l_pages
from research.e3_benign_addendum.set_r_catalog import (
    USER_AGENT,
    SetRCandidate,
    build_set_r_candidates,
    check_robots_allowed,
    load_phish_blocklists,
    load_tranco_ranks,
)
from research.run_experiments_e1_to_e5 import (
    COERCIVE_URGENCY_CUES,
    REAL_SYSTEM_SAFE_DOMAINS,
    _dom_brand_mismatch,
    _is_official_domain,
    evaluate_page_decision,
    load_production_models,
)
from src.forensics.evidence_locker import ForensicEvidenceLocker, verify_case

UTC = timezone.utc
SET_R_STOPPING_TARGET = 165
PREREG_REMOTE_COMMIT = "b99f1ce749ff58b1333d11aeab792645ec05ee29"
PREREG_REMOTE_BRANCH = "preregistration/e3-v3.3-benign"

_MARKER_ATTR_RE = re.compile(r'\s*data-lab-artifact\s*=\s*["\'][^"\']*["\']', re.IGNORECASE)


def wilson_ci(successes: int, n: int, z: float = 1.959963984540054) -> List[float]:
    if n <= 0:
        return [0.0, 0.0]
    p = successes / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def diagnose_decision_triggers(
    url: str,
    domain: str,
    dom: Dict[str, Any],
    url_model,
    text_model,
    decision: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Purely diagnostic trace mirroring the shipped evaluate_page_decision() branches
    to categorize WHY any false positive fired. Never alters `decision`.
    """
    clean_dom = (domain or "").lower().replace("www.", "")
    allowlisted = _is_official_domain(clean_dom, REAL_SYSTEM_SAFE_DOMAINS)
    if allowlisted:
        return {
            "allowlisted_safe_domain": True,
            "categories": [],
            "triggers": [],
        }

    fdict = extract_features_dict(url)
    vec = extract_features_vector(url)
    probs = url_model.predict_proba(pd.DataFrame([vec], columns=FEATURE_NAMES))[0]
    url_prob = float(probs[1]) if len(probs) > 1 else 0.0

    punycode = bool(check_punycode(clean_dom))
    brand_spoof = bool(check_brand_spoofing(url, clean_dom))
    free_host = bool(check_free_hosting(clean_dom))
    suspicious_tld = bool(fdict["suspicious_tld"] == 1)

    forensics_score = 0
    forensics_msgs: List[str] = []
    try:
        host = extract_host(clean_dom)
        reg = registrable_domain(host)
        sigs = lexical_signals(host, reg)
        forensics_score = min(100, sum(s.points for s in sigs))
        forensics_msgs = [f"{s.text} (+{s.points})" for s in sigs]
    except Exception:
        pass

    title = str(dom.get("page_title", "") or "")
    text = str(dom.get("page_text", "") or "")
    content = f"{title} {text}".strip()
    lower_content = content.lower()
    has_pw = bool(dom.get("has_password_field"))
    has_cc = bool(dom.get("has_credit_card_field"))
    ext_form = bool(dom.get("external_form_action"))
    title_brand_mismatch = _dom_brand_mismatch(title, text, clean_dom)
    urgency_hits = [kw for kw in COERCIVE_URGENCY_CUES if kw in lower_content]
    is_news_context = ("haber" in lower_content or "iddia" in lower_content) and not has_pw and not has_cc

    text_prob = 0.0
    if text_model and content and not is_news_context:
        try:
            tp = text_model.predict_proba([content[:10000]])[0]
            text_prob = float(tp[1]) if len(tp) > 1 else 0.0
        except Exception:
            pass

    triggers: List[str] = []
    categories: List[str] = []

    if punycode:
        triggers.append("hard_url:punycode")
        categories.append("forensics_rule")
    if brand_spoof:
        triggers.append("hard_url:brand_spoofing")
        categories.append("domain_similarity")
    if suspicious_tld and url_prob >= 0.45:
        triggers.append(f"hard_url:suspicious_tld+url_prob={url_prob:.3f}")
        categories.append("forensics_rule")
    if free_host and url_prob >= 0.60:
        triggers.append(f"hard_url:free_host+url_prob={url_prob:.3f}")
        categories.append("forensics_rule")
    if forensics_score >= 55:
        triggers.append(f"hard_url:domain_intel_forensics_score={forensics_score}")
        categories.append("domain_similarity" if any("benziyor" in m.lower() or "marka" in m.lower() for m in forensics_msgs) else "forensics_rule")

    if has_pw or has_cc:
        if title_brand_mismatch:
            triggers.append("dom_rule:brand_title_mismatch_with_credential_form")
            categories.append("brand_title_mismatch")
        if ext_form:
            triggers.append("dom_rule:external_form_action_with_credential_form")
            categories.append("form_action")
        if free_host:
            triggers.append("dom_rule:free_host_with_credential_form")
            categories.append("forensics_rule")
        if brand_spoof:
            triggers.append("dom_rule:brand_spoof_with_credential_form")
            categories.append("domain_similarity")
        if len(urgency_hits) >= 2:
            triggers.append(f"dom_rule:urgency_hits={urgency_hits}")
            categories.append("urgency_heuristic")
        if has_cc and len(urgency_hits) >= 1:
            triggers.append(f"dom_rule:credit_card+urgency={urgency_hits}")
            categories.append("urgency_heuristic")

    if text_prob >= 0.85:
        triggers.append(f"text_model:prob={text_prob:.3f}>=0.85")
        categories.append("text_model")
    if url_prob >= 0.96 and not has_pw:
        triggers.append(f"url_model:prob={url_prob:.3f}>=0.96_no_pw")
        categories.append("other")

    if decision.get("pred") == 1 and not categories:
        categories.append("other")

    return {
        "allowlisted_safe_domain": False,
        "url_prob": round(url_prob, 4),
        "text_prob": round(text_prob, 4),
        "forensics_score": forensics_score,
        "forensics_signals": forensics_msgs,
        "external_form_action": ext_form,
        "has_password_field": has_pw,
        "has_credit_card_field": has_cc,
        "title_brand_mismatch": title_brand_mismatch,
        "brand_spoof": brand_spoof,
        "free_host": free_host,
        "urgency_hits": urgency_hits,
        "triggers": triggers,
        "categories": sorted(set(categories)),
    }


def _interleave_candidates(candidates: List[SetRCandidate]) -> List[SetRCandidate]:
    """Deterministic round-robin interleave across (sector, language) buckets so stopping at N is balanced."""
    buckets: Dict[Tuple[str, str], List[SetRCandidate]] = defaultdict(list)
    for c in candidates:
        buckets[(c.sector, c.language)].append(c)
    keys = sorted(buckets.keys())
    out: List[SetRCandidate] = []
    idx = 0
    while True:
        added = False
        for k in keys:
            if idx < len(buckets[k]):
                out.append(buckets[k][idx])
                added = True
        if not added:
            break
        idx += 1
    return out


def _seal_page_case(
    locker: ForensicEvidenceLocker,
    trusted_pub_pem: str,
    dest_case_dir: Path,
    url: str,
    domain: str,
    html: str,
    screenshot_bytes: bytes,
    decision: Dict[str, Any],
    http_status: Optional[int],
    meta: Dict[str, Any],
) -> Dict[str, Any]:
    top_reasons_dicts = [
        {"feature": t.split(":", 1)[0], "explanation": t, "shap_impact": 0.0}
        for t in (meta.get("triggers") or [])
    ]
    sealed_tmp = locker.create_case(
        url=url,
        risk_data={
            "classification": "PHISHING" if decision["pred"] == 1 else "BENIGN",
            "risk_score": round(decision["score"] / 100.0, 4),
            "risk_percentage": float(decision["score"]),
            "top_reasons": top_reasons_dicts,
        },
        render_artifacts={
            "final_url": url,
            "http_status": http_status or 200,
            "redirect_count": 0,
            "redirect_chain": [url],
            "html": html,
            "screenshot_bytes": screenshot_bytes,
            "phash": "",
        },
        extracted_features={"registrable_domain": domain},
        acquisition_metadata=meta,
    )
    if dest_case_dir.exists():
        shutil.rmtree(dest_case_dir)
    shutil.copytree(sealed_tmp, dest_case_dir)
    v = verify_case(dest_case_dir, trusted_public_key_pem=trusted_pub_pem, strict=True)
    return {
        "case_dir_rel": str(dest_case_dir.relative_to(ROOT_DIR)),
        "evidence_valid": bool(v["is_valid"]),
        "signature_valid": bool(v["signature_valid"]),
        "custody_chain_valid": bool(v["custody_chain_valid"]),
        "custody_anchor_valid": bool(v["custody_anchor_valid"]),
        "signer_key_fingerprint": locker.public_key_fp,
    }


def _subgroup_fpr(records: List[Dict[str, Any]], key_fn) -> Dict[str, Any]:
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        groups[str(key_fn(r))].append(r)
    out = {}
    for gname in sorted(groups.keys()):
        items = groups[gname]
        n = len(items)
        fps = sum(1 for x in items if x["chrome_decision"]["pred"] == 1)
        out[gname] = {
            "n": n,
            "fp": fps,
            "fpr": round(fps / n, 4) if n else 0.0,
            "fpr_ci95": wilson_ci(fps, n),
        }
    return out


def _summarize_set(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(records)
    ch_fps = [r for r in records if r["chrome_decision"]["pred"] == 1]
    cr_fps = [r for r in records if r["crawler_decision"]["pred"] == 1]
    disagreements = [
        {
            "page_id": r["page_id"],
            "url": r["url"],
            "domain": r["domain"],
            "chrome_pred": r["chrome_decision"]["pred"],
            "chrome_score": r["chrome_decision"]["score"],
            "crawler_pred": r["crawler_decision"]["pred"],
            "crawler_score": r["crawler_decision"]["score"],
            "crawler_has_password": r["crawler_dom"]["has_password_field"],
            "chrome_has_password": r["chrome_dom"]["has_password_field"],
        }
        for r in records
        if r["chrome_decision"]["pred"] != r["crawler_decision"]["pred"]
    ]
    fp_details = [
        {
            "page_id": r["page_id"],
            "url": r["url"],
            "domain": r["domain"],
            "sector": r["sector"],
            "language": r["language"],
            "decision": r["chrome_decision"],
            "diagnostic": r["diagnostic"],
        }
        for r in ch_fps
    ]
    cat_counts = Counter()
    for fp in fp_details:
        for c in fp["diagnostic"]["categories"]:
            cat_counts[c] += 1

    return {
        "n": n,
        "chrome_fp": len(ch_fps),
        "chrome_fpr": round(len(ch_fps) / n, 4) if n else 0.0,
        "chrome_fpr_ci95": wilson_ci(len(ch_fps), n),
        "crawler_fp": len(cr_fps),
        "crawler_fpr": round(len(cr_fps) / n, 4) if n else 0.0,
        "crawler_fpr_ci95": wilson_ci(len(cr_fps), n),
        "crawler_password_detected_n": sum(1 for r in records if r["crawler_dom"]["has_password_field"]),
        "chrome_vs_crawler_verdict_disagreements_n": len(disagreements),
        "chrome_vs_crawler_verdict_disagreements": disagreements,
        "capture_sources": dict(Counter(r["capture_meta"]["dom_source"] for r in records)),
        "screenshot_sources": dict(Counter(r["capture_meta"]["screenshot_source"] for r in records)),
        "strict_ed25519_valid_n": sum(1 for r in records if r["evidence"]["evidence_valid"]),
        "by_sector": _subgroup_fpr(records, lambda r: r["sector"]),
        "by_language": _subgroup_fpr(records, lambda r: r["language"]),
        "by_external_form_action": _subgroup_fpr(records, lambda r: "external_form_action=True" if r["chrome_dom"]["external_form_action"] else "external_form_action=False"),
        "by_credit_card_field": _subgroup_fpr(records, lambda r: "has_credit_card=True" if r["chrome_dom"]["has_credit_card_field"] else "has_credit_card=False"),
        "by_password_field": _subgroup_fpr(records, lambda r: "has_password=True" if r["chrome_dom"]["has_password_field"] else "has_password=False"),
        "fp_root_cause_counts": dict(cat_counts),
        "false_positives": fp_details,
    }


def _render_report(metrics: Dict[str, Any]) -> str:
    sl_test = metrics["set_l_test"]
    sl_dev = metrics["set_l_template_dev"]
    sr = metrics["set_r_real_world"]
    excl = metrics["set_r_exclusions_summary"]
    mc = metrics["marker_checks"]

    lines = [
        "# E3 v3.3-benign Addendum Report — Large-Scale Benign-Login FPR Evaluation",
        "",
        f"**Generated UTC:** `{metrics['generated_utc']}`  ",
        f"**Pre-Registration Lock:** `research/e3_benign_addendum/PREREGISTRATION.md` (`SHA-256: {metrics['preregistration_sha256']}`)  ",
        f"**Remote Git Pre-Registration Commit:** `{PREREG_REMOTE_COMMIT}` on branch `{PREREG_REMOTE_BRANCH}`  ",
        f"**Browser Engine:** `{metrics['browser']['version']}` · **MV3 Extension ID:** `{metrics['browser']['extension_id']}`  ",
        f"**Classifier:** Exact shipped production models (`load_production_models()` + `evaluate_page_decision()`, ZERO modifications, ZERO retraining, ZERO tuning).",
        "",
        "---",
        "",
        "## 1. Headline Benign-Login FPR (Set L and Set R Strictly Separate — Never Merged)",
        "| Evaluation Set | N | Chrome MV3 FP / N | Chrome MV3 FPR (95% Wilson CI) | Paired Plain Crawler FP / N | Plain Crawler FPR (95% CI) | Verdict Disagreements | Strict Ed25519 Sealed |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **Set L — Lab Unseen Test (`48` unseen families)** | {sl_test['n']} | {sl_test['chrome_fp']}/{sl_test['n']} | **{sl_test['chrome_fpr']*100:.2f}%** `{sl_test['chrome_fpr_ci95']}` | {sl_test['crawler_fp']}/{sl_test['n']} | {sl_test['crawler_fpr']*100:.2f}% `{sl_test['crawler_fpr_ci95']}` | {sl_test['chrome_vs_crawler_verdict_disagreements_n']} | {sl_test['strict_ed25519_valid_n']}/{sl_test['n']} |",
        f"| Set L — Lab Template Dev (`12` dev families, ref) | {sl_dev['n']} | {sl_dev['chrome_fp']}/{sl_dev['n']} | {sl_dev['chrome_fpr']*100:.2f}% `{sl_dev['chrome_fpr_ci95']}` | {sl_dev['crawler_fp']}/{sl_dev['n']} | {sl_dev['crawler_fpr']*100:.2f}% `{sl_dev['crawler_fpr_ci95']}` | {sl_dev['chrome_vs_crawler_verdict_disagreements_n']} | {sl_dev['strict_ed25519_valid_n']}/{sl_dev['n']} |",
        f"| **Set R — Real-World Public Logins (`{len(sr['by_sector'])}` sectors, `{len(sr['by_language'])}` langs)** | {sr['n']} | {sr['chrome_fp']}/{sr['n']} | **{sr['chrome_fpr']*100:.2f}%** `{sr['chrome_fpr_ci95']}` | {sr['crawler_fp']}/{sr['n']} | {sr['crawler_fpr']*100:.2f}% `{sr['crawler_fpr_ci95']}` | {sr['chrome_vs_crawler_verdict_disagreements_n']} | {sr['strict_ed25519_valid_n']}/{sr['n']} |",
        "",
        f"- **Capture Sources:** Set L DOM `{sl_test['capture_sources']}`, screenshots `{sl_test['screenshot_sources']}` · Set R DOM `{sr['capture_sources']}`, screenshots `{sr['screenshot_sources']}`.",
        f"- **Plain Crawler Password-Field Visibility on Set R:** Plain HTTP crawler saw `<input type=\"password\">` on `{sr['crawler_password_detected_n']}/{sr['n']}` pages (vs. `{sr['n']}/{sr['n']}` in headed Chrome) due to JS-rendered login forms and bot-UA filtering.",
        f"- **Marker Checks:** Set R HTML files containing `data-lab-artifact` or `served_phish_payload`: **`{mc['set_r_marker_hits']}/{sr['n']}`**. Set L marker-stripping re-score changes: **`{mc['set_l_changed_on_strip']}/{sl_test['n'] + sl_dev['n']}`**.",
        "",
        "---",
        "",
        "## 2. How Set L Differs from Set R (Boundary Statement — Do Not Extrapolate)",
        "- **Set L (Lab Synthetic)** tests deterministic template generalization across `48` unseen HTML/CSS/multilingual families with synthetic non-allowlisted domains, deliberate external SSO `<form action>` stress tests, and checkout credit-card inputs. Its FPR reflects rule sensitivity to controlled HTML patterns, **NOT** real-world web FPR.",
        "- **Set R (Real World)** measures actual passive live-web logins across Tranco-ranked public services in multiple sectors and languages, including real CDN redirects, cross-subdomain SSO forms, multilingual legal/privacy copy, and production brand domains (some of which belong to `REAL_SYSTEM_SAFE_DOMAINS`, explicitly noted in the FP audit). Set L FPR must NEVER be extrapolated to real-world traffic, and Set R FPR reflects only passive public login pages accessible without bot walls or CAPTCHAs.",
        "",
        "---",
        "",
        "## 3. Set R Candidate Screening & Exclusions (Pre-Scoring — Never Dropped by Verdict)",
        f"Total candidates screened in fixed round-robin order: **`{excl['total_candidates_screened']}`** → Included: **`{sr['n']}`** · Excluded before scoring: **`{excl['total_excluded']}`**.",
        "",
        "| Pre-Scoring Exclusion Reason | Count |",
        "| :--- | :---: |",
    ]
    for reason, cnt in sorted(excl["counts_by_reason"].items()):
        lines.append(f"| `{reason}` | {cnt} |")

    def _subgroup_section(title: str, sdata: Dict[str, Any]) -> List[str]:
        out = [
            "",
            "---",
            "",
            f"## {title}",
            "*(Small subgroups report exact counts and 95% Wilson CIs only; no statistical claims are drawn from small cells.)*",
            "",
            "### By Sector",
            "| Sector | FP / N | FPR (95% Wilson CI) |",
            "| :--- | :---: | :---: |",
        ]
        for k, v in sdata["by_sector"].items():
            out.append(f"| `{k}` | {v['fp']}/{v['n']} | {v['fpr']*100:.2f}% `{v['fpr_ci95']}` |")

        out += [
            "",
            "### By Language",
            "| Language | FP / N | FPR (95% Wilson CI) |",
            "| :--- | :---: | :---: |",
        ]
        for k, v in sdata["by_language"].items():
            out.append(f"| `{k}` | {v['fp']}/{v['n']} | {v['fpr']*100:.2f}% `{v['fpr_ci95']}` |")

        out += [
            "",
            "### By Form & Input Characteristics",
            "| Characteristic | FP / N | FPR (95% Wilson CI) |",
            "| :--- | :---: | :---: |",
        ]
        for block in (sdata["by_external_form_action"], sdata["by_credit_card_field"], sdata["by_password_field"]):
            for k, v in block.items():
                out.append(f"| `{k}` | {v['fp']}/{v['n']} | {v['fpr']*100:.2f}% `{v['fpr_ci95']}` |")

        out += [
            "",
            f"### False-Positive Root-Cause Summary (`{sdata['chrome_fp']}` Total FPs)",
            f"Root-cause category counts: `{sdata['fp_root_cause_counts']}`",
            "",
        ]
        if sdata["false_positives"]:
            out += [
                "| Page ID | Domain | Sector / Lang | Score (URL/Text/For) | Categories | Triggered Rules |",
                "| :--- | :--- | :---: | :---: | :--- | :--- |",
            ]
            for fp in sdata["false_positives"]:
                dec = fp["decision"]
                diag = fp["diagnostic"]
                out.append(
                    f"| `{fp['page_id']}` | `{fp['domain']}` | {fp['sector']} / {fp['language']} | "
                    f"{dec['score']} ({dec['url_score']}/{dec['text_score']}/{dec['forensics_score']}) | "
                    f"`{', '.join(diag['categories'])}` | `{'; '.join(diag['triggers'])}` |"
                )
        else:
            out.append("Zero false positives observed in this set.")

        out += [
            "",
            f"### Paired Chrome vs. Plain HTTP Crawler Verdict Disagreements (`{sdata['chrome_vs_crawler_verdict_disagreements_n']}` Pages)",
        ]
        if sdata["chrome_vs_crawler_verdict_disagreements"]:
            out += [
                "| Page ID | Domain | Chrome Pred (Score) | Crawler Pred (Score) | Chrome `<pw>` | Crawler `<pw>` |",
                "| :--- | :--- | :---: | :---: | :---: | :---: |",
            ]
            for d in sdata["chrome_vs_crawler_verdict_disagreements"]:
                out.append(
                    f"| `{d['page_id']}` | `{d['domain']}` | {d['chrome_pred']} ({d['chrome_score']}) | "
                    f"{d['crawler_pred']} ({d['crawler_score']}) | {d['chrome_has_password']} | {d['crawler_has_password']} |"
                )
        else:
            out.append("Zero verdict disagreements between Chrome MV3 and plain HTTP crawler.")
        return out

    lines += _subgroup_section("4. Set L (Lab Unseen Test Split, n = 240) Detailed Breakdown", sl_test)
    lines += _subgroup_section("5. Set R (Real-World Public Logins) Detailed Breakdown", sr)

    return "\n".join(lines) + "\n"


def run_benign_addendum() -> Dict[str, Any]:
    prereg_path = CODE_DIR / "PREREGISTRATION.md"
    prereg_sha_path = CODE_DIR / "PREREGISTRATION.sha256"
    actual_sha = hashlib.sha256(prereg_path.read_bytes()).hexdigest()
    recorded_sha = prereg_sha_path.read_text(encoding="utf-8").splitlines()[0].split()[0]
    assert actual_sha == recorded_sha, "PREREGISTRATION.md hash mismatch!"

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    for sub in ("html/set_l", "html/set_r", "dom/set_l", "dom/set_r", "screenshots/set_l", "screenshots/set_r", "evidence_cases/set_l", "evidence_cases/set_r"):
        (RESULTS_DIR / sub).mkdir(parents=True, exist_ok=True)

    print("[1/5] Loading exact shipped production models (unmodified)...")
    url_model, text_model = load_production_models()

    # Create ephemeral signing key in temp dir (destroyed automatically on exit — NEVER bundled!)
    with tempfile.TemporaryDirectory(prefix="cloaktrace_e3benign_signer_") as sign_tmp:
        locker = ForensicEvidenceLocker(
            base_cases_dir=sign_tmp,
            collector_id="CloakTrace-AI/E3-v3.3-benign-Collector",
        )
        pinned_pub_pem = locker.public_key_pem
        (RESULTS_DIR / "pinned_collector_public.pem").write_text(pinned_pub_pem, encoding="utf-8")

        # ------------------------------------------------------------------
        # SET L: 300 synthetic benign login pages (60 template_dev + 240 unseen test)
        # ------------------------------------------------------------------
        print("[2/5] Starting local Set L server (300 pages, 60 distinct families) & headed Chrome + MV3...")
        set_l_pages = build_set_l_pages()
        lab_srv = SetLLabServer(pages=set_l_pages)
        lab_url = lab_srv.start()

        set_l_records: List[Dict[str, Any]] = []
        browser_version = ""
        extension_id = ""

        try:
            with HeadedMV3CaptureSession(initial_url=f"{lab_url}/", headless=False) as chrome:
                browser_version = chrome.browser_version
                extension_id = chrome.extension_id
                print(f"      Chrome started: {browser_version} | MV3 ext={extension_id}")

                for idx, page in enumerate(set_l_pages, 1):
                    target = f"{lab_url}{page.path}"
                    cap = chrome.capture_url(
                        target,
                        expected_substr=page.path,
                        nav_timeout=8.0,
                        ext_wait=1.8,
                        settle_sec=0.35,
                        compress_png_width=640,
                    )
                    html = cap["html_source"] or page.html
                    dom = parse_dom_signals(html, page_domain=page.simulated_domain)
                    ch_dec = evaluate_page_decision(
                        page.simulated_url, page.simulated_domain, dom, url_model, text_model,
                        use_dom_nlp=True, use_forensics=True,
                    )
                    diag = diagnose_decision_triggers(
                        page.simulated_url, page.simulated_domain, dom, url_model, text_model, ch_dec
                    )

                    # Paired plain HTTP crawler
                    cr_cap = plain_http_fetch(target, timeout=5.0)
                    cr_dom = parse_dom_signals(cr_cap["html_source"], page_domain=page.simulated_domain)
                    cr_dec = evaluate_page_decision(
                        page.simulated_url, page.simulated_domain, cr_dom, url_model, text_model,
                        use_dom_nlp=True, use_forensics=True,
                    )

                    # Persist permanently: HTML, DOM JSON, PNG screenshot, sealed Ed25519 case
                    html_rel = f"research/results/e3_benign_addendum/html/set_l/{page.page_id}.html"
                    dom_rel = f"research/results/e3_benign_addendum/dom/set_l/{page.page_id}.json"
                    png_rel = f"research/results/e3_benign_addendum/screenshots/set_l/{page.page_id}.png"
                    (ROOT_DIR / html_rel).write_text(html, encoding="utf-8")
                    (ROOT_DIR / dom_rel).write_text(json.dumps(dom, indent=2, ensure_ascii=False), encoding="utf-8")
                    (ROOT_DIR / png_rel).write_bytes(cap["screenshot_bytes"])

                    ev_meta = _seal_page_case(
                        locker=locker,
                        trusted_pub_pem=pinned_pub_pem,
                        dest_case_dir=RESULTS_DIR / "evidence_cases" / "set_l" / page.page_id,
                        url=page.simulated_url,
                        domain=page.simulated_domain,
                        html=html,
                        screenshot_bytes=cap["screenshot_bytes"],
                        decision=ch_dec,
                        http_status=cap["http_status"] or 200,
                        meta={
                            "benchmark_set": "set_l",
                            "page_id": page.page_id,
                            "split": page.split,
                            "template_family": page.template_family,
                            "sector": page.sector,
                            "language": page.language,
                            "triggers": diag["triggers"],
                        },
                    )

                    set_l_records.append(
                        {
                            "page_id": page.page_id,
                            "split": page.split,
                            "template_family": page.template_family,
                            "sector": page.sector,
                            "language": page.language,
                            "url": page.simulated_url,
                            "domain": page.simulated_domain,
                            "capture_utc": cap["capture_utc"],
                            "http_status": cap["http_status"] or 200,
                            "capture_meta": {
                                "extension_captured": cap["extension_captured"],
                                "dom_source": cap["dom_source"],
                                "screenshot_source": cap["screenshot_source"],
                                "elapsed_ms": cap["elapsed_ms"],
                            },
                            "persisted_files": {"html": html_rel, "dom": dom_rel, "screenshot": png_rel},
                            "chrome_dom": dom,
                            "chrome_decision": ch_dec,
                            "diagnostic": diag,
                            "crawler_dom": cr_dom,
                            "crawler_decision": cr_dec,
                            "evidence": ev_meta,
                        }
                    )
                    if idx % 50 == 0 or idx == len(set_l_pages):
                        fps_so_far = sum(1 for r in set_l_records if r["chrome_decision"]["pred"] == 1)
                        print(f"      Set L progress: {idx}/{len(set_l_pages)} (FPs so far: {fps_so_far})")

                # ------------------------------------------------------------------
                # SET R: Real-world public login pages (passive, robots.txt-compliant, >= 150)
                # ------------------------------------------------------------------
                print("[3/5] Loading Tranco Top-1M + PhishTank/OpenPhish blocklist for Set R...")
                http_sess = requests.Session()
                http_sess.headers.update({"User-Agent": USER_AGENT})
                tranco_id, tranco_ranks = load_tranco_ranks(http_sess)
                phish_blocklist = load_phish_blocklists(http_sess)
                raw_candidates = build_set_r_candidates(tranco_ranks)
                candidates = _interleave_candidates(raw_candidates)
                print(
                    f"      Set R candidate pool: {len(candidates)} unique domains (Tranco {tranco_id}; "
                    f"phish blocklist={len(phish_blocklist)}). Target={SET_R_STOPPING_TARGET} valid logins."
                )

                robots_cache: Dict[str, Any] = {}
                set_r_records: List[Dict[str, Any]] = []
                set_r_exclusions: List[Dict[str, Any]] = []
                screened_count = 0

                for cand in candidates:
                    if len(set_r_records) >= SET_R_STOPPING_TARGET:
                        break
                    screened_count += 1

                    # 1. Phishing feed exclusion (BEFORE visiting)
                    if cand.registrable_domain in phish_blocklist:
                        set_r_exclusions.append({**cand.to_dict(), "reason": "phishing_feed_hit", "detail": "Domain present in PhishTank/OpenPhish at capture time"})
                        continue

                    # 2. robots.txt compliance (BEFORE visiting)
                    if not check_robots_allowed(cand.login_url, http_sess, robots_cache):
                        set_r_exclusions.append({**cand.to_dict(), "reason": "robots_txt_disallowed", "detail": "Disallowed by site robots.txt"})
                        continue

                    # Polite throttling between external domains
                    time.sleep(1.0)

                    # 3. Passive headed Chrome + MV3 capture
                    cap = chrome.capture_url(
                        cand.login_url,
                        expected_substr=cand.registrable_domain,
                        nav_timeout=11.0,
                        ext_wait=2.5,
                        settle_sec=0.75,
                        compress_png_width=800,
                    )
                    html = cap["html_source"] or ""
                    final_url = cap["final_url"] or cand.login_url
                    try:
                        final_host = extract_host(final_url)
                        final_reg = registrable_domain(final_host)
                    except Exception:
                        final_host = cand.domain
                        final_reg = cand.registrable_domain

                    if cap["nav_error"] or not html.strip():
                        set_r_exclusions.append({
                            **cand.to_dict(),
                            "reason": "http_or_navigation_error",
                            "http_status": cap["http_status"],
                            "detail": cap["nav_error"] or "Empty HTML body",
                        })
                        continue

                    dom = parse_dom_signals(html, page_domain=final_host)
                    wall_reason = detect_bot_wall_or_captcha(
                        cap["http_status"], str(dom.get("page_title") or ""), html, bool(dom.get("has_password_field"))
                    )
                    if wall_reason:
                        set_r_exclusions.append({
                            **cand.to_dict(),
                            "reason": "bot_wall_or_captcha",
                            "http_status": cap["http_status"],
                            "detail": wall_reason,
                        })
                        continue

                    if cap["http_status"] is not None and cap["http_status"] >= 400:
                        set_r_exclusions.append({
                            **cand.to_dict(),
                            "reason": "http_or_navigation_error",
                            "http_status": cap["http_status"],
                            "detail": f"HTTP {cap['http_status']}",
                        })
                        continue

                    # Strict pre-registered benign-login criterion: rendered DOM MUST have <input type="password">
                    if not dom.get("has_password_field"):
                        set_r_exclusions.append({
                            **cand.to_dict(),
                            "reason": "no_password_input_rendered",
                            "http_status": cap["http_status"],
                            "final_url": final_url,
                            "detail": "Page loaded cleanly without <input type='password'> on initial passive load",
                        })
                        continue

                    # PASSED ALL PRE-SCORING INCLUSION CHECKS -> NEVER DROP REGARDLESS OF VERDICT!
                    page_id = f"SETR-{len(set_r_records) + 1:03d}-{cand.sector[:4].upper()}-{cand.language.upper()}"
                    ch_dec = evaluate_page_decision(
                        final_url, final_host, dom, url_model, text_model,
                        use_dom_nlp=True, use_forensics=True,
                    )
                    diag = diagnose_decision_triggers(
                        final_url, final_host, dom, url_model, text_model, ch_dec
                    )

                    # Paired plain HTTP crawler on the exact same URL
                    cr_cap = plain_http_fetch(cand.login_url, timeout=9.0)
                    cr_final_url = cr_cap["final_url"] or cand.login_url
                    try:
                        cr_host = extract_host(cr_final_url)
                    except Exception:
                        cr_host = cand.domain
                    cr_dom = parse_dom_signals(cr_cap["html_source"], page_domain=cr_host)
                    cr_dec = evaluate_page_decision(
                        cr_final_url, cr_host, cr_dom, url_model, text_model,
                        use_dom_nlp=True, use_forensics=True,
                    )

                    html_rel = f"research/results/e3_benign_addendum/html/set_r/{page_id}.html"
                    dom_rel = f"research/results/e3_benign_addendum/dom/set_r/{page_id}.json"
                    png_rel = f"research/results/e3_benign_addendum/screenshots/set_r/{page_id}.png"
                    (ROOT_DIR / html_rel).write_text(html, encoding="utf-8")
                    (ROOT_DIR / dom_rel).write_text(json.dumps(dom, indent=2, ensure_ascii=False), encoding="utf-8")
                    (ROOT_DIR / png_rel).write_bytes(cap["screenshot_bytes"])

                    ev_meta = _seal_page_case(
                        locker=locker,
                        trusted_pub_pem=pinned_pub_pem,
                        dest_case_dir=RESULTS_DIR / "evidence_cases" / "set_r" / page_id,
                        url=final_url,
                        domain=final_reg,
                        html=html,
                        screenshot_bytes=cap["screenshot_bytes"],
                        decision=ch_dec,
                        http_status=cap["http_status"] or 200,
                        meta={
                            "benchmark_set": "set_r",
                            "page_id": page_id,
                            "sector": cand.sector,
                            "language": cand.language,
                            "tranco_rank": cand.tranco_rank,
                            "requested_url": cand.login_url,
                            "triggers": diag["triggers"],
                        },
                    )

                    set_r_records.append(
                        {
                            "page_id": page_id,
                            "candidate_id": cand.candidate_id,
                            "sector": cand.sector,
                            "language": cand.language,
                            "requested_url": cand.login_url,
                            "url": final_url,
                            "domain": final_host,
                            "registrable_domain": final_reg,
                            "tranco_rank": cand.tranco_rank,
                            "tranco_list_id": tranco_id,
                            "capture_utc": cap["capture_utc"],
                            "http_status": cap["http_status"] or 200,
                            "capture_meta": {
                                "extension_captured": cap["extension_captured"],
                                "dom_source": cap["dom_source"],
                                "screenshot_source": cap["screenshot_source"],
                                "elapsed_ms": cap["elapsed_ms"],
                            },
                            "persisted_files": {"html": html_rel, "dom": dom_rel, "screenshot": png_rel},
                            "chrome_dom": dom,
                            "chrome_decision": ch_dec,
                            "diagnostic": diag,
                            "crawler_http_status": cr_cap["http_status"],
                            "crawler_error": cr_cap["error"],
                            "crawler_dom": cr_dom,
                            "crawler_decision": cr_dec,
                            "evidence": ev_meta,
                        }
                    )

                    if len(set_r_records) % 15 == 0 or len(set_r_records) == SET_R_STOPPING_TARGET:
                        fps_r = sum(1 for r in set_r_records if r["chrome_decision"]["pred"] == 1)
                        print(
                            f"      Set R progress: {len(set_r_records)}/{SET_R_STOPPING_TARGET} captured "
                            f"(screened={screened_count}/{len(candidates)}, excluded={len(set_r_exclusions)}, FPs={fps_r})"
                        )
        finally:
            lab_srv.stop()

    # ------------------------------------------------------------------
    # PART 2 MARKER CHECKS (Set R absence + Set L strip invariance)
    # ------------------------------------------------------------------
    print("[4/5] Running marker checks on all persisted HTML files...")
    set_r_marker_hits = 0
    for r in set_r_records:
        raw_html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        if "data-lab-artifact" in raw_html or "served_phish_payload" in raw_html:
            set_r_marker_hits += 1

    set_l_changed_on_strip = 0
    for r in set_l_records:
        raw_html = (ROOT_DIR / r["persisted_files"]["html"]).read_text(encoding="utf-8", errors="replace")
        stripped = _MARKER_ATTR_RE.sub("", raw_html)
        dom_s = parse_dom_signals(stripped, page_domain=r["domain"])
        dom_s.pop("served_phish_payload", None)
        dec_s = evaluate_page_decision(
            r["url"], r["domain"], dom_s, url_model, text_model,
            use_dom_nlp=True, use_forensics=True,
        )
        if dec_s != r["chrome_decision"]:
            set_l_changed_on_strip += 1

    # Save provenance & results JSONs
    (RESULTS_DIR / "set_l_results.json").write_text(json.dumps(set_l_records, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "set_r_results.json").write_text(json.dumps(set_r_records, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "set_r_exclusions.json").write_text(json.dumps(set_r_exclusions, indent=2, ensure_ascii=False), encoding="utf-8")

    # Summarize Set L (test vs template_dev strictly separate) and Set R (strictly separate!)
    set_l_test_recs = [r for r in set_l_records if r["split"] == "test"]
    set_l_dev_recs = [r for r in set_l_records if r["split"] == "template_dev"]

    excl_counts = Counter(e["reason"] for e in set_r_exclusions)
    metrics: Dict[str, Any] = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "experiment": "E3_v3_3_benign_login_addendum",
        "preregistration_sha256": actual_sha,
        "preregistration_remote_git_commit": PREREG_REMOTE_COMMIT,
        "preregistration_remote_git_branch": PREREG_REMOTE_BRANCH,
        "browser": {
            "version": browser_version,
            "extension_id": extension_id,
        },
        "pinned_public_key_file": "research/results/e3_benign_addendum/pinned_collector_public.pem",
        "set_l_template_families": {
            "template_dev_families": sorted({r["template_family"] for r in set_l_dev_recs}),
            "test_families": sorted({r["template_family"] for r in set_l_test_recs}),
            "family_overlap_count": len({r["template_family"] for r in set_l_dev_recs} & {r["template_family"] for r in set_l_test_recs}),
        },
        "set_l_test": _summarize_set(set_l_test_recs),
        "set_l_template_dev": _summarize_set(set_l_dev_recs),
        "set_r_real_world": _summarize_set(set_r_records),
        "set_r_exclusions_summary": {
            "total_candidates_screened": screened_count,
            "total_excluded": len(set_r_exclusions),
            "counts_by_reason": dict(excl_counts),
        },
        "marker_checks": {
            "set_r_marker_hits": set_r_marker_hits,
            "set_l_changed_on_strip": set_l_changed_on_strip,
        },
    }

    (RESULTS_DIR / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (RESULTS_DIR / "E3_BENIGN_ADDENDUM_REPORT.md").write_text(_render_report(metrics), encoding="utf-8")

    print("[5/5] Done!")
    print(f"      Set L Test (n={metrics['set_l_test']['n']}): FP={metrics['set_l_test']['chrome_fp']} ({metrics['set_l_test']['chrome_fpr']*100:.2f}% {metrics['set_l_test']['chrome_fpr_ci95']})")
    print(f"      Set R Real (n={metrics['set_r_real_world']['n']}): FP={metrics['set_r_real_world']['chrome_fp']} ({metrics['set_r_real_world']['chrome_fpr']*100:.2f}% {metrics['set_r_real_world']['chrome_fpr_ci95']})")
    return metrics


if __name__ == "__main__":
    run_benign_addendum()
