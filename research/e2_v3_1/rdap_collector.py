#!/usr/bin/env python3
"""
E2 v3.1 — PART 2: Real Live RDAP Collector + Pre-Modeling Age-Balance Audit
===========================================================================
Queries authoritative live RDAP servers (via ai_engine/domain_intel.py) for every
domain in research/results/e2_v3_1/domains_provenance.json.

Implements PREREGISTRATION.md:
  - Persists EVERY raw RDAP JSON body + query UTC timestamp + retry/backoff log to
    research/results/e2_v3_1/rdap_raw/<registrable_domain>.json.
  - Computes BOTH `age_at_seen_days = (feed_timestamp_utc - registration_date_utc) / 86400`
    (primary feature) AND `age_at_query_days = (query_utc - registration_date_utc) / 86400`.
  - Post-feed re-registration guard: if registration_date > feed_timestamp by <= 2 days,
    clamps age_at_seen_days to 0.0; if > 2 days, marks outcome = `post_feed_reregistration`
    and sets age_at_seen_days = None.
  - Accounts for EVERY domain by outcome x class x split.
  - Computes age distributions (median, share <= 365d, share > 1095d) per
    class x source x split AND evaluates the pre-registered age-balance gate BEFORE modeling.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import statistics
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3_1"
RDAP_RAW_DIR = RESULTS_DIR / "rdap_raw"

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import (
    FALLBACK_RDAP,
    RDAP_AGGREGATOR,
    USER_AGENT,
    _load_bootstrap,
    _parse_rdap,
    _to_utc,
)

UTC = dt.timezone.utc
RDAP_TIMEOUT_SEC = 10.0
MAX_RATE_LIMIT_RETRIES = 3
BACKOFF_SCHEDULE_SEC = (1.5, 3.0, 6.0)
PER_HOST_MIN_INTERVAL_SEC = 0.28

# Pre-registered age-balance gate thresholds (PREREGISTRATION.md Section 3)
MAX_SHARE_SHIFT_PP = 0.20

_host_locks: Dict[str, threading.Lock] = defaultdict(threading.Lock)
_host_last_call: Dict[str, float] = {}
_locks_guard = threading.Lock()


def _throttle_host(base_url: str) -> None:
    host = (urlparse(base_url).hostname or base_url).lower()
    with _locks_guard:
        lock = _host_locks[host]
    with lock:
        now = time.monotonic()
        last = _host_last_call.get(host, 0.0)
        wait = PER_HOST_MIN_INTERVAL_SEC - (now - last)
        if wait > 0:
            time.sleep(wait)
        _host_last_call[host] = time.monotonic()


def _safe_filename(registrable: str) -> str:
    return registrable.replace("/", "_").replace(":", "_") + ".json"


def query_single_domain_rdap(
    registrable: str,
    feed_timestamp_utc: str,
    bootstrap_map: Dict[str, List[str]],
) -> Dict[str, Any]:
    tld = registrable.rsplit(".", 1)[-1].lower()
    auth_bases = list(bootstrap_map.get(tld) or FALLBACK_RDAP.get(tld, []))
    authoritative_set = set(auth_bases)
    bases = list(auth_bases) if auth_bases else [RDAP_AGGREGATOR]
    if RDAP_AGGREGATOR not in bases:
        bases.append(RDAP_AGGREGATOR)

    feed_dt = _to_utc(feed_timestamp_utc)

    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": f"{USER_AGENT} CloakTrace-E2v3.1",
            "Accept": "application/rdap+json, application/json",
        }
    )

    total_retries = 0
    backoff_log: List[Dict[str, Any]] = []
    last_http_status: Optional[int] = None
    last_url: Optional[str] = None
    last_error: Optional[str] = None
    saw_rate_limit = False
    saw_timeout = False
    query_utc = dt.datetime.now(UTC)

    for base in bases:
        url = f"{base.rstrip('/')}/domain/{registrable}"
        last_url = url
        is_auth = base in authoritative_set
        attempt = 0

        while True:
            _throttle_host(base)
            query_utc = dt.datetime.now(UTC)
            try:
                r = session.get(url, timeout=RDAP_TIMEOUT_SEC, verify=certifi.where())
            except requests.exceptions.Timeout as e:
                saw_timeout = True
                last_error = f"Timeout: {e.__class__.__name__}"
                if attempt < 1:
                    attempt += 1
                    total_retries += 1
                    backoff_log.append({"url": url, "reason": "timeout", "sleep_sec": 1.0})
                    time.sleep(1.0)
                    continue
                break
            except requests.RequestException as e:
                last_error = f"RequestException: {e.__class__.__name__}"
                break

            last_http_status = r.status_code

            if r.status_code in (429, 503):
                saw_rate_limit = True
                last_error = f"HTTP {r.status_code}"
                if attempt < MAX_RATE_LIMIT_RETRIES:
                    sleep_s = BACKOFF_SCHEDULE_SEC[min(attempt, len(BACKOFF_SCHEDULE_SEC) - 1)]
                    retry_after = r.headers.get("Retry-After")
                    if retry_after and retry_after.isdigit():
                        sleep_s = min(12.0, max(sleep_s, float(retry_after)))
                    attempt += 1
                    total_retries += 1
                    backoff_log.append({"url": url, "status": r.status_code, "sleep_sec": sleep_s})
                    time.sleep(sleep_s)
                    continue
                break

            if r.status_code == 200:
                try:
                    raw_json = r.json()
                except ValueError:
                    last_error = "Invalid JSON body in HTTP 200 RDAP response"
                    break

                parsed = _parse_rdap(raw_json)
                reg_dt = _to_utc(parsed.get("created"))
                if reg_dt is None:
                    return {
                        "registrable_domain": registrable,
                        "tld": tld,
                        "query_utc": query_utc.isoformat(),
                        "feed_timestamp_utc": feed_timestamp_utc,
                        "rdap_url": url,
                        "authoritative_rdap_server": is_auth,
                        "http_status": 200,
                        "outcome": "missing_registration_date",
                        "registration_date_utc": None,
                        "expiration_date_utc": parsed.get("expires"),
                        "age_at_query_days": None,
                        "age_at_seen_days": None,
                        "registrar": parsed.get("registrar"),
                        "retries": total_retries,
                        "backoff_log": backoff_log,
                        "error": "RDAP HTTP 200 returned without registration eventDate",
                        "raw_rdap_response": raw_json,
                    }

                age_query = round((query_utc - reg_dt).total_seconds() / 86400.0, 4)
                if -2.0 < age_query < 0.0:
                    age_query = 0.0

                age_seen: Optional[float] = None
                outcome = "success"
                err = None
                if feed_dt is not None:
                    raw_seen = (feed_dt - reg_dt).total_seconds() / 86400.0
                    if raw_seen >= 0.0:
                        age_seen = round(raw_seen, 4)
                    elif raw_seen >= -2.0:
                        age_seen = 0.0
                    else:
                        # Registered > 2 days AFTER feed sighting -> post-feed re-registration
                        outcome = "post_feed_reregistration"
                        age_seen = None
                        err = f"registration_date_utc is {-raw_seen:.2f} days after feed_timestamp_utc"

                return {
                    "registrable_domain": registrable,
                    "tld": tld,
                    "query_utc": query_utc.isoformat(),
                    "feed_timestamp_utc": feed_timestamp_utc,
                    "rdap_url": url,
                    "authoritative_rdap_server": is_auth,
                    "http_status": 200,
                    "outcome": outcome,
                    "registration_date_utc": reg_dt.isoformat(),
                    "expiration_date_utc": parsed.get("expires"),
                    "age_at_query_days": age_query,
                    "age_at_seen_days": age_seen,
                    "registrar": parsed.get("registrar"),
                    "retries": total_retries,
                    "backoff_log": backoff_log,
                    "error": err,
                    "raw_rdap_response": raw_json,
                }

            if r.status_code == 404:
                if is_auth:
                    return {
                        "registrable_domain": registrable,
                        "tld": tld,
                        "query_utc": query_utc.isoformat(),
                        "feed_timestamp_utc": feed_timestamp_utc,
                        "rdap_url": url,
                        "authoritative_rdap_server": True,
                        "http_status": 404,
                        "outcome": "not_registered",
                        "registration_date_utc": None,
                        "expiration_date_utc": None,
                        "age_at_query_days": None,
                        "age_at_seen_days": None,
                        "registrar": None,
                        "retries": total_retries,
                        "backoff_log": backoff_log,
                        "error": "Authoritative RDAP returned HTTP 404",
                        "raw_rdap_response": {"http_status": 404, "body_snippet": r.text[:400]},
                    }
                last_error = "Unsupported TLD (no IANA RDAP server and rdap.org returned 404)"
                break

            last_error = f"HTTP {r.status_code}"
            break

    if saw_rate_limit and last_http_status in (429, 503):
        outcome = "rate_limited"
    elif not auth_bases and (last_http_status in (400, 404, 501) or (last_error and "Unsupported TLD" in last_error)):
        outcome = "unsupported_tld"
    elif saw_timeout:
        outcome = "timeout"
    else:
        outcome = "http_error"

    return {
        "registrable_domain": registrable,
        "tld": tld,
        "query_utc": query_utc.isoformat(),
        "feed_timestamp_utc": feed_timestamp_utc,
        "rdap_url": last_url,
        "authoritative_rdap_server": bool(auth_bases),
        "http_status": last_http_status,
        "outcome": outcome,
        "registration_date_utc": None,
        "expiration_date_utc": None,
        "age_at_query_days": None,
        "age_at_seen_days": None,
        "registrar": None,
        "retries": total_retries,
        "backoff_log": backoff_log,
        "error": last_error,
        "raw_rdap_response": None,
    }


def _age_stats(ages: List[float]) -> Dict[str, Any]:
    if not ages:
        return {
            "n_observed": 0,
            "median_days": None,
            "mean_days": None,
            "n_le_365d": 0,
            "share_le_365d": None,
            "n_gt_1095d": 0,
            "share_gt_1095d": None,
        }
    n = len(ages)
    n_young = sum(1 for a in ages if a <= 365.0)
    n_old = sum(1 for a in ages if a > 1095.0)
    return {
        "n_observed": n,
        "median_days": round(float(statistics.median(ages)), 2),
        "mean_days": round(float(statistics.mean(ages)), 2),
        "n_le_365d": n_young,
        "share_le_365d": round(n_young / n, 4),
        "n_gt_1095d": n_old,
        "share_gt_1095d": round(n_old / n, 4),
    }


def compute_age_balance_report(domains: List[Dict[str, Any]], results_by_reg: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Computes age_at_seen & age_at_query stats per class x source x split and checks PREREGISTRATION gate."""
    by_class_split_seen: Dict[str, List[float]] = defaultdict(list)
    by_class_split_query: Dict[str, List[float]] = defaultdict(list)
    by_class_source_split_seen: Dict[str, List[float]] = defaultdict(list)
    by_class_overall_seen: Dict[str, List[float]] = defaultdict(list)

    for d in domains:
        reg = d["registrable_domain"]
        rec = results_by_reg[reg]
        cls = "phishing" if d["label"] == 1 else "legitimate"
        sp = d["cohort_split"]
        src = d["source"]

        if rec.get("age_at_query_days") is not None:
            by_class_split_query[f"{cls}|{sp}"].append(float(rec["age_at_query_days"]))
        if rec["outcome"] == "success" and rec.get("age_at_seen_days") is not None:
            age_s = float(rec["age_at_seen_days"])
            by_class_split_seen[f"{cls}|{sp}"].append(age_s)
            by_class_source_split_seen[f"{cls}|{src}|{sp}"].append(age_s)
            by_class_overall_seen[cls].append(age_s)

    class_split_stats = {k: _age_stats(v) for k, v in sorted(by_class_split_seen.items())}
    class_split_query_stats = {k: _age_stats(v) for k, v in sorted(by_class_split_query.items())}
    class_source_split_stats = {k: _age_stats(v) for k, v in sorted(by_class_source_split_seen.items())}
    class_overall_stats = {k: _age_stats(v) for k, v in sorted(by_class_overall_seen.items())}

    # Evaluate pre-registered gate
    checks: Dict[str, Any] = {}
    all_passed = True
    for cls in ("legitimate", "phishing"):
        tr = class_split_stats.get(f"{cls}|train", _age_stats([]))
        te = class_split_stats.get(f"{cls}|test", _age_stats([]))
        d_young = abs((tr["share_le_365d"] or 0.0) - (te["share_le_365d"] or 0.0))
        d_old = abs((tr["share_gt_1095d"] or 0.0) - (te["share_gt_1095d"] or 0.0))
        ok_young = d_young <= MAX_SHARE_SHIFT_PP
        ok_old = d_old <= MAX_SHARE_SHIFT_PP
        checks[f"{cls}_share_le_365d_shift"] = {
            "train": tr["share_le_365d"],
            "test": te["share_le_365d"],
            "abs_diff": round(d_young, 4),
            "threshold": MAX_SHARE_SHIFT_PP,
            "passed": ok_young,
        }
        checks[f"{cls}_share_gt_1095d_shift"] = {
            "train": tr["share_gt_1095d"],
            "test": te["share_gt_1095d"],
            "abs_diff": round(d_old, 4),
            "threshold": MAX_SHARE_SHIFT_PP,
            "passed": ok_old,
        }
        all_passed = all_passed and ok_young and ok_old

    tr_leg_med = class_split_stats.get("legitimate|train", {}).get("median_days") or 0.0
    tr_phi_med = class_split_stats.get("phishing|train", {}).get("median_days") or 0.0
    te_leg_med = class_split_stats.get("legitimate|test", {}).get("median_days") or 0.0
    te_phi_med = class_split_stats.get("phishing|test", {}).get("median_days") or 0.0
    tr_diff = tr_leg_med - tr_phi_med
    te_diff = te_leg_med - te_phi_med
    same_sign = (tr_diff > 0 and te_diff > 0) or (tr_diff < 0 and te_diff < 0) or (tr_diff == 0 and te_diff == 0)
    checks["median_age_direction_consistent"] = {
        "train_legit_minus_phish_days": round(tr_diff, 2),
        "test_legit_minus_phish_days": round(te_diff, 2),
        "passed": same_sign,
    }
    all_passed = all_passed and same_sign

    return {
        "primary_age_metric": "age_at_seen_days",
        "by_class_overall_seen": class_overall_stats,
        "by_class_split_seen": class_split_stats,
        "by_class_split_query": class_split_query_stats,
        "by_class_source_split_seen": class_source_split_stats,
        "preregistered_balance_gate": {
            "max_share_shift_threshold": MAX_SHARE_SHIFT_PP,
            "all_gates_passed": all_passed,
            "checks": checks,
        },
    }


def collect_all_rdap(max_workers: int = 12, resume: bool = True) -> Dict[str, Any]:
    prov = json.loads((RESULTS_DIR / "domains_provenance.json").read_text(encoding="utf-8"))
    domains = prov["domains"]
    RDAP_RAW_DIR.mkdir(parents=True, exist_ok=True)

    boot_session = requests.Session()
    boot_session.headers.update({"User-Agent": USER_AGENT})
    bootstrap_map = _load_bootstrap(boot_session)
    print(f"[RDAP v3.1] Loaded IANA bootstrap ({len(bootstrap_map)} TLDs). Querying {len(domains)} unique domains...")

    t0 = time.monotonic()
    rdap_start_utc = dt.datetime.now(UTC).isoformat()

    results_by_reg: Dict[str, Dict[str, Any]] = {}
    to_query: List[Dict[str, Any]] = []
    for d in domains:
        reg = d["registrable_domain"]
        raw_file = RDAP_RAW_DIR / _safe_filename(reg)
        if resume and raw_file.is_file():
            results_by_reg[reg] = json.loads(raw_file.read_text(encoding="utf-8"))
        else:
            to_query.append(d)

    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        fut_map = {
            ex.submit(query_single_domain_rdap, d["registrable_domain"], d["feed_timestamp_utc"], bootstrap_map): d["registrable_domain"]
            for d in to_query
        }
        for fut in concurrent.futures.as_completed(fut_map):
            reg = fut_map[fut]
            rec = fut.result()
            results_by_reg[reg] = rec
            (RDAP_RAW_DIR / _safe_filename(reg)).write_text(
                json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            completed += 1
            if completed % 100 == 0 or completed == len(to_query):
                print(f"            RDAP progress: {completed}/{len(to_query)} ({time.monotonic() - t0:.1f}s)")

    rdap_end_utc = dt.datetime.now(UTC).isoformat()

    outcomes_overall = Counter()
    outcomes_by_class = {"legitimate": Counter(), "phishing": Counter()}
    outcomes_by_class_split: Dict[str, Counter] = defaultdict(Counter)
    retries_total = 0
    retried_domains = 0

    for d in domains:
        reg = d["registrable_domain"]
        rec = results_by_reg[reg]
        cls = "phishing" if d["label"] == 1 else "legitimate"
        sp = d["cohort_split"]
        outc = rec["outcome"]
        outcomes_overall[outc] += 1
        outcomes_by_class[cls][outc] += 1
        outcomes_by_class_split[f"{cls}|{sp}"][outc] += 1
        retries_total += int(rec.get("retries", 0))
        if rec.get("retries", 0) > 0:
            retried_domains += 1

    age_balance = compute_age_balance_report(domains, results_by_reg)

    summary = {
        "rdap_query_window": {
            "start_utc": rdap_start_utc,
            "end_utc": rdap_end_utc,
            "elapsed_sec": round(time.monotonic() - t0, 2),
        },
        "total_domains_queried": len(domains),
        "total_retries": retries_total,
        "domains_with_retries": retried_domains,
        "outcomes_overall": dict(outcomes_overall),
        "outcomes_by_class": {k: dict(v) for k, v in outcomes_by_class.items()},
        "outcomes_by_class_split": {k: dict(v) for k, v in sorted(outcomes_by_class_split.items())},
        "age_distribution_and_balance": age_balance,
    }

    summary_path = RESULTS_DIR / "rdap_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[✓] Saved {summary_path}")
    print("    Outcomes overall:", dict(outcomes_overall))
    print("    Pre-registered age-balance gate passed:", age_balance["preregistered_balance_gate"]["all_gates_passed"])
    for k, v in age_balance["by_class_source_split_seen"].items():
        print(f"    {k:44s} | n={v['n_observed']:3d} | med={v['median_days']}d | <=365d={v['share_le_365d']} | >1095d={v['share_gt_1095d']}")
    return summary


if __name__ == "__main__":
    collect_all_rdap()
