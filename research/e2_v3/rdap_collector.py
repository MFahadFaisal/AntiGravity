#!/usr/bin/env python3
"""
E2 v3 — PART 2: Real Live RDAP Collector with Raw Persistence & Backoff
=======================================================================
Queries authoritative live RDAP servers (via ai_engine/domain_intel.py bootstrap
and parser) for every domain in research/results/e2_v3/domains_provenance.json.

Guarantees:
  - NEVER assigns, estimates, or infers a domain's age from its class label.
  - Persists EVERY raw RDAP response body + query UTC timestamp + HTTP status +
    retry/backoff metadata to research/results/e2_v3/rdap_raw/<domain>.json.
  - Retries HTTP 429 / 503 with exponential backoff and records every retry.
  - Accounts for EVERY domain in one mutually exclusive outcome category:
      success | missing_registration_date | rate_limited | unsupported_tld |
      timeout | not_registered | http_error
  - Reports counts per outcome and per class in research/results/e2_v3/rdap_summary.json.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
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
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3"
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
PER_HOST_MIN_INTERVAL_SEC = 0.35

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
    bootstrap_map: Dict[str, List[str]],
) -> Dict[str, Any]:
    """
    Queries live RDAP for a single registrable domain and returns a full auditable
    record containing raw RDAP JSON (when HTTP 200), query_utc, retries, and outcome.
    """
    tld = registrable.rsplit(".", 1)[-1].lower()
    auth_bases = list(bootstrap_map.get(tld) or FALLBACK_RDAP.get(tld, []))
    authoritative_set = set(auth_bases)

    # Always attempt authoritative RDAP servers first; fall back to rdap.org if TLD absent
    bases = list(auth_bases) if auth_bases else [RDAP_AGGREGATOR]
    if RDAP_AGGREGATOR not in bases:
        bases.append(RDAP_AGGREGATOR)

    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": f"{USER_AGENT} CloakTrace-E2v3",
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
                if reg_dt is not None:
                    age_days = round((query_utc - reg_dt).total_seconds() / 86400.0, 4)
                    # Guard against clock skew yielding slightly negative age for brand-new domains
                    if age_days < 0.0 and age_days > -2.0:
                        age_days = 0.0
                    return {
                        "registrable_domain": registrable,
                        "tld": tld,
                        "query_utc": query_utc.isoformat(),
                        "rdap_url": url,
                        "authoritative_rdap_server": is_auth,
                        "http_status": 200,
                        "outcome": "success",
                        "registration_date_utc": reg_dt.isoformat(),
                        "expiration_date_utc": parsed.get("expires"),
                        "age_days": age_days,
                        "registrar": parsed.get("registrar"),
                        "retries": total_retries,
                        "backoff_log": backoff_log,
                        "error": None,
                        "raw_rdap_response": raw_json,
                    }
                else:
                    return {
                        "registrable_domain": registrable,
                        "tld": tld,
                        "query_utc": query_utc.isoformat(),
                        "rdap_url": url,
                        "authoritative_rdap_server": is_auth,
                        "http_status": 200,
                        "outcome": "missing_registration_date",
                        "registration_date_utc": None,
                        "expiration_date_utc": parsed.get("expires"),
                        "age_days": None,
                        "registrar": parsed.get("registrar"),
                        "retries": total_retries,
                        "backoff_log": backoff_log,
                        "error": "RDAP HTTP 200 returned without registration eventDate",
                        "raw_rdap_response": raw_json,
                    }

            if r.status_code == 404:
                if is_auth:
                    return {
                        "registrable_domain": registrable,
                        "tld": tld,
                        "query_utc": query_utc.isoformat(),
                        "rdap_url": url,
                        "authoritative_rdap_server": True,
                        "http_status": 404,
                        "outcome": "not_registered",
                        "registration_date_utc": None,
                        "expiration_date_utc": None,
                        "age_days": None,
                        "registrar": None,
                        "retries": total_retries,
                        "backoff_log": backoff_log,
                        "error": "Authoritative RDAP returned HTTP 404",
                        "raw_rdap_response": {"http_status": 404, "body_snippet": r.text[:400]},
                    }
                else:
                    last_error = "Unsupported TLD (no IANA RDAP server and rdap.org returned 404)"
                    break

            last_error = f"HTTP {r.status_code}"
            break

    # Determine final non-success outcome
    if saw_rate_limit and last_http_status in (429, 503):
        outcome = "rate_limited"
    elif not auth_bases and (last_http_status == 404 or (last_error and "Unsupported TLD" in last_error)):
        outcome = "unsupported_tld"
    elif saw_timeout:
        outcome = "timeout"
    elif not auth_bases and last_http_status in (400, 404, 501):
        outcome = "unsupported_tld"
    else:
        outcome = "http_error"

    return {
        "registrable_domain": registrable,
        "tld": tld,
        "query_utc": query_utc.isoformat(),
        "rdap_url": last_url,
        "authoritative_rdap_server": bool(auth_bases),
        "http_status": last_http_status,
        "outcome": outcome,
        "registration_date_utc": None,
        "expiration_date_utc": None,
        "age_days": None,
        "registrar": None,
        "retries": total_retries,
        "backoff_log": backoff_log,
        "error": last_error,
        "raw_rdap_response": None,
    }


def collect_all_rdap(max_workers: int = 8, resume: bool = False) -> Dict[str, Any]:
    prov_path = RESULTS_DIR / "domains_provenance.json"
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    domains = prov["domains"]

    RDAP_RAW_DIR.mkdir(parents=True, exist_ok=True)

    # Load IANA RDAP bootstrap via ai_engine/domain_intel.py
    boot_session = requests.Session()
    boot_session.headers.update({"User-Agent": USER_AGENT})
    bootstrap_map = _load_bootstrap(boot_session)
    print(f"[RDAP] Loaded IANA bootstrap map ({len(bootstrap_map)} TLDs). Querying {len(domains)} unique domains...")

    t0 = time.monotonic()
    rdap_start_utc = dt.datetime.now(UTC).isoformat()

    results_by_reg: Dict[str, Dict[str, Any]] = {}
    to_query: List[str] = []
    for d in domains:
        reg = d["registrable_domain"]
        raw_file = RDAP_RAW_DIR / _safe_filename(reg)
        if resume and raw_file.is_file():
            results_by_reg[reg] = json.loads(raw_file.read_text(encoding="utf-8"))
        else:
            to_query.append(reg)

    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        fut_map = {ex.submit(query_single_domain_rdap, reg, bootstrap_map): reg for reg in to_query}
        for fut in concurrent.futures.as_completed(fut_map):
            reg = fut_map[fut]
            rec = fut.result()
            results_by_reg[reg] = rec
            (RDAP_RAW_DIR / _safe_filename(reg)).write_text(
                json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8"
            )
            completed += 1
            if completed % 50 == 0 or completed == len(to_query):
                print(f"       RDAP progress: {completed}/{len(to_query)} ({time.monotonic() - t0:.1f}s)")

    rdap_end_utc = dt.datetime.now(UTC).isoformat()

    # Summarize outcomes overall and per class (and per split)
    outcomes_overall = Counter()
    outcomes_by_class = {"legitimate": Counter(), "phishing": Counter()}
    retries_total = 0
    retried_domains = 0

    legit_observed_ages: List[float] = []
    phish_observed_ages: List[float] = []
    legit_observed_test_ages: List[float] = []
    phish_observed_test_ages: List[float] = []

    for d in domains:
        reg = d["registrable_domain"]
        rec = results_by_reg[reg]
        cls_name = "phishing" if d["label"] == 1 else "legitimate"
        outc = rec["outcome"]
        outcomes_overall[outc] += 1
        outcomes_by_class[cls_name][outc] += 1
        retries_total += int(rec.get("retries", 0))
        if rec.get("retries", 0) > 0:
            retried_domains += 1
        if outc == "success" and rec.get("age_days") is not None:
            age = float(rec["age_days"])
            if d["label"] == 0:
                legit_observed_ages.append(age)
                if d["cohort_split"] == "test":
                    legit_observed_test_ages.append(age)
            else:
                phish_observed_ages.append(age)
                if d["cohort_split"] == "test":
                    phish_observed_test_ages.append(age)

    legit_recent_12m = sum(1 for a in legit_observed_ages if a <= 365.0)
    phish_old_3yr = sum(1 for a in phish_observed_ages if a > 1095.0)
    legit_test_recent_12m = sum(1 for a in legit_observed_test_ages if a <= 365.0)
    phish_test_old_3yr = sum(1 for a in phish_observed_test_ages if a > 1095.0)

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
        "outcomes_by_class": {
            "legitimate": dict(outcomes_by_class["legitimate"]),
            "phishing": dict(outcomes_by_class["phishing"]),
        },
        "achieved_age_composition_observed_rdap": {
            "legitimate_observed_n": len(legit_observed_ages),
            "legitimate_registered_within_12m_n": legit_recent_12m,
            "legitimate_registered_within_12m_share": round(legit_recent_12m / len(legit_observed_ages), 4) if legit_observed_ages else 0.0,
            "phishing_observed_n": len(phish_observed_ages),
            "phishing_older_than_3yr_n": phish_old_3yr,
            "phishing_older_than_3yr_share": round(phish_old_3yr / len(phish_observed_ages), 4) if phish_observed_ages else 0.0,
            "test_set_legitimate_observed_n": len(legit_observed_test_ages),
            "test_set_legitimate_within_12m_n": legit_test_recent_12m,
            "test_set_phishing_observed_n": len(phish_observed_test_ages),
            "test_set_phishing_older_than_3yr_n": phish_test_old_3yr,
        },
    }

    summary_path = RESULTS_DIR / "rdap_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[✓] Saved {summary_path}")
    print("    Outcomes overall:", dict(outcomes_overall))
    print("    Achieved composition:", json.dumps(summary["achieved_age_composition_observed_rdap"], indent=2))
    return summary


if __name__ == "__main__":
    collect_all_rdap()
