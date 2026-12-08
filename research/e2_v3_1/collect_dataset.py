#!/usr/bin/env python3
"""
E2 v3.1 — PART 1: Pre-Registered Matched-Source Temporal Domain Acquisition
===========================================================================
Implements PREREGISTRATION.md:
  - Target: >= 600 phishing + >= 600 legitimate unique registrable domains (~650/class, ~60/40 split).
  - Primary URL normalization: root-domain URLs ONLY (`https://<registrable_domain>/`) for BOTH
    classes (eliminating Tranco-vs-PhishTank path/query confounding); raw feed URL is also
    stored (`url_raw`) for the secondary full-URL sensitivity run.
  - Identical sources in Train and Test:
      * Phishing (label=1): PhishTank verified online feed (`online-valid.csv.gz`), using
        exact `submission_time` UTC timestamps.
      * Legitimate (label=0): 50% `tranco_verified_hn_story` (domains in Tranco Top-100k
        appearing in HN general `story` posts with exact `created_at` UTC timestamps) +
        50% `hn_show_hn_verified` (HN `Show HN` launches with exact `created_at` UTC
        timestamps, absent from PhishTank & OpenPhish, verified live HTTPS 200-399 with TLS).
  - Temporal cutoff: `2026-11-18T00:00:00+00:00` (Train < cutoff, Test >= cutoff), with
    zero `registrable_domain` overlap AND zero `sld_family` overlap.
  - NEVER assigns or infers domain age.

Outputs:
  research/results/e2_v3_1/domains_provenance.json
"""

from __future__ import annotations

import concurrent.futures
import csv
import datetime as dt
import gzip
import io
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3_1"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain

UTC = dt.timezone.utc
USER_AGENT = "CloakTrace-AI-E2v3.1-Research/3.1 (academic phishing forensics benchmark)"

# Pre-registered temporal split constants (locked in PREREGISTRATION.md)
TEMPORAL_CUTOFF_UTC = dt.datetime(2026, 11, 18, 0, 0, 0, tzinfo=UTC)
INITIAL_TRAIN_START_UTC = dt.datetime(2026, 10, 1, 0, 0, 0, tzinfo=UTC)
MIN_TRAIN_PHISH_BEFORE_FALLBACK = 360

# Fixed label-independent multi-tenant / shortener / UGC exclusion list
EXCLUDED_MULTI_TENANT_DOMAINS: Set[str] = {
    "google.com", "googleapis.com", "googleusercontent.com", "googledrive.com",
    "firebaseapp.com", "web.app", "appspot.com", "forms.gle", "goo.gl", "youtu.be", "youtube.com",
    "github.com", "github.io", "githubusercontent.com", "gitlab.com", "gitlab.io",
    "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com", "cloudflare.com",
    "vercel.app", "netlify.app", "herokuapp.com", "azurewebsites.net", "azureedge.net",
    "windows.net", "sharepoint.com", "onedrive.live.com", "live.com", "office.com", "microsoft.com",
    "amazonaws.com", "cloudfront.net", "awsapprunner.com",
    "blogspot.com", "wordpress.com", "wixsite.com", "weebly.com", "squarespace.com",
    "webflow.io", "framer.website", "framer.ai", "canva.site", "notion.site", "notion.so",
    "godaddysites.com", "myshopify.com", "square.site", "carrd.co", "substack.com", "medium.com",
    "linktr.ee", "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at",
    "duckdns.org", "ngrok.io", "ngrok-free.app", "repl.co", "replit.app", "glitch.me",
    "surge.sh", "000webhostapp.com", "rf.gd", "epizy.com", "render.com", "onrender.com",
    "fly.dev", "railway.app", "hf.co", "huggingface.co", "streamlit.app", "pythonanywhere.com",
    "reddit.com", "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com",
    "t.me", "telegram.org", "discord.gg", "discord.com", "whatsapp.com",
    "ycombinator.com", "arxiv.org", "wikipedia.org", "npmjs.com", "pypi.org", "crates.io",
    "docker.com", "archive.org", "vimeo.com", "tiktok.com", "pinterest.com", "apple.com",
    "play.google.com", "chromewebstore.google.com", "addons.mozilla.org", "npmjs.org",
    "b-cdn.net", "ipfs.io", "dweb.link", "pinata.cloud", "fleek.co",
    "forms.office.com", "sway.cloud.microsoft", "forms.cloud.microsoft", "typeform.com",
    "jotform.com", "surveymonkey.com", "docs.com", "dropbox.com", "box.com", "mega.nz",
    "sendgrid.net", "mailchimp.com", "list-manage.com", "hubspotpagebuilder.com",
    "hs-sites.com", "leadpages.co", "instapage.com", "unbouncepages.com",
    "site123.me", "strikingly.com", "jimdofree.com", "webnode.page", "ueniweb.com",
    "typedream.app", "super.site", "bio.link", "beacons.ai", "stan.store",
    "codeberg.org", "bitbucket.org", "sourceforge.net", "gist.github.com", "archive.ph",
    "archive.is", "web.archive.org", "bsky.app", "mastodon.social", "threads.net",
}


def sld_family(registrable: str) -> str:
    parts = (registrable or "").lower().split(".")
    return parts[0] if parts else ""


def biweekly_cohort(d: dt.datetime) -> str:
    half = "H1" if d.day <= 15 else "H2"
    return f"{d.strftime('%Y-%m')}-{half}"


def _parse_iso_utc(value: str) -> Optional[dt.datetime]:
    s = (value or "").strip()
    if not s:
        return None
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)
    except ValueError:
        return None


def _extract_valid_domain(url: str) -> Optional[Tuple[str, str]]:
    u = (url or "").strip()
    if not (u.startswith("http://") or u.startswith("https://")):
        return None
    try:
        host = extract_host(u)
    except ValueError:
        return None
    if all(ch.isdigit() or ch == "." for ch in host) or ":" in host:
        return None
    reg = registrable_domain(host)
    if not reg or "." not in reg:
        return None
    if reg in EXCLUDED_MULTI_TENANT_DOMAINS or any(
        host == ex or host.endswith("." + ex) for ex in EXCLUDED_MULTI_TENANT_DOMAINS
    ):
        return None
    return host, reg


def _fetch_phishtank(session: requests.Session) -> Tuple[List[Dict[str, Any]], Set[str]]:
    urls = [
        "https://data.phishtank.com/data/online-valid.csv.gz",
        "https://data.phishtank.com/data/online-valid.csv",
    ]
    text_data = None
    last_err = None
    for attempt in range(3):
        for url in urls:
            print(f"[1/5] Downloading PhishTank verified feed (attempt {attempt + 1}): {url}")
            try:
                r = session.get(url, timeout=45, verify=certifi.where())
                r.raise_for_status()
                text_data = (
                    gzip.decompress(r.content).decode("utf-8", errors="replace")
                    if url.endswith(".gz")
                    else r.text
                )
                break
            except Exception as e:
                last_err = e
                print(f"      Warning: {type(e).__name__}: {str(e)[:100]}")
                time.sleep(2.0 * (attempt + 1))
        if text_data is not None:
            break
    if text_data is None:
        raise RuntimeError(f"Failed to download PhishTank feed: {last_err}")

    rows = list(csv.DictReader(io.StringIO(text_data)))
    all_phish_regs: Set[str] = set()
    parsed: List[Dict[str, Any]] = []
    for row in rows:
        if (row.get("verified") or "").lower() != "yes":
            continue
        raw_url = (row.get("url") or "").strip()
        sub_dt = _parse_iso_utc(row.get("submission_time") or "")
        if not raw_url or not sub_dt:
            continue
        dom_info = _extract_valid_domain(raw_url)
        if not dom_info:
            continue
        host, reg = dom_info
        all_phish_regs.add(reg)
        parsed.append(
            {
                "source": "phishtank_online_valid",
                "source_id": str(row.get("phish_id") or ""),
                "feed_timestamp_utc": sub_dt.isoformat(),
                "feed_dt": sub_dt,
                "first_seen_cohort": biweekly_cohort(sub_dt),
                "url": f"https://{reg}/",
                "url_raw": raw_url,
                "host": host,
                "registrable_domain": reg,
                "sld_family": sld_family(reg),
                "label": 1,
            }
        )
    print(f"      PhishTank verified non-multi-tenant entries: {len(parsed)} (unique regs: {len(all_phish_regs)})")
    return parsed, all_phish_regs


def _fetch_openphish_blocklist(session: requests.Session) -> Set[str]:
    print("[2/5] Downloading OpenPhish feed for legitimate cross-check...")
    regs: Set[str] = set()
    try:
        r = session.get("https://openphish.com/feed.txt", timeout=15, verify=certifi.where())
        if r.status_code == 200:
            for line in r.text.splitlines():
                dom_info = _extract_valid_domain(line.strip())
                if dom_info:
                    regs.add(dom_info[1])
    except requests.RequestException:
        pass
    print(f"      OpenPhish cross-check domains: {len(regs)}")
    return regs


def _fetch_tranco_latest(session: requests.Session) -> Tuple[Dict[str, Any], Dict[str, int]]:
    print("[3/5] Downloading latest Tranco Top-100k list...")
    meta = session.get("https://tranco-list.eu/api/lists/date/latest", timeout=15, verify=certifi.where()).json()
    time.sleep(1.5)
    lid = meta["list_id"]
    r = session.get(f"https://tranco-list.eu/download/{lid}/100000", timeout=30, verify=certifi.where())
    r.raise_for_status()
    ranks: Dict[str, int] = {}
    for line in r.text.splitlines():
        parts = line.strip().split(",")
        if len(parts) == 2 and parts[0].isdigit():
            ranks[parts[1].strip().lower()] = int(parts[0])
    print(f"      Tranco latest ({lid}, {meta['created_on'][:10]}): {len(ranks)} domains")
    return meta, ranks


def _iter_time_slices(start_dt: dt.datetime, end_dt: dt.datetime, step_days: int = 5) -> List[Tuple[dt.datetime, dt.datetime]]:
    slices = []
    cur = start_dt
    while cur < end_dt:
        nxt = min(end_dt, cur + dt.timedelta(days=step_days))
        slices.append((cur, nxt))
        cur = nxt
    return slices


def _fetch_hn_tranco_stories(
    session: requests.Session,
    tranco_ranks: Dict[str, int],
    tranco_list_id: str,
    phish_blocklist: Set[str],
    start_dt: dt.datetime,
    end_dt: dt.datetime,
    split_name: str,
) -> List[Dict[str, Any]]:
    """
    Fetches general Hacker News `story` posts (excluding `show_hn`) in [start_dt, end_dt)
    whose registrable domain is verified in Tranco Top-100k and absent from phishing feeds.
    """
    by_reg: Dict[str, Dict[str, Any]] = {}
    slices = _iter_time_slices(start_dt, end_dt, step_days=4)
    for s_dt, e_dt in slices:
        s_ts, e_ts = int(s_dt.timestamp()), int(e_dt.timestamp())
        for page in range(0, 6):
            params = {
                "tags": "story",
                "hitsPerPage": 100,
                "page": page,
                "numericFilters": f"created_at_i>={s_ts},created_at_i<{e_ts}",
            }
            try:
                r = session.get("https://hn.algolia.com/api/v1/search_by_date", params=params, timeout=15, verify=certifi.where())
                if r.status_code != 200:
                    break
                hits = r.json().get("hits") or []
            except Exception:
                break
            if not hits:
                break
            for h in hits:
                tags = h.get("_tags") or []
                if "show_hn" in tags:
                    continue
                raw_url = (h.get("url") or "").strip()
                created = _parse_iso_utc(h.get("created_at") or "")
                if not raw_url or not created:
                    continue
                dom_info = _extract_valid_domain(raw_url)
                if not dom_info:
                    continue
                host, reg = dom_info
                if reg in phish_blocklist:
                    continue
                rank = tranco_ranks.get(reg) or tranco_ranks.get(host)
                if rank is None:
                    continue
                # Keep earliest sighting in window per registrable domain
                if reg not in by_reg or created < by_reg[reg]["feed_dt"]:
                    by_reg[reg] = {
                        "source": f"tranco_{tranco_list_id}_hn_story",
                        "source_id": f"hn_{h.get('objectID')}_tranco_rank_{rank}",
                        "feed_timestamp_utc": created.isoformat(),
                        "feed_dt": created,
                        "first_seen_cohort": biweekly_cohort(created),
                        "url": f"https://{reg}/",
                        "url_raw": raw_url,
                        "host": host,
                        "registrable_domain": reg,
                        "sld_family": sld_family(reg),
                        "label": 0,
                        "cohort_split": split_name,
                        "verification_method": f"tranco_top_100k_{tranco_list_id}_and_hn_story_absent_from_phish_feeds",
                    }
            time.sleep(0.08)
    items = list(by_reg.values())
    print(f"      Tranco+HN Story ({split_name}): {len(items)} unique verified established domains")
    return items


def _verify_https_live(url: str) -> bool:
    try:
        r = requests.get(
            url,
            timeout=6,
            allow_redirects=True,
            verify=certifi.where(),
            headers={"User-Agent": USER_AGENT},
            stream=True,
        )
        ok = 200 <= r.status_code < 400
        r.close()
        return ok
    except Exception:
        return False


def _fetch_show_hn(
    session: requests.Session,
    phish_blocklist: Set[str],
    exclude_regs: Set[str],
    start_dt: dt.datetime,
    end_dt: dt.datetime,
    split_name: str,
    target_verified: int,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    by_reg: Dict[str, Dict[str, Any]] = {}
    slices = _iter_time_slices(start_dt, end_dt, step_days=5)
    for s_dt, e_dt in slices:
        s_ts, e_ts = int(s_dt.timestamp()), int(e_dt.timestamp())
        for page in range(0, 6):
            params = {
                "tags": "show_hn",
                "hitsPerPage": 100,
                "page": page,
                "numericFilters": f"created_at_i>={s_ts},created_at_i<{e_ts}",
            }
            try:
                r = session.get("https://hn.algolia.com/api/v1/search_by_date", params=params, timeout=15, verify=certifi.where())
                if r.status_code != 200:
                    break
                hits = r.json().get("hits") or []
            except Exception:
                break
            if not hits:
                break
            for h in hits:
                raw_url = (h.get("url") or "").strip()
                created = _parse_iso_utc(h.get("created_at") or "")
                if not raw_url or not created:
                    continue
                dom_info = _extract_valid_domain(raw_url)
                if not dom_info:
                    continue
                host, reg = dom_info
                if reg in phish_blocklist or reg in exclude_regs:
                    continue
                if reg not in by_reg or created < by_reg[reg]["feed_dt"]:
                    by_reg[reg] = {
                        "source": "hn_show_hn_verified",
                        "source_id": str(h.get("objectID") or ""),
                        "feed_timestamp_utc": created.isoformat(),
                        "feed_dt": created,
                        "first_seen_cohort": biweekly_cohort(created),
                        "url": f"https://{reg}/",
                        "url_raw": raw_url,
                        "host": host,
                        "registrable_domain": reg,
                        "sld_family": sld_family(reg),
                        "label": 0,
                        "cohort_split": split_name,
                        "verification_method": "absent_from_phishtank_and_openphish+live_https_tls_200_399",
                    }
            time.sleep(0.08)

    candidates = list(by_reg.values())
    rng = random.Random(seed)
    rng.shuffle(candidates)
    pool = candidates[: min(len(candidates), int(target_verified * 1.7) + 60)]

    verified: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        fut_map = {ex.submit(_verify_https_live, c["url"]): c for c in pool}
        for fut in concurrent.futures.as_completed(fut_map):
            c = fut_map[fut]
            if fut.result():
                verified.append(c)
                if len(verified) >= target_verified:
                    break
    print(f"      Show HN ({split_name}): {len(candidates)} unique candidates -> {len(verified)} HTTPS-verified")
    return verified


def collect_dataset(
    target_phish_train: int = 390,
    target_phish_test: int = 260,
    seed: int = 42,
) -> Dict[str, Any]:
    window_start_run = dt.datetime.now(UTC)
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    phish_all, pt_regs = _fetch_phishtank(session)
    op_regs = _fetch_openphish_blocklist(session)
    phish_blocklist = pt_regs | op_regs

    tranco_meta, tranco_ranks = _fetch_tranco_latest(session)
    tranco_id = tranco_meta["list_id"]

    # Deduplicate PhishTank by registrable_domain keeping EARLIEST sighting within candidate window
    # Apply pre-registered window-extension fallback rule ONLY if Train < 360 unique domains
    train_start = INITIAL_TRAIN_START_UTC
    fallback_steps = 0
    while True:
        by_reg: Dict[str, Dict[str, Any]] = {}
        for e in sorted(phish_all, key=lambda x: x["feed_dt"]):
            if e["feed_dt"] < train_start:
                continue
            reg = e["registrable_domain"]
            if reg not in by_reg:
                by_reg[reg] = dict(e)
                by_reg[reg]["cohort_split"] = "train" if e["feed_dt"] < TEMPORAL_CUTOFF_UTC else "test"
        tr_cnt = sum(1 for v in by_reg.values() if v["cohort_split"] == "train")
        te_cnt = sum(1 for v in by_reg.values() if v["cohort_split"] == "test")
        print(f"      Window start {train_start.date()}: PhishTank train={tr_cnt}, test={te_cnt}")
        if tr_cnt >= MIN_TRAIN_PHISH_BEFORE_FALLBACK or train_start <= dt.datetime(2026, 6, 1, tzinfo=UTC):
            break
        train_start -= dt.timedelta(days=15)
        fallback_steps += 1

    phish_train_pool = [v for v in by_reg.values() if v["cohort_split"] == "train"]
    phish_test_pool = [v for v in by_reg.values() if v["cohort_split"] == "test"]
    rng = random.Random(seed)
    rng.shuffle(phish_train_pool)
    rng.shuffle(phish_test_pool)

    # Match legitimate counts to achieved phishing train/test targets (50% Tranco+HN story, 50% Show HN)
    actual_phish_train_target = min(target_phish_train, len(phish_train_pool))
    actual_phish_test_target = min(target_phish_test, len(phish_test_pool))

    n_story_train = actual_phish_train_target // 2
    n_showhn_train = actual_phish_train_target - n_story_train
    n_story_test = actual_phish_test_target // 2
    n_showhn_test = actual_phish_test_target - n_story_test

    print("[4/5] Fetching Tranco-verified HN story domains (identical source in Train & Test)...")
    story_train = _fetch_hn_tranco_stories(
        session, tranco_ranks, tranco_id, phish_blocklist, train_start, TEMPORAL_CUTOFF_UTC, "train"
    )
    story_test = _fetch_hn_tranco_stories(
        session, tranco_ranks, tranco_id, phish_blocklist, TEMPORAL_CUTOFF_UTC, window_start_run, "test"
    )
    # Remove any domain that appeared in Train stories from Test stories (first-seen belongs to Train!)
    story_train_regs = {x["registrable_domain"] for x in story_train}
    story_test = [x for x in story_test if x["registrable_domain"] not in story_train_regs]
    rng.shuffle(story_train)
    rng.shuffle(story_test)

    print("[5/5] Fetching & HTTPS-verifying Show HN recent legitimate cohorts...")
    all_story_regs = story_train_regs | {x["registrable_domain"] for x in story_test}
    showhn_train = _fetch_show_hn(
        session, phish_blocklist, all_story_regs, train_start, TEMPORAL_CUTOFF_UTC, "train",
        target_verified=n_showhn_train + 50, seed=seed,
    )
    showhn_train_regs = {x["registrable_domain"] for x in showhn_train}
    showhn_test = _fetch_show_hn(
        session, phish_blocklist, all_story_regs | showhn_train_regs, TEMPORAL_CUTOFF_UTC, window_start_run, "test",
        target_verified=n_showhn_test + 50, seed=seed + 1,
    )

    # Assemble strictly deduplicated dataset with zero domain & zero SLD-family overlap
    selected: List[Dict[str, Any]] = []
    used_regs: Set[str] = set()
    train_families: Set[str] = set()
    test_families: Set[str] = set()

    def _take(pool: List[Dict[str, Any]], limit: int, split: str) -> int:
        added = 0
        other_fams = test_families if split == "train" else train_families
        my_fams = train_families if split == "train" else test_families
        for item in pool:
            if added >= limit:
                break
            reg = item["registrable_domain"]
            fam = item["sld_family"]
            if reg in used_regs or not fam or fam in other_fams:
                continue
            used_regs.add(reg)
            my_fams.add(fam)
            clean_item = {k: v for k, v in item.items() if k != "feed_dt"}
            selected.append(clean_item)
            added += 1
        return added

    c_pt_tr = _take(phish_train_pool, actual_phish_train_target, "train")
    c_st_tr = _take(story_train, n_story_train, "train")
    c_sh_tr = _take(showhn_train, n_showhn_train, "train")

    c_pt_te = _take(phish_test_pool, actual_phish_test_target, "test")
    c_st_te = _take(story_test, n_story_test, "test")
    c_sh_te = _take(showhn_test, n_showhn_test, "test")

    window_end_run = dt.datetime.now(UTC)

    tr_regs = {x["registrable_domain"] for x in selected if x["cohort_split"] == "train"}
    te_regs = {x["registrable_domain"] for x in selected if x["cohort_split"] == "test"}
    assert len(tr_regs & te_regs) == 0, "Domain overlap detected!"
    assert len(train_families & test_families) == 0, "SLD family overlap detected!"

    out = {
        "collection_window": {
            "window_start_utc": window_start_run.isoformat(),
            "window_end_utc": window_end_run.isoformat(),
            "temporal_cutoff_utc": TEMPORAL_CUTOFF_UTC.isoformat(),
            "effective_train_window_start_utc": train_start.isoformat(),
            "fallback_window_extensions_15d": fallback_steps,
            "random_seed": seed,
        },
        "url_normalization_policy": {
            "primary_url_field": "url",
            "primary_format": "https://<registrable_domain>/ (root domain only for BOTH classes)",
            "secondary_url_field": "url_raw",
        },
        "sources": {
            "phishing": {
                "name": "PhishTank Verified Online Feed (identical in Train & Test)",
                "url": "https://data.phishtank.com/data/online-valid.csv.gz",
                "timestamp_field": "submission_time",
            },
            "legitimate_established": {
                "name": f"Tranco Top-100k ({tranco_id}, {tranco_meta['created_on'][:10]}) x Hacker News Story (identical in Train & Test)",
                "tranco_list_id": tranco_id,
                "tranco_created_on": tranco_meta["created_on"],
                "timestamp_field": "created_at (HN Algolia story)",
            },
            "legitimate_recent": {
                "name": "Hacker News Show HN Launches (identical in Train & Test)",
                "url": "https://hn.algolia.com/api/v1/search_by_date?tags=show_hn",
                "timestamp_field": "created_at",
                "verification": "absent from PhishTank & OpenPhish active feeds + live HTTPS GET 200-399 with valid TLS (certifi)",
            },
        },
        "excluded_multi_tenant_domain_count": len(EXCLUDED_MULTI_TENANT_DOMAINS),
        "counts": {
            "total": len(selected),
            "phishing_total": c_pt_tr + c_pt_te,
            "legitimate_total": c_st_tr + c_sh_tr + c_st_te + c_sh_te,
            "train_total": c_pt_tr + c_st_tr + c_sh_tr,
            "test_total": c_pt_te + c_st_te + c_sh_te,
            "train_phishing": c_pt_tr,
            "train_legit_tranco_story": c_st_tr,
            "train_legit_showhn": c_sh_tr,
            "test_phishing": c_pt_te,
            "test_legit_tranco_story": c_st_te,
            "test_legit_showhn": c_sh_te,
            "train_test_domain_overlap": len(tr_regs & te_regs),
            "train_test_sld_family_overlap": len(train_families & test_families),
        },
        "domains": selected,
    }

    out_path = RESULTS_DIR / "domains_provenance.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[✓] Saved {out_path}")
    print("    Counts:", json.dumps(out["counts"], indent=2))
    return out


if __name__ == "__main__":
    collect_dataset()
