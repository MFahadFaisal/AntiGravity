#!/usr/bin/env python3
"""
E2 v3 — PART 1: Fixed-Window Real-World Domain Acquisition
==========================================================
Collects deduplicated phishing and legitimate domains within a single fixed UTC
window from documented public sources:
  - Phishing (label=1):
      PhishTank verified online feed (https://data.phishtank.com/data/online-valid.csv)
      with exact per-URL `submission_time` UTC timestamps across 2026.
  - Legitimate (label=0):
      (a) Established: Tranco historical list 334VL (2026-06-01, Train cohort) and
          newly-entering domains in Tranco latest list Y82ZG (2026-12-05, Test cohort,
          present in Y82ZG and absent from 334VL).
      (b) Recently Registered Legitimate: Hacker News "Show HN" product/project launches
          (https://hn.algolia.com/api/v1/search_by_date?tags=show_hn) with exact
          `created_at` UTC timestamps before and after the temporal cutoff date
          (2026-09-01T00:00:00Z), verified legitimate via:
            1. Absence from PhishTank active phishing feed & OpenPhish active feed
            2. Live HTTPS reachability check (HTTP 200-399 with valid TLS certificate)

Hard Guarantees:
  - Excludes a fixed, label-independent list of shared multi-tenant hosting / shortener /
    social platforms identically from both classes to prevent registrable-domain label
    corruption (e.g., sites.google.com -> google.com).
  - Deduplicates strictly by `registrable_domain` AND prevents SLD-family overlap
    across train/test cohorts.
  - Records exact collection window start/end UTC, source provenance, and feed timestamps.
  - NEVER assigns or estimates domain age (age comes solely from real RDAP in Step 2).

Outputs:
  research/results/e2_v3/domains_provenance.json
"""

from __future__ import annotations

import concurrent.futures
import csv
import datetime as dt
import io
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import certifi
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
AI_ENGINE_DIR = ROOT_DIR / "ai_engine"
RESULTS_DIR = ROOT_DIR / "research" / "results" / "e2_v3"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

for p in (str(ROOT_DIR), str(AI_ENGINE_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from domain_intel import extract_host, registrable_domain

UTC = dt.timezone.utc
USER_AGENT = "CloakTrace-AI-E2v3-Research/3.0 (academic phishing forensics benchmark)"

# Fixed pre-registered temporal cutoff separating Train (< CUTOFF) and Test (>= CUTOFF)
TEMPORAL_CUTOFF_UTC = dt.datetime(2026, 9, 1, 0, 0, 0, tzinfo=UTC)
TRAIN_WINDOW_START_UTC = dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)

# Label-independent exclusion list of multi-tenant hosting, shorteners, code forges,
# and social/UGC platforms whose registrable domain does not identify the page operator.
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
    "b-cdn.net", "ipfs.io", "dweb.link", "pinata.cloud", "fleek.co", "surge.sh",
    "forms.office.com", "sway.cloud.microsoft", "forms.cloud.microsoft", "typeform.com",
    "jotform.com", "surveymonkey.com", "docs.com", "dropbox.com", "box.com", "mega.nz",
    "sendgrid.net", "mailchimp.com", "list-manage.com", "hubspotpagebuilder.com",
    "hs-sites.com", "leadpages.co", "instapage.com", "unbouncepages.com",
    "site123.me", "strikingly.com", "jimdofree.com", "webnode.page", "ueniweb.com",
    "typedream.app", "super.site", "bio.link", "beacons.ai", "stan.store",
}


def sld_family(registrable: str) -> str:
    """Extracts the second-level domain stem to prevent cross-TLD family leakage."""
    parts = (registrable or "").lower().split(".")
    return parts[0] if parts else ""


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
    """Returns (host, registrable_domain) if valid non-IP, non-multi-tenant HTTP(S) URL."""
    u = (url or "").strip()
    if not (u.startswith("http://") or u.startswith("https://")):
        return None
    try:
        host = extract_host(u)
    except ValueError:
        return None
    # Exclude raw IP addresses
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
    """Downloads verified online PhishTank CSV (with gzip fallback & retries) and returns parsed entries."""
    import gzip

    urls = [
        "https://data.phishtank.com/data/online-valid.csv.gz",
        "https://data.phishtank.com/data/online-valid.csv",
    ]
    text_data = None
    last_err = None
    for attempt in range(3):
        for url in urls:
            print(f"[1/4] Downloading PhishTank verified feed (attempt {attempt + 1}): {url}")
            try:
                r = session.get(url, timeout=45, verify=certifi.where())
                r.raise_for_status()
                if url.endswith(".gz"):
                    text_data = gzip.decompress(r.content).decode("utf-8", errors="replace")
                else:
                    text_data = r.text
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
        if sub_dt < TRAIN_WINDOW_START_UTC:
            continue
        parsed.append(
            {
                "source": "phishtank_online_valid",
                "source_id": str(row.get("phish_id") or ""),
                "feed_timestamp_utc": sub_dt.isoformat(),
                "first_seen_month": sub_dt.strftime("%Y-%m"),
                "url": raw_url,
                "host": host,
                "registrable_domain": reg,
                "sld_family": sld_family(reg),
                "label": 1,
                "cohort_split": "train" if sub_dt < TEMPORAL_CUTOFF_UTC else "test",
            }
        )
    print(f"      PhishTank parsed 2026 non-multi-tenant entries: {len(parsed)} (total unique regs: {len(all_phish_regs)})")
    return parsed, all_phish_regs


def _fetch_openphish_blocklist(session: requests.Session) -> Set[str]:
    """Downloads OpenPhish feed as an additional exclusion check for legitimate domain verification."""
    url = "https://openphish.com/feed.txt"
    print(f"[2/4] Downloading OpenPhish feed for legitimate-domain cross-check: {url}")
    regs: Set[str] = set()
    try:
        r = session.get(url, timeout=15)
        if r.status_code == 200:
            for line in r.text.splitlines():
                dom_info = _extract_valid_domain(line.strip())
                if dom_info:
                    regs.add(dom_info[1])
    except requests.RequestException:
        pass
    print(f"      OpenPhish cross-check domains: {len(regs)}")
    return regs


def _fetch_tranco_lists(session: requests.Session) -> Tuple[Dict[str, Any], List[Tuple[int, str]], Dict[str, Any], List[Tuple[int, str]]]:
    """Downloads Tranco earlier list (2026-06-01) and latest list (2026-12-05)."""
    print("[3/4] Downloading Tranco historical (2026-06-01) & latest lists...")
    meta_early = session.get("https://tranco-list.eu/api/lists/date/2026-06-01", timeout=15).json()
    time.sleep(2.0)
    meta_late = session.get("https://tranco-list.eu/api/lists/date/latest", timeout=15).json()
    time.sleep(2.0)

    # Download top 100k from each (fast, clean CSV)
    early_id = meta_early["list_id"]
    late_id = meta_late["list_id"]
    r_early = session.get(f"https://tranco-list.eu/download/{early_id}/100000", timeout=30)
    r_early.raise_for_status()
    time.sleep(2.0)
    r_late = session.get(f"https://tranco-list.eu/download/{late_id}/100000", timeout=30)
    r_late.raise_for_status()

    def _parse_tranco(text: str) -> List[Tuple[int, str]]:
        out = []
        for line in text.splitlines():
            parts = line.strip().split(",")
            if len(parts) == 2 and parts[0].isdigit():
                out.append((int(parts[0]), parts[1].strip().lower()))
        return out

    early_rows = _parse_tranco(r_early.text)
    late_rows = _parse_tranco(r_late.text)
    print(f"      Tranco early ({early_id}, {meta_early['created_on'][:10]}): {len(early_rows)} rows")
    print(f"      Tranco late  ({late_id}, {meta_late['created_on'][:10]}): {len(late_rows)} rows")
    return meta_early, early_rows, meta_late, late_rows


def _verify_https_live(url: str) -> bool:
    """Verifies that a Show HN candidate domain is live over HTTPS with valid TLS."""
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
    start_dt: dt.datetime,
    end_dt: dt.datetime,
    split_name: str,
    target_verified: int,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """
    Fetches Hacker News 'Show HN' product launches in [start_dt, end_dt) from
    hn.algolia.com and verifies legitimate live HTTPS availability.
    """
    start_ts = int(start_dt.timestamp())
    end_ts = int(end_dt.timestamp())
    candidates: List[Dict[str, Any]] = []
    seen_regs: Set[str] = set()

    # Query evenly across pages within the date window
    for page in range(0, 8):
        params = {
            "tags": "show_hn",
            "hitsPerPage": 100,
            "page": page,
            "numericFilters": f"created_at_i>={start_ts},created_at_i<{end_ts}",
        }
        r = session.get("https://hn.algolia.com/api/v1/search_by_date", params=params, timeout=15)
        if r.status_code != 200:
            break
        hits = r.json().get("hits") or []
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
            if reg in seen_regs or reg in phish_blocklist:
                continue
            seen_regs.add(reg)
            candidates.append(
                {
                    "source": "hn_show_hn_verified",
                    "source_id": str(h.get("objectID") or ""),
                    "feed_timestamp_utc": created.isoformat(),
                    "first_seen_month": created.strftime("%Y-%m"),
                    "url": raw_url,
                    "host": host,
                    "registrable_domain": reg,
                    "sld_family": sld_family(reg),
                    "label": 0,
                    "cohort_split": split_name,
                    "verification_method": "absent_from_phishtank_and_openphish+live_https_tls_200_399",
                }
            )
        time.sleep(0.25)

    rng = random.Random(seed)
    rng.shuffle(candidates)
    pool = candidates[: min(len(candidates), target_verified * 2 + 40)]

    verified: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        fut_map = {ex.submit(_verify_https_live, c["url"]): c for c in pool}
        for fut in concurrent.futures.as_completed(fut_map):
            c = fut_map[fut]
            if fut.result():
                verified.append(c)
                if len(verified) >= target_verified:
                    break
    verified.sort(key=lambda x: x["feed_timestamp_utc"])
    print(f"      Show HN ({split_name}): {len(candidates)} unique candidates -> {len(verified)} HTTPS-verified")
    return verified


def collect_dataset(
    n_phish_train: int = 150,
    n_phish_test: int = 100,
    n_tranco_train: int = 60,
    n_tranco_test: int = 40,
    n_showhn_train: int = 90,
    n_showhn_test: int = 60,
    seed: int = 42,
) -> Dict[str, Any]:
    window_start = dt.datetime.now(UTC)
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    phish_all, pt_regs = _fetch_phishtank(session)
    op_regs = _fetch_openphish_blocklist(session)
    phish_blocklist = pt_regs | op_regs

    meta_early, tranco_early, meta_late, tranco_late = _fetch_tranco_lists(session)
    early_set = {d for _, d in tranco_early}

    print("[4/4] Fetching & HTTPS-verifying Show HN recent legitimate cohorts...")
    showhn_train = _fetch_show_hn(
        session, phish_blocklist, TRAIN_WINDOW_START_UTC, TEMPORAL_CUTOFF_UTC, "train", target_verified=n_showhn_train + 25, seed=seed
    )
    showhn_test = _fetch_show_hn(
        session, phish_blocklist, TEMPORAL_CUTOFF_UTC, window_start, "test", target_verified=n_showhn_test + 25, seed=seed + 1
    )

    # Deduplicate PhishTank by registrable_domain keeping EARLIEST submission_time per domain
    phish_by_reg: Dict[str, Dict[str, Any]] = {}
    for entry in sorted(phish_all, key=lambda x: x["feed_timestamp_utc"]):
        reg = entry["registrable_domain"]
        if reg not in phish_by_reg:
            phish_by_reg[reg] = entry

    phish_train_pool = [e for e in phish_by_reg.values() if e["cohort_split"] == "train"]
    phish_test_pool = [e for e in phish_by_reg.values() if e["cohort_split"] == "test"]

    rng = random.Random(seed)
    rng.shuffle(phish_train_pool)
    rng.shuffle(phish_test_pool)

    # Build Tranco pools (ranks 500..100000 to avoid trivially allowlisted top-500 giants)
    tranco_train_pool: List[Dict[str, Any]] = []
    seen_tr = set()
    for rank, dom in tranco_early:
        if rank < 500:
            continue
        dom_info = _extract_valid_domain(f"https://{dom}/")
        if not dom_info:
            continue
        host, reg = dom_info
        if reg in seen_tr or reg in phish_blocklist:
            continue
        seen_tr.add(reg)
        tranco_train_pool.append(
            {
                "source": f"tranco_{meta_early['list_id']}",
                "source_id": f"rank_{rank}",
                "feed_timestamp_utc": _parse_iso_utc(meta_early["created_on"]).isoformat(),
                "first_seen_month": meta_early["created_on"][:7],
                "url": f"https://{reg}/",
                "host": reg,
                "registrable_domain": reg,
                "sld_family": sld_family(reg),
                "label": 0,
                "cohort_split": "train",
                "verification_method": f"tranco_top_100k_list_{meta_early['list_id']}_absent_from_phish_feeds",
            }
        )

    tranco_test_pool: List[Dict[str, Any]] = []
    seen_tr_late = set()
    for rank, dom in tranco_late:
        if rank < 500 or dom in early_set:
            continue
        dom_info = _extract_valid_domain(f"https://{dom}/")
        if not dom_info:
            continue
        host, reg = dom_info
        if reg in seen_tr_late or reg in seen_tr or reg in phish_blocklist:
            continue
        seen_tr_late.add(reg)
        tranco_test_pool.append(
            {
                "source": f"tranco_{meta_late['list_id']}_new_entry",
                "source_id": f"rank_{rank}",
                "feed_timestamp_utc": _parse_iso_utc(meta_late["created_on"]).isoformat(),
                "first_seen_month": meta_late["created_on"][:7],
                "url": f"https://{reg}/",
                "host": reg,
                "registrable_domain": reg,
                "sld_family": sld_family(reg),
                "label": 0,
                "cohort_split": "test",
                "verification_method": f"tranco_top_100k_new_entry_{meta_late['list_id']}_absent_from_{meta_early['list_id']}_and_phish_feeds",
            }
        )

    rng.shuffle(tranco_train_pool)
    rng.shuffle(tranco_test_pool)

    # Assemble final deduplicated dataset with STRICT zero registrable_domain AND zero SLD-family overlap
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
            selected.append(item)
            added += 1
        return added

    c_pt_tr = _take(phish_train_pool, n_phish_train, "train")
    c_sh_tr = _take(showhn_train, n_showhn_train, "train")
    c_tr_tr = _take(tranco_train_pool, n_tranco_train, "train")

    c_pt_te = _take(phish_test_pool, n_phish_test, "test")
    c_sh_te = _take(showhn_test, n_showhn_test, "test")
    c_tr_te = _take(tranco_test_pool, n_tranco_test, "test")

    window_end = dt.datetime.now(UTC)

    # Verify zero domain & zero SLD-family overlap
    tr_regs = {x["registrable_domain"] for x in selected if x["cohort_split"] == "train"}
    te_regs = {x["registrable_domain"] for x in selected if x["cohort_split"] == "test"}
    assert len(tr_regs & te_regs) == 0, "Domain overlap detected!"
    assert len(train_families & test_families) == 0, "SLD family overlap detected!"

    out = {
        "collection_window": {
            "window_start_utc": window_start.isoformat(),
            "window_end_utc": window_end.isoformat(),
            "temporal_cutoff_utc": TEMPORAL_CUTOFF_UTC.isoformat(),
            "train_window_start_utc": TRAIN_WINDOW_START_UTC.isoformat(),
            "random_seed": seed,
        },
        "sources": {
            "phishing": {
                "name": "PhishTank Verified Online Feed",
                "url": "https://data.phishtank.com/data/online-valid.csv",
                "timestamp_field": "submission_time",
            },
            "legitimate_established": {
                "train_list": {
                    "list_id": meta_early["list_id"],
                    "created_on": meta_early["created_on"],
                    "url": f"https://tranco-list.eu/download/{meta_early['list_id']}/100000",
                },
                "test_list_new_entries": {
                    "list_id": meta_late["list_id"],
                    "created_on": meta_late["created_on"],
                    "url": f"https://tranco-list.eu/download/{meta_late['list_id']}/100000",
                    "rule": f"present in {meta_late['list_id']} (ranks 500-100000) and absent from {meta_early['list_id']}",
                },
            },
            "legitimate_recent": {
                "name": "Hacker News Show HN Launches (Algolia API)",
                "url": "https://hn.algolia.com/api/v1/search_by_date?tags=show_hn",
                "timestamp_field": "created_at",
                "verification": "absent from PhishTank & OpenPhish active feeds + live HTTPS GET 200-399 with valid TLS (certifi)",
            },
        },
        "excluded_multi_tenant_domain_count": len(EXCLUDED_MULTI_TENANT_DOMAINS),
        "counts": {
            "total": len(selected),
            "train_total": c_pt_tr + c_sh_tr + c_tr_tr,
            "test_total": c_pt_te + c_sh_te + c_tr_te,
            "train_phishing": c_pt_tr,
            "train_legit_showhn": c_sh_tr,
            "train_legit_tranco": c_tr_tr,
            "test_phishing": c_pt_te,
            "test_legit_showhn": c_sh_te,
            "test_legit_tranco": c_tr_te,
            "train_test_domain_overlap": len(tr_regs & te_regs),
            "train_test_sld_family_overlap": len(train_families & test_families),
        },
        "domains": selected,
    }

    out_path = RESULTS_DIR / "domains_provenance.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[✓] Saved {out_path} — total={len(selected)} (train={out['counts']['train_total']}, test={out['counts']['test_total']})")
    return out


if __name__ == "__main__":
    collect_dataset()
