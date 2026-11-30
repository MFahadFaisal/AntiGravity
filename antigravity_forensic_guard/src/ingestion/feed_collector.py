"""Threat Intelligence and Benign Dataset Collector for AntiGravity ForensicGuard."""

import asyncio
import io
import logging
import random
import re
import socket
import ssl
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import aiohttp
import pandas as pd
import requests
import tldextract
import yaml

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("FeedCollector")

BENIGN_SAMPLE_PATHS = [
    "",
    "/",
    "/login",
    "/portal/dashboard",
    "/account/security",
    "/products/detail?id=1024",
    "/services/overview",
    "/search?query=security+guide",
    "/about-us",
    "/contact",
    "/support/faq",
    "/privacy-policy",
    "/terms-and-conditions",
    "/docs/v1/api",
    "/blog/latest-updates",
    "/iletisim",
    "/hakkimizda",
    "/ogrenci-isleri",
    "/kurumsal/duyurular",
]

BOOTSTRAP_BENIGN_DOMAINS = [
    "firat.edu.tr",
    "metu.edu.tr",
    "itu.edu.tr",
    "boun.edu.tr",
    "ankara.edu.tr",
    "hacettepe.edu.tr",
    "turkiye.gov.tr",
    "gib.gov.tr",
    "icisleri.gov.tr",
    "saglik.gov.tr",
    "meb.gov.tr",
    "ziraatbank.com.tr",
    "isbank.com.tr",
    "garantibbva.com.tr",
    "yapikredi.com.tr",
    "akbank.com.tr",
    "vakifbank.com.tr",
    "halkbank.com.tr",
    "trendyol.com",
    "hepsiburada.com",
    "sahibinden.com",
    "n11.com",
    "yemeksepeti.com",
    "getir.com",
    "amazon.com",
    "github.com",
    "wikipedia.org",
    "google.com",
    "microsoft.com",
    "apple.com",
    "cloudflare.com",
    "python.org",
    "stackoverflow.com",
    "nytimes.com",
    "bbc.com",
    "nature.com",
    "arxiv.org",
    "openai.com",
    "anthropic.com",
    "debian.org",
]

BOOTSTRAP_MALICIOUS_SAMPLES = [
    "https://ziraat-online-sube-giris.vip/login.php",
    "https://garanti-bbva-guvenlik-onay.com/hesap-dogrulama",
    "http://e-devlet-kapisi-yardim-basvuru.net/giris",
    "https://hgs-ptt-odeme-sorgulama.top/ceza_ode.html",
    "http://vakif-aidat-iade-portali.buzz/kart-bilgi.php",
    "https://halkbank-dijital-sifre-yenileme.site/auth",
    "http://trendyol-cekilis-kazandiniz.xyz/kupon/al",
    "https://hepsiburada-kampanya-hediye.club/firsat",
    "http://185.220.101.45/secured/login.htm",
    "http://194.26.29.112:8080/portal/banka/update",
    "https://paypal-security-verification-center.info/update",
    "http://appleid-apple-icloud-secure.support/find",
    "https://microsoft-office365-password-reset.live/session",
    "http://netflix-billing-renew-portal.me/subscription",
    "https://wellsfargo-identity-confirmation.account.cc/login",
    "https://chase-security-verify-customer.net/signon",
    "http://blockchain-wallet-restore-seed.biz/phrase",
    "https://metamask-crypto-airdrop-claim.tk/connect",
    "http://binance-kyc-document-reupload.click/verify",
    "https://facebook-community-standard-appeal.cfd/case",
    "http://instagram-copyright-infringement-ticket.top/form",
    "http://dhl-express-parcel-tracking-fees.rest/invoice",
    "https://fedex-package-reschedule-delivery.link/label",
    "http://usps-redelivery-address-confirm.online/track",
    "https://amazon-order-cancellation-refund.work/auth",
]


class FeedCollector:
    """Collects malicious threat feeds and benign domain samples with path variations."""

    def __init__(self, config_path: str = "config/settings.yaml"):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def _load_config(self) -> Dict[str, Any]:
        if self.config_path.exists():
            with open(self.config_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        return {
            "feeds": {
                "openphish_url": "https://openphish.com/feed.txt",
                "urlhaus_url": "https://urlhaus.abuse.ch/downloads/text_recent/",
                "tranco_url": "https://tranco-list.eu/top-1m.csv.zip",
            },
            "paths": {
                "collected_urls_csv": "data/raw/collected_urls.csv",
            },
        }

    def fetch_openphish(self, limit: int = 250) -> List[Dict[str, Any]]:
        """Fetch real-time phishing feed from OpenPhish."""
        url = self.config.get("feeds", {}).get(
            "openphish_url", "https://openphish.com/feed.txt"
        )
        results = []
        try:
            logger.info("Fetching OpenPhish community feed from %s ...", url)
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    clean = line.strip()
                    if clean and clean.startswith("http"):
                        results.append(
                            {
                                "url": clean,
                                "label": 1,
                                "source": "openphish",
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                        if len(results) >= limit:
                            break
            logger.info("OpenPhish: retrieved %d URLs", len(results))
        except Exception as e:
            logger.warning("Failed to fetch OpenPhish feed: %s", e)
        return results

    def fetch_urlhaus(self, limit: int = 250) -> List[Dict[str, Any]]:
        """Fetch recent malware / malicious URLs from URLhaus."""
        url = self.config.get("feeds", {}).get(
            "urlhaus_url", "https://urlhaus.abuse.ch/downloads/text_recent/"
        )
        results = []
        try:
            logger.info("Fetching URLhaus recent feed from %s ...", url)
            resp = requests.get(url, timeout=10)
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    clean = line.strip()
                    if clean and not clean.startswith("#") and clean.startswith("http"):
                        results.append(
                            {
                                "url": clean,
                                "label": 1,
                                "source": "urlhaus",
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                        if len(results) >= limit:
                            break
            logger.info("URLhaus: retrieved %d URLs", len(results))
        except Exception as e:
            logger.warning("Failed to fetch URLhaus feed: %s", e)
        return results

    def fetch_tranco_benign(self, limit: int = 300) -> List[Dict[str, Any]]:
        """Fetch Tranco top-list domains and synthesize realistic paths."""
        url = self.config.get("feeds", {}).get(
            "tranco_url", "https://tranco-list.eu/top-1m.csv.zip"
        )
        results = []
        try:
            logger.info("Fetching Tranco top-1M benign domain list from %s ...", url)
            resp = requests.get(url, timeout=15)
            if resp.status_code == 200:
                with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
                    for name in z.namelist():
                        if name.endswith(".csv"):
                            with z.open(name) as f:
                                for line in io.TextIOWrapper(f, encoding="utf-8"):
                                    parts = line.strip().split(",")
                                    if len(parts) >= 2:
                                        domain = parts[1].strip()
                                        if domain:
                                            # Apply realistic protocol and sampled path
                                            proto = "https" if random.random() > 0.08 else "http"
                                            path = random.choice(BENIGN_SAMPLE_PATHS)
                                            full_url = f"{proto}://{domain}{path}"
                                            results.append(
                                                {
                                                    "url": full_url,
                                                    "label": 0,
                                                    "source": "tranco",
                                                    "timestamp": datetime.now(timezone.utc).isoformat(),
                                                }
                                            )
                                            if len(results) >= limit:
                                                break
                            break
            logger.info("Tranco: generated %d benign URLs with inner paths", len(results))
        except Exception as e:
            logger.warning("Failed to fetch Tranco feed: %s", e)
        return results

    def get_bootstrap_dataset(self, num_benign: int = 150, num_malicious: int = 150) -> List[Dict[str, Any]]:
        """Generates a rich, varied fallback dataset for deterministic training/testing."""
        logger.info("Generating bootstrap dataset (benign + deceptive/malicious)...")
        results = []
        now = datetime.now(timezone.utc).isoformat()

        # Benign generation with varied domains and realistic paths
        count = 0
        while count < num_benign:
            for domain in BOOTSTRAP_BENIGN_DOMAINS:
                proto = "https" if random.random() > 0.1 else "http"
                path = random.choice(BENIGN_SAMPLE_PATHS)
                # optionally add subtle subdomains
                sub = ""
                if random.random() < 0.3:
                    sub = random.choice(["www.", "portal.", "m.", "api.", "login.", "mail."])
                url = f"{proto}://{sub}{domain}{path}"
                results.append({"url": url, "label": 0, "source": "bootstrap_benign", "timestamp": now})
                count += 1
                if count >= num_benign:
                    break

        # Malicious / Deceptive generation
        count = 0
        base_malicious = list(BOOTSTRAP_MALICIOUS_SAMPLES)
        while count < num_malicious:
            for sample in base_malicious:
                # Add minor realistic variants
                suffix = ""
                if random.random() < 0.4:
                    suffix = f"?session={random.randint(10000, 99999)}&id=user_{count}"
                results.append(
                    {
                        "url": f"{sample}{suffix}",
                        "label": 1,
                        "source": "bootstrap_malicious",
                        "timestamp": now,
                    }
                )
                count += 1
                if count >= num_malicious:
                    break

        logger.info("Bootstrap dataset produced %d samples (%d benign, %d malicious)", len(results), num_benign, num_malicious)
        return results

    def extract_registrable_domain(self, url: str) -> str:
        """Extracts the registered domain (e.g., example.com from sub.example.com)."""
        try:
            parsed = urlparse(url if "://" in url else f"http://{url}")
            host = parsed.netloc.split(":")[0]
            ext = self.extractor(host)
            if ext.registered_domain:
                return ext.registered_domain.lower()
            return host.lower()
        except Exception:
            return "unknown_domain"

    async def _async_precheck_single(self, session: aiohttp.ClientSession, url: str, timeout: float = 3.5) -> bool:
        """Fast pre-check to test if DNS resolves and host answers."""
        try:
            parsed = urlparse(url)
            host = parsed.netloc.split(":")[0]
            if not host:
                return False
            # Quick DNS resolve check
            loop = asyncio.get_running_loop()
            await loop.getaddrinfo(host, None, family=socket.AF_INET)
            # Lightweight HEAD or GET with short timeout
            async with session.head(
                url,
                allow_redirects=True,
                timeout=aiohttp.ClientTimeout(total=timeout),
                ssl=False,
            ) as resp:
                return resp.status < 500
        except Exception:
            try:
                # Try fallback GET with first byte
                async with session.get(
                    url,
                    allow_redirects=True,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    ssl=False,
                ) as resp:
                    return resp.status < 500
            except Exception:
                return False

    async def precheck_urls_async(self, urls: List[str], max_concurrency: int = 20) -> List[Tuple[str, bool]]:
        """Pre-check multiple URLs concurrently."""
        connector = aiohttp.TCPConnector(limit=max_concurrency, ssl=False)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [self._async_precheck_single(session, u) for u in urls]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            return [(u, bool(r) if not isinstance(r, Exception) else False) for u, r in zip(urls, results)]

    def collect_dataset(
        self,
        use_live_feeds: bool = True,
        max_per_feed: int = 150,
        verify_connectivity: bool = False,
    ) -> pd.DataFrame:
        """
        Gathers malicious and benign URLs, deduplicates, tags registrable domains,
        and returns a clean pandas DataFrame.
        """
        all_records: List[Dict[str, Any]] = []

        if use_live_feeds:
            openphish_data = self.fetch_openphish(limit=max_per_feed)
            urlhaus_data = self.fetch_urlhaus(limit=max_per_feed)
            tranco_data = self.fetch_tranco_benign(limit=max_per_feed * 2)

            all_records.extend(openphish_data)
            all_records.extend(urlhaus_data)
            all_records.extend(tranco_data)

        # Fallback or supplement with bootstrap samples if live feeds returned too few
        num_mal = sum(1 for r in all_records if r["label"] == 1)
        num_ben = sum(1 for r in all_records if r["label"] == 0)

        if num_mal < 30 or num_ben < 30:
            logger.info("Augmenting with bootstrap data to guarantee dataset balance...")
            needed_ben = max(60, 100 - num_ben)
            needed_mal = max(60, 100 - num_mal)
            bootstrap_data = self.get_bootstrap_dataset(num_benign=needed_ben, num_malicious=needed_mal)
            all_records.extend(bootstrap_data)

        # Deduplicate by URL
        seen_urls: Set[str] = set()
        deduped: List[Dict[str, Any]] = []
        for rec in all_records:
            u = rec["url"].strip()
            if u and u not in seen_urls:
                seen_urls.add(u)
                rec["registrable_domain"] = self.extract_registrable_domain(u)
                deduped.append(rec)

        df = pd.DataFrame(deduped)

        if verify_connectivity and not df.empty:
            logger.info("Performing asynchronous connectivity pre-checks...")
            urls_to_test = df["url"].tolist()
            try:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                checked = loop.run_until_complete(self.precheck_urls_async(urls_to_test))
                loop.close()
                alive_urls = {u for u, is_alive in checked if is_alive}
                # Keep alive URLs, but ensure we don't discard everything if in offline env
                if len(alive_urls) > 20:
                    df = df[df["url"].isin(alive_urls)].copy()
            except Exception as e:
                logger.warning("Connectivity check encountered error: %s (continuing with collected URLs)", e)

        out_path = Path(self.config.get("paths", {}).get("collected_urls_csv", "data/raw/collected_urls.csv"))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out_path, index=False)
        logger.info("Saved %d collected URLs (%d benign, %d malicious) to %s", len(df), (df['label'] == 0).sum(), (df['label'] == 1).sum(), out_path)
        return df


if __name__ == "__main__":
    collector = FeedCollector()
    df = collector.collect_dataset(use_live_feeds=False)
    print(df.head())
