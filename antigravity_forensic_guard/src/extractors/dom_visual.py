"""Tier 2: Deep DOM, Content & Visual Inspector using Playwright and BeautifulSoup."""

import io
import logging
import math
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
import imagehash
from PIL import Image
from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
import tldextract

logger = logging.getLogger("DomVisualExtractor")

DISCLOSURE_KEYWORDS = [
    "iletisim", "hakkimizda", "kvkk", "mersis", "etbis", "gizlilik", "kullanim sartlari",
    "contact", "about us", "privacy policy", "terms of service", "legal notice", "imprint",
    "security policy", "copyright"
]

MAJOR_BRAND_TITLES = {
    "ziraat": ["ziraat", "ziraat bankası", "ziraatbank", "ziraat katılım"],
    "garanti": ["garanti", "garanti bbva", "garantibbva"],
    "vakif": ["vakıfbank", "vakifbank", "vakıf katılım", "vakif"],
    "halkbank": ["halkbank", "halk bankası"],
    "isbank": ["işbank", "isbank", "türkiye iş bankası", "iş bankası"],
    "akbank": ["akbank"],
    "yapikredi": ["yapı kredi", "yapikredi"],
    "edevlet": ["e-devlet", "edevlet", "turkiye.gov.tr", "türkiye cumhuriyeti"],
    "ptt": ["ptt", "hgs", "pttcell"],
    "trendyol": ["trendyol"],
    "hepsiburada": ["hepsiburada"],
    "paypal": ["paypal"],
    "apple": ["apple", "icloud", "apple id"],
    "microsoft": ["microsoft", "office 365", "outlook"],
    "netflix": ["netflix"],
    "binance": ["binance"],
    "metamask": ["metamask"],
}


class DomVisualExtractor:
    """Renders pages in headless Chromium via Playwright and extracts DOM, visual, and deceptive content signals."""

    def __init__(self, timeout_ms: int = 15000, user_agent: Optional[str] = None):
        self.timeout_ms = timeout_ms
        self.user_agent = user_agent or (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 "
            "AntiGravity-ForensicGuard/1.0"
        )
        self.tld_extractor = tldextract.TLDExtract(suffix_list_urls=None)

    def _get_registrable_domain(self, url_or_host: str) -> str:
        try:
            if "://" in url_or_host:
                url_or_host = urlparse(url_or_host).netloc
            host = url_or_host.split(":")[0].lower()
            ext = self.tld_extractor(host)
            return ext.registered_domain.lower() if ext.registered_domain else host
        except Exception:
            return ""

    def render_and_capture(self, url: str) -> Dict[str, Any]:
        """
        Loads the URL in headless Chromium, follows redirects, takes a full-page screenshot,
        and collects raw HTML and HTTP metadata.
        """
        result = {
            "requested_url": url,
            "final_url": url,
            "redirect_count": 0,
            "redirect_chain": [url],
            "http_status": 0,
            "html": "",
            "screenshot_bytes": b"",
            "phash": "",
            "render_success": False,
            "error_message": "",
        }

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
                )
                context = browser.new_context(
                    ignore_https_errors=True,
                    user_agent=self.user_agent,
                    viewport={"width": 1280, "height": 800},
                )
                page = context.new_page()

                redirect_chain: List[str] = [url]

                def on_response(response):
                    if response.status in [301, 302, 303, 307, 308]:
                        loc = response.headers.get("location")
                        if loc and loc not in redirect_chain:
                            redirect_chain.append(loc)

                page.on("response", on_response)

                resp = None
                try:
                    resp = page.goto(url, timeout=self.timeout_ms, wait_until="load")
                except PlaywrightTimeoutError:
                    logger.warning("Playwright timeout on load event for %s, trying domcontentloaded...", url)
                    try:
                        resp = page.goto(url, timeout=5000, wait_until="domcontentloaded")
                    except Exception as e:
                        logger.warning("Playwright second attempt failed: %s", e)
                except Exception as e:
                    logger.warning("Playwright navigation error for %s: %s", url, e)

                # Collect status and final URL
                result["final_url"] = page.url
                if resp:
                    result["http_status"] = resp.status
                result["redirect_count"] = max(0, len(redirect_chain) - 1)
                result["redirect_chain"] = redirect_chain

                # DOM Content
                html_content = page.content()
                result["html"] = html_content

                # Screenshot
                try:
                    screenshot = page.screenshot(full_page=True, timeout=5000)
                    result["screenshot_bytes"] = screenshot
                    # Compute Perceptual Hash (pHash)
                    pil_img = Image.open(io.BytesIO(screenshot))
                    result["phash"] = str(imagehash.phash(pil_img))
                except Exception as e:
                    logger.warning("Could not take full page screenshot: %s", e)
                    # Blank image fallback
                    blank = Image.new("RGB", (1280, 800), color=(240, 240, 240))
                    buf = io.BytesIO()
                    blank.save(buf, format="PNG")
                    result["screenshot_bytes"] = buf.getvalue()
                    result["phash"] = str(imagehash.phash(blank))

                result["render_success"] = True
                browser.close()

        except Exception as e:
            result["error_message"] = str(e)
            logger.warning("DomVisualExtractor failed rendering %s: %s", url, e)
            # Create minimal fallback placeholder
            blank = Image.new("RGB", (640, 480), color=(230, 230, 230))
            buf = io.BytesIO()
            blank.save(buf, format="PNG")
            result["screenshot_bytes"] = buf.getvalue()
            result["phash"] = str(imagehash.phash(blank))
            result["html"] = f"<html><head><title>Unreachable</title></head><body><h1>Connection Error: {e}</h1></body></html>"

        return result

    def analyze_dom_content(self, html: str, current_url: str) -> Dict[str, Any]:
        """
        Parses DOM to extract features: external resource ratio, external form submissions,
        sensitive input count, hidden elements, brand title mismatch, and deceptive content signals.
        """
        soup = BeautifulSoup(html or "", "lxml")
        curr_domain = self._get_registrable_domain(current_url)

        # 1. External Resource Hotlinking Ratio
        internal_res = 0
        external_res = 0
        for tag, attr in [("script", "src"), ("link", "href"), ("img", "src")]:
            for el in soup.find_all(tag):
                val = el.get(attr)
                if val:
                    full = urljoin(current_url, val)
                    res_domain = self._get_registrable_domain(full)
                    if res_domain:
                        if res_domain == curr_domain:
                            internal_res += 1
                        else:
                            external_res += 1

        total_res = internal_res + external_res
        external_resource_ratio = float(external_res / total_res) if total_res > 0 else 0.0

        # 2. External Form Action
        external_form_action = 0
        for form in soup.find_all("form"):
            action = form.get("action")
            if action:
                full_action = urljoin(current_url, action)
                form_domain = self._get_registrable_domain(full_action)
                if form_domain and form_domain != curr_domain:
                    external_form_action = 1
                    break

        # 3. Sensitive / Credential / Payment Inputs
        sensitive_inputs = 0
        input_keywords = ["pass", "sifre", "card", "kart", "cvv", "iban", "otp", "token", "ssn", "tc", "kimlik"]
        for inp in soup.find_all(["input", "textarea"]):
            t = (inp.get("type") or "text").lower()
            name = (inp.get("name") or "").lower()
            inp_id = (inp.get("id") or "").lower()
            placeholder = (inp.get("placeholder") or "").lower()

            if t == "password":
                sensitive_inputs += 1
            elif any(k in name or k in inp_id or k in placeholder for k in input_keywords):
                sensitive_inputs += 1

        # 4. Hidden Elements Ratio (Obfuscation / Clickjacking check)
        all_elements = soup.find_all(True)
        total_elements = len(all_elements)
        hidden_elements = 0
        for el in all_elements:
            style = (el.get("style") or "").lower()
            if "display:none" in style or "visibility:hidden" in style or "opacity:0" in style or "opacity: 0" in style:
                hidden_elements += 1
            if el.has_attr("hidden"):
                hidden_elements += 1

        hidden_element_ratio = float(hidden_elements / total_elements) if total_elements > 0 else 0.0

        # 5. Title & H1 Brand Impersonation Mismatch
        title_text = ""
        if soup.title and soup.title.string:
            title_text = soup.title.string.strip().lower()
        h1_texts = " ".join([h.get_text().strip().lower() for h in soup.find_all("h1")])
        combined_headers = f"{title_text} {h1_texts}"

        title_domain_mismatch = 0
        claimed_brand = ""
        for brand, terms in MAJOR_BRAND_TITLES.items():
            if any(term in combined_headers for term in terms):
                # Check if curr_domain actually belongs to this brand
                if brand not in curr_domain:
                    title_domain_mismatch = 1
                    claimed_brand = brand
                    break

        # 6. Dead Anchor Link Ratio
        anchor_tags = soup.find_all("a")
        total_anchors = len(anchor_tags)
        dead_anchors = 0
        for a in anchor_tags:
            href = (a.get("href") or "").strip()
            if href in ["#", "javascript:void(0)", "javascript:;", ""]:
                dead_anchors += 1
        dead_link_ratio = float(dead_anchors / total_anchors) if total_anchors > 0 else 0.0

        # 7. Missing Legal & Contact Disclosures
        body_text = soup.get_text().lower()
        found_disclosures = sum(1 for kw in DISCLOSURE_KEYWORDS if kw in body_text)
        missing_disclosures = 1 if (found_disclosures == 0 and sensitive_inputs > 0) else 0

        # 8. Text Entropy of Main Content
        clean_text = " ".join(body_text.split())
        entropy_val = 0.0
        if clean_text:
            length = len(clean_text)
            from collections import Counter
            counts = Counter(clean_text)
            entropy_val = -sum((c / length) * math.log2(c / length) for c in counts.values())

        return {
            "external_resource_ratio": round(external_resource_ratio, 4),
            "external_form_action": external_form_action,
            "password_or_card_input_count": sensitive_inputs,
            "hidden_element_ratio": round(hidden_element_ratio, 4),
            "title_domain_mismatch": title_domain_mismatch,
            "claimed_brand_detected": claimed_brand,
            "dead_link_ratio": round(dead_link_ratio, 4),
            "missing_disclosures_flag": missing_disclosures,
            "content_text_entropy": round(entropy_val, 4),
            "total_dom_elements": total_elements,
        }

    def extract_all(self, url: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Runs full Tier 2 pipeline: renders page, extracts DOM features, and returns:
        (dom_features, render_artifacts)
        """
        render_artifacts = self.render_and_capture(url)
        dom_features = self.analyze_dom_content(render_artifacts["html"], render_artifacts["final_url"])
        dom_features["redirect_count"] = render_artifacts["redirect_count"]
        dom_features["http_status"] = render_artifacts["http_status"]
        return dom_features, render_artifacts


if __name__ == "__main__":
    extractor = DomVisualExtractor(timeout_ms=10000)
    feats, art = extractor.extract_all("https://example.com")
    print("Example.com DOM features:", feats)
    print("Screenshot byte size:", len(art["screenshot_bytes"]))
