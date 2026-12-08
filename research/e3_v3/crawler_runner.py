"""
Condition B: Real HTTP Crawler Runner for E3 v3.
Sends genuine HTTP GET requests over 127.0.0.1 to its dedicated isolated
CloakingLabServer instance (no JavaScript engine, realistic automated crawler UA),
parses raw HTML, runs the identical multimodal evaluator, compares DOM fidelity,
and seals evidence via the hardened v3 Ed25519 Evidence Locker.
"""

from __future__ import annotations

import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import requests

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from research.cloaking_lab import LabScenario, parse_dom_signals
from research.e3_v3.dom_comparator import compare_dom_to_ground_truth
from research.e3_v3.evidence_validator import E3EvidenceValidator
from research.run_experiments_e1_to_e5 import evaluate_page_decision


class RealHttpCrawlerRunner:
    """Real HTTP crawler condition (isolated server, real sockets, no JS execution)."""

    USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 AntiGravity-Crawler/3.0"

    def __init__(self, base_url: str, url_model, text_model, validator: E3EvidenceValidator):
        self.base_url = base_url.rstrip("/")
        self.url_model = url_model
        self.text_model = text_model
        self.validator = validator
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.USER_AGENT})

    def run_scenario(
        self,
        sc: LabScenario,
        trial_num: int,
        execution_order: str,
        *,
        is_recrawl: bool = False,
    ) -> Dict[str, Any]:
        target_url = f"{self.base_url}{sc.path}"
        t0 = time.perf_counter()
        resp = self.session.get(target_url, timeout=5)
        fetch_ms = (time.perf_counter() - t0) * 1000.0

        captured_html = resp.text
        http_status = int(resp.status_code)
        delivery_header = resp.headers.get("X-Lab-Delivery", "")
        captured_at_utc = datetime.now(timezone.utc).isoformat()

        dom_signals = parse_dom_signals(captured_html, page_domain=sc.simulated_domain)
        decision = evaluate_page_decision(
            sc.simulated_url,
            sc.simulated_domain,
            dom_signals,
            self.url_model,
            self.text_model,
            use_dom_nlp=True,
            use_forensics=True,
        )
        total_ms = (time.perf_counter() - t0) * 1000.0

        expected_html = sc.phish_body if sc.ground_truth == 1 else sc.benign_decoy_body
        fidelity = compare_dom_to_ground_truth(
            captured_html=captured_html,
            expected_html=expected_html,
            screenshot_bytes=b"",  # Standard HTTP crawler does not render screenshots
        )

        seal = self.validator.seal_and_verify(
            simulated_url=sc.simulated_url,
            simulated_domain=sc.simulated_domain,
            final_url=target_url,
            http_status=http_status,
            captured_html=captured_html,
            screenshot_bytes=b"",
            classification="PHISHING" if decision["pred"] == 1 else "BENIGN",
            risk_score=decision["score"] / 100.0,
            acquisition_metadata={
                "acquisition_mode": "http_crawler_recrawl" if is_recrawl else "http_crawler_live",
                "trial_num": trial_num,
                "scenario_id": sc.scenario_id,
                "cloaking_type": sc.cloaking_type,
                "execution_order": execution_order,
                "http_status": http_status,
                "user_agent": self.USER_AGENT,
                "captured_at_utc": captured_at_utc,
            },
        )

        return {
            "collector": "http_crawler",
            "trial_num": trial_num,
            "scenario_id": sc.scenario_id,
            "split": sc.split,
            "category": sc.category,
            "cloaking_type": sc.cloaking_type,
            "ground_truth": sc.ground_truth,
            "execution_order": execution_order,
            "is_recrawl": is_recrawl,
            "http_status": http_status,
            "delivery_header": delivery_header,
            "pred": decision["pred"],
            "score": decision["score"],
            "fetch_ms": round(fetch_ms, 3),
            "total_ms": round(total_ms, 3),
            "fidelity": fidelity,
            "evidence": seal,
        }
