"""End-to-End Two-Tier Orchestrator for AntiGravity ForensicGuard."""

import logging
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import tldextract
import yaml

from src.extractors.dom_visual import DomVisualExtractor
from src.extractors.lexical_network import LexicalNetworkExtractor
from src.forensics.evidence_locker import ForensicEvidenceLocker, verify_case
from src.models.explainer import RiskExplainer

logger = logging.getLogger("ForensicGuardPipeline")


class ForensicGuardPipeline:
    """
    Two-Tier Detection and Forensic Preservation Orchestrator:
    Tier 1 Triage -> Tier 2 Deep Playwright Render -> Explainable Risk Engine -> Evidence Locker.
    """

    def __init__(self, config_path: str = "config/settings.yaml"):
        self.config_path = Path(config_path)
        self.config = self._load_config()

        thresholds = self.config.get("thresholds", {})
        self.t1_threshold = thresholds.get("tier1_suspicious_threshold", 0.35)
        self.forensic_threshold = thresholds.get("forensic_lock_threshold", 0.70)

        pw_conf = self.config.get("playwright", {})
        timeout_ms = pw_conf.get("timeout_ms", 15000)
        user_agent = pw_conf.get("user_agent")

        model_path = self.config.get("paths", {}).get("model_c_path", "models_saved/catboost_multimodal.cbm")
        cases_dir = self.config.get("paths", {}).get("forensic_cases_dir", "data/forensic_cases")

        self.tld_extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.t1_extractor = LexicalNetworkExtractor()
        self.t2_extractor = DomVisualExtractor(timeout_ms=timeout_ms, user_agent=user_agent)
        self.explainer = RiskExplainer(model_path=model_path)
        self.locker = ForensicEvidenceLocker(base_cases_dir=cases_dir)

    def _load_config(self) -> Dict[str, Any]:
        if self.config_path.exists():
            with open(self.config_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        return {
            "thresholds": {"tier1_suspicious_threshold": 0.35, "forensic_lock_threshold": 0.70},
            "playwright": {"timeout_ms": 15000},
            "paths": {
                "model_c_path": "models_saved/catboost_multimodal.cbm",
                "forensic_cases_dir": "data/forensic_cases",
            },
        }

    def analyze_url(
        self,
        url: str,
        deep_scan: bool = True,
        force_preserve: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes full two-tier scan on target URL:
        1. Tier 1 fast lexical and network triage.
        2. Tier 2 DOM, content and visual rendering if suspicious or deep_scan=True.
        3. Multimodal risk classification & SHAP forensic reasoning.
        4. Cryptographic Forensic Locker preservation if threshold met.
        """
        target_url = url.strip()
        if not target_url.startswith("http://") and not target_url.startswith("https://"):
            target_url = "https://" + target_url

        parsed = urlparse(target_url)
        host = parsed.netloc.split(":")[0].lower()
        ext = self.tld_extractor(host)
        reg_domain = ext.registered_domain.lower() if ext.registered_domain else host

        logger.info("Initiating analysis for: %s (Domain: %s)", target_url, reg_domain)

        # Step 1: Tier 1 Extraction
        t1_features = self.t1_extractor.extract_all(target_url, skip_network=False)
        t1_features["registrable_domain"] = reg_domain

        # Quick Tier 1 preliminary risk heuristic
        t1_risk_flags = sum([
            t1_features.get("is_suspicious_tld", 0),
            t1_features.get("is_ip_address", 0),
            t1_features.get("brand_in_subdomain", 0),
            t1_features.get("is_punycode", 0),
            1 if t1_features.get("domain_age_days", 999) < 30 else 0,
            1 if t1_features.get("hostname_entropy", 0) > 3.8 else 0,
        ])
        t1_heuristic_score = min(1.0, t1_risk_flags * 0.25)
        run_t2 = deep_scan or (t1_heuristic_score >= self.t1_threshold)

        combined_features = dict(t1_features)
        render_artifacts: Dict[str, Any] = {}

        if run_t2:
            logger.info("Tier 1 triage flagged potential risk (%0.2f) or deep scan requested. Running Tier 2 Playwright inspector...", t1_heuristic_score)
            t2_features, render_artifacts = self.t2_extractor.extract_all(target_url)
            combined_features.update(t2_features)
        else:
            logger.info("Tier 1 triage evaluated clean baseline (%0.2f). Skipping Tier 2 deep render.", t1_heuristic_score)
            # Default empty DOM metrics
            combined_features.update({
                "external_resource_ratio": 0.05,
                "external_form_action": 0,
                "password_or_card_input_count": 0,
                "hidden_element_ratio": 0.01,
                "title_domain_mismatch": 0,
                "dead_link_ratio": 0.02,
                "missing_disclosures_flag": 0,
                "content_text_entropy": 4.8,
                "redirect_count": 0,
            })
            render_artifacts = {
                "requested_url": target_url,
                "final_url": target_url,
                "redirect_count": 0,
                "redirect_chain": [target_url],
                "http_status": 200,
                "html": "<html><body>Skipped Tier 2 (Clean Tier 1)</body></html>",
                "screenshot_bytes": b"",
                "phash": "",
            }

        # Step 2: Explainable Risk Prediction
        risk_result = self.explainer.explain_url_risk(
            combined_features,
            suspicious_threshold=self.t1_threshold,
            forensic_threshold=self.forensic_threshold,
        )

        should_lock = risk_result["requires_forensic_lock"] or force_preserve
        case_dir_path: Optional[str] = None
        verification_status: Optional[Dict[str, Any]] = None

        # Step 3: Forensic Preservation
        if should_lock:
            logger.info("Risk score (%0.2f) exceeds forensic lock threshold (%0.2f). Preserving evidence...",
                        risk_result["risk_score"], self.forensic_threshold)
            case_path = self.locker.create_case(
                url=target_url,
                risk_data=risk_result,
                render_artifacts=render_artifacts,
                extracted_features=combined_features,
            )
            case_dir_path = str(case_path)
            verification_status = verify_case(case_path)

        return {
            "target_url": target_url,
            "final_url": render_artifacts.get("final_url", target_url),
            "registrable_domain": reg_domain,
            "tier1_heuristic": round(t1_heuristic_score, 4),
            "tier2_executed": run_t2,
            "risk_score": risk_result["risk_score"],
            "risk_percentage": risk_result["risk_percentage"],
            "classification": risk_result["classification"],
            "top_reasons": risk_result["top_reasons"],
            "feature_impacts": risk_result["feature_impacts"],
            "evidence_locked": should_lock,
            "case_dir": case_dir_path,
            "verification": verification_status,
            "extracted_features": combined_features,
            "render_summary": {
                "http_status": render_artifacts.get("http_status", 0),
                "redirect_count": render_artifacts.get("redirect_count", 0),
                "phash": render_artifacts.get("phash", ""),
                "has_screenshot": bool(render_artifacts.get("screenshot_bytes")),
            },
            "screenshot_bytes": render_artifacts.get("screenshot_bytes", b""),
        }
