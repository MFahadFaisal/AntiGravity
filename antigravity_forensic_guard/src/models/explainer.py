"""Explainable Risk Engine using CatBoost and SHAP TreeExplainer."""

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import catboost as cb
import numpy as np
import pandas as pd
import shap

# Ensure matplotlib cache doesn't trigger warnings
os.environ["MPLCONFIGDIR"] = "/tmp/matplotlib"

logger = logging.getLogger("RiskExplainer")

EXPLANATION_TEMPLATES = {
    "domain_age_days": lambda v: f"Domain newly registered (WHOIS age: {int(v)} days)",
    "external_form_action": lambda v: "Web form transmits credentials/data to an external third-party domain",
    "external_resource_ratio": lambda v: f"High external asset hotlinking ratio ({float(v):.1%}) - classic cloned template indicator",
    "title_domain_mismatch": lambda v: "Brand impersonation mismatch: title claims a trusted institution on an unauthorized domain",
    "password_or_card_input_count": lambda v: f"Detected {int(v)} sensitive credential, OTP, or credit card input field(s)",
    "is_suspicious_tld": lambda v: "Suspicious Top-Level Domain with elevated cybercrime affinity",
    "brand_in_subdomain": lambda v: "Brand spoofing keyword identified in subdomain or prefix",
    "is_punycode": lambda v: "Punycode / IDN homoglyph spoofing detected (xn-- format)",
    "is_ip_address": lambda v: "URL host uses a raw numerical IP address instead of a registered domain",
    "hidden_element_ratio": lambda v: f"High ratio of concealed DOM elements ({float(v):.1%}) - potential clickjacking/evasion",
    "missing_disclosures_flag": lambda v: "Missing mandatory legal, contact, and security disclosures alongside sensitive forms",
    "dead_link_ratio": lambda v: f"High ratio of dummy / dead anchor links ({float(v):.1%})",
    "is_free_or_self_signed_ca": lambda v: "TLS certificate issued by automated free or untrusted CA",
    "tls_validity_days": lambda v: f"Short TLS certificate validity window ({int(v)} days)",
    "hostname_entropy": lambda v: f"Elevated hostname Shannon entropy ({float(v):.2f}) indicating domain randomization",
    "path_entropy": lambda v: f"High path entropy ({float(v):.2f}) suggesting obfuscated URL parameters",
    "has_dns_mx_record": lambda v: "Infrastructure lacks legitimate enterprise mail exchange (MX) DNS records",
    "has_https": lambda v: "Insecure cleartext HTTP transmission (no TLS encryption)",
    "redirect_count": lambda v: f"Multiple deceptive redirect hops ({int(v)} hops) detected",
    "url_length": lambda v: f"Abnormally long URL structure ({int(v)} characters)",
}


class RiskExplainer:
    """Wraps trained CatBoost multimodal model with SHAP TreeExplainer for forensic risk reasoning."""

    def __init__(self, model_path: str = "models_saved/catboost_multimodal.cbm"):
        self.model_path = Path(model_path)
        self.model = cb.CatBoostClassifier()
        if self.model_path.exists():
            self.model.load_model(str(self.model_path))
            self.feature_names = self.model.feature_names_
            self.explainer = shap.TreeExplainer(self.model)
            logger.info("Loaded CatBoost model from %s with %d features", model_path, len(self.feature_names))
        else:
            self.feature_names = []
            self.explainer = None
            logger.warning("Model file not found at %s. Please train model first.", model_path)

    def explain_url_risk(
        self, features_dict: Dict[str, Any], suspicious_threshold: float = 0.35, forensic_threshold: float = 0.70
    ) -> Dict[str, Any]:
        """
        Computes model risk probability and generates top-3 SHAP human-readable risk drivers.
        """
        if not self.explainer or not self.feature_names:
            raise RuntimeError(f"Model at {self.model_path} is not loaded.")

        # Ensure all required features are present
        input_data = []
        for feat in self.feature_names:
            val = features_dict.get(feat, 0.0)
            if val is None or (isinstance(val, float) and np.isnan(val)):
                val = 0.0
            input_data.append(float(val))

        df_single = pd.DataFrame([input_data], columns=self.feature_names)

        # Predict probability
        prob = float(self.model.predict_proba(df_single)[0, 1])

        # SHAP TreeExplainer output
        shap_vals = self.explainer.shap_values(df_single)
        # shap_values for binary classification can be array of shape (1, n_features) or list
        if isinstance(shap_vals, list):
            sv = np.array(shap_vals[1][0])
        elif len(shap_vals.shape) == 2:
            sv = np.array(shap_vals[0])
        else:
            sv = np.array(shap_vals)

        # Feature impact pairs
        impact_map = {}
        for name, sh_val in zip(self.feature_names, sv):
            impact_map[name] = float(sh_val)

        # Find top positive contributors toward malicious classification
        # Sort descending by SHAP value
        positive_contributors = sorted(
            [(name, impact_map[name], features_dict.get(name, 0)) for name in self.feature_names if impact_map[name] > 0],
            key=lambda x: x[1],
            reverse=True,
        )

        top_reasons = []
        for name, sh_val, raw_val in positive_contributors[:3]:
            formatter = EXPLANATION_TEMPLATES.get(name)
            if formatter:
                reason_text = formatter(raw_val)
            else:
                reason_text = f"Elevated risk indicator: {name} = {raw_val}"
            top_reasons.append({
                "feature": name,
                "shap_impact": round(sh_val, 4),
                "feature_value": raw_val,
                "explanation": reason_text,
            })

        # If model is confident but fewer than 3 positive SHAP features exist, fill with top values
        if len(top_reasons) < 3 and prob >= suspicious_threshold:
            remaining = sorted(
                [(name, impact_map[name], features_dict.get(name, 0)) for name in self.feature_names if name not in [r["feature"] for r in top_reasons]],
                key=lambda x: abs(x[1]),
                reverse=True,
            )
            for name, sh_val, raw_val in remaining[: 3 - len(top_reasons)]:
                formatter = EXPLANATION_TEMPLATES.get(name)
                reason_text = formatter(raw_val) if formatter else f"Anomaly in feature {name} ({raw_val})"
                top_reasons.append({
                    "feature": name,
                    "shap_impact": round(sh_val, 4),
                    "feature_value": raw_val,
                    "explanation": reason_text,
                })

        classification = "BENIGN"
        if prob >= forensic_threshold:
            classification = "HIGH_RISK_DECEPTIVE"
        elif prob >= suspicious_threshold:
            classification = "SUSPICIOUS"

        return {
            "risk_score": round(prob, 4),
            "risk_percentage": round(prob * 100, 1),
            "classification": classification,
            "requires_forensic_lock": prob >= forensic_threshold,
            "top_reasons": top_reasons,
            "feature_impacts": {k: round(v, 4) for k, v in impact_map.items()},
        }
