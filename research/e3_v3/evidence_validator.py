"""
Evidence sealing and strict Ed25519 verification wrapper for E3 v3.
Uses the hardened v3 ForensicEvidenceLocker and externally pinned public key.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
FORENSIC_GUARD_DIR = ROOT_DIR / "antigravity_forensic_guard"
if str(FORENSIC_GUARD_DIR) not in sys.path:
    sys.path.insert(0, str(FORENSIC_GUARD_DIR))

from src.forensics.evidence_locker import ForensicEvidenceLocker, verify_case


class E3EvidenceValidator:
    """Seals and strictly verifies forensic evidence bundles for E3 v3 observations."""

    def __init__(self, cases_dir: Path, collector_id: str):
        self.locker = ForensicEvidenceLocker(
            base_cases_dir=str(cases_dir),
            collector_id=collector_id,
        )
        self.trusted_public_key_pem = self.locker.public_key_pem
        self.trusted_key_fp = self.locker.public_key_fp

    def seal_and_verify(
        self,
        *,
        simulated_url: str,
        simulated_domain: str,
        final_url: str,
        http_status: int,
        captured_html: str,
        screenshot_bytes: bytes,
        classification: str,
        risk_score: float,
        acquisition_metadata: Dict[str, Any],
    ) -> Dict[str, Any]:
        case_dir = self.locker.create_case(
            url=simulated_url,
            risk_data={
                "classification": classification,
                "risk_score": round(risk_score, 4),
                "risk_percentage": round(risk_score * 100.0, 2),
                "top_reasons": [],
            },
            render_artifacts={
                "final_url": final_url,
                "http_status": http_status,
                "redirect_count": 0,
                "redirect_chain": [simulated_url],
                "html": captured_html,
                "screenshot_bytes": screenshot_bytes,
                "phash": "",
            },
            extracted_features={
                "registrable_domain": simulated_domain,
            },
            acquisition_metadata=acquisition_metadata,
        )
        verdict = verify_case(
            case_dir,
            trusted_public_key_pem=self.trusted_public_key_pem,
            strict=True,
        )
        return {
            "case_dir": str(case_dir),
            "evidence_valid": bool(verdict["is_valid"]),
            "signature_valid": bool(verdict["signature_valid"]),
            "custody_chain_valid": bool(verdict["custody_chain_valid"]),
            "custody_anchor_valid": bool(verdict["custody_anchor_valid"]),
            "signer_key_fingerprint": verdict.get("signer_key_fingerprint", ""),
            "error": verdict.get("error"),
        }
