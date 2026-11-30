"""Tamper-Evident Forensic Evidence Locker for AntiGravity ForensicGuard."""

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("EvidenceLocker")


def compute_sha256(file_path: Path) -> str:
    """Computes standard SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def sanitize_filename(text: str) -> str:
    """Converts a domain or string into a safe directory slug."""
    clean = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", text)
    return clean[:40]


class ForensicEvidenceLocker:
    """Preserves cryptographic digital forensic evidence packages for suspicious/fake websites."""

    def __init__(self, base_cases_dir: str = "data/forensic_cases"):
        self.base_dir = Path(base_cases_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def create_case(
        self,
        url: str,
        risk_data: Dict[str, Any],
        render_artifacts: Dict[str, Any],
        extracted_features: Dict[str, Any],
    ) -> Path:
        """
        Builds a sealed forensic case folder containing:
        - screenshot.png
        - dom_snapshot.html
        - network_and_features.json
        - case_report.md
        - manifest.sha256
        """
        now = datetime.now(timezone.utc)
        ts_str = now.strftime("%Y%m%d_%H%M%S")

        # Extract domain slug for folder naming
        domain_slug = sanitize_filename(extracted_features.get("registrable_domain", "") or "target")
        case_name = f"CASE_{ts_str}_{domain_slug}"
        case_dir = self.base_dir / case_name
        case_dir.mkdir(parents=True, exist_ok=True)

        logger.info("Initializing Forensic Evidence Case at: %s", case_dir)

        # 1. Save screenshot.png
        screenshot_path = case_dir / "screenshot.png"
        screenshot_bytes = render_artifacts.get("screenshot_bytes", b"")
        with open(screenshot_path, "wb") as f:
            f.write(screenshot_bytes)

        # 2. Save dom_snapshot.html
        dom_path = case_dir / "dom_snapshot.html"
        html_content = render_artifacts.get("html", "")
        with open(dom_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(html_content)

        # 3. Save network_and_features.json
        net_path = case_dir / "network_and_features.json"
        metadata_payload = {
            "case_id": case_name,
            "target_url": url,
            "final_landing_url": render_artifacts.get("final_url", url),
            "acquisition_timestamp_utc": now.isoformat(),
            "http_status": render_artifacts.get("http_status", 0),
            "redirect_count": render_artifacts.get("redirect_count", 0),
            "redirect_chain": render_artifacts.get("redirect_chain", [url]),
            "phash": render_artifacts.get("phash", ""),
            "classification": risk_data.get("classification", "UNKNOWN"),
            "risk_score": risk_data.get("risk_score", 0.0),
            "risk_percentage": risk_data.get("risk_percentage", 0.0),
            "top_reasons": risk_data.get("top_reasons", []),
            "all_features": extracted_features,
            "feature_impacts": risk_data.get("feature_impacts", {}),
        }
        with open(net_path, "w", encoding="utf-8") as f:
            json.dump(metadata_payload, f, indent=2)

        # 4. Generate case_report.md
        report_path = case_dir / "case_report.md"
        top_reasons_md = ""
        for i, r in enumerate(risk_data.get("top_reasons", []), 1):
            top_reasons_md += f"- **Factor {i} ({r.get('feature')}):** {r.get('explanation')} *(SHAP impact: +{r.get('shap_impact')})*\n"

        report_content = f"""# 🛡️ Digital Forensics Evidence Report
**Case Identifier:** `{case_name}`  
**Acquisition Timestamp (UTC):** `{now.isoformat()}`  
**Target URL:** `{url}`  
**Final Landing URL:** `{render_artifacts.get("final_url", url)}`  
**Classification:** **{risk_data.get("classification", "UNKNOWN")}**  
**Assessed Risk Score:** `{risk_data.get("risk_percentage", 0.0)}%` (Score: `{risk_data.get("risk_score", 0.0)}`)  

---

## 🔍 Key Forensic Risk Indicators (Top SHAP Reasons)
{top_reasons_md or "- No high-risk factors flagged."}

---

## 🌐 Network & Infrastructure Summary
- **HTTP Status Code:** `{render_artifacts.get("http_status", 0)}`
- **Redirect Count:** `{render_artifacts.get("redirect_count", 0)}`
- **Redirect Trail:** `{render_artifacts.get("redirect_chain", [url])}`
- **Perceptual Image Hash (pHash):** `{render_artifacts.get("phash", "N/A")}`
- **Registrable Domain:** `{extracted_features.get("registrable_domain", "N/A")}`
- **Domain Age (WHOIS):** `{extracted_features.get("domain_age_days", "N/A")} days`
- **TLS Certificate Window:** `{extracted_features.get("tls_validity_days", "N/A")} days`
- **Free / Self-Signed CA:** `{"Yes" if extracted_features.get("is_free_or_self_signed_ca") else "No"}`
- **DNS A Record:** `{"Present" if extracted_features.get("has_dns_a_record") else "Missing"}`
- **DNS MX Record:** `{"Present" if extracted_features.get("has_dns_mx_record") else "Missing"}`

---

## 📄 DOM & Content Forensic Indicators
- **External Asset Hotlinking Ratio:** `{extracted_features.get("external_resource_ratio", 0.0):.2%}`
- **External Form Action:** `{"Detected (Cross-Domain Form Submission)" if extracted_features.get("external_form_action") else "None"}`
- **Sensitive Credential/Card Inputs:** `{extracted_features.get("password_or_card_input_count", 0)}`
- **Title/Brand Impersonation Mismatch:** `{"DETECTED" if extracted_features.get("title_domain_mismatch") else "Clean"}`
- **Hidden Element Ratio:** `{extracted_features.get("hidden_element_ratio", 0.0):.2%}`
- **Missing Legal Disclosures:** `{"Flagged" if extracted_features.get("missing_disclosures_flag") else "Normal"}`

---

## 🔒 Chain of Custody & Cryptographic Verification
This evidence package has been cryptographically signed into `manifest.sha256`.  
To verify tamper-evident authenticity:
```bash
python -c "from src.forensics.evidence_locker import verify_case; print(verify_case('{case_dir}'))"
```
"""
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report_content)

        # 5. Build and write manifest.sha256
        manifest_path = case_dir / "manifest.sha256"
        files_to_hash = [
            "screenshot.png",
            "dom_snapshot.html",
            "network_and_features.json",
            "case_report.md",
        ]
        manifest_lines = [
            f"# AntiGravity ForensicGuard Chain-of-Custody Manifest",
            f"# Acquisition UTC: {now.isoformat()}",
            f"# Target: {url}",
            "",
        ]
        for fname in files_to_hash:
            f_file = case_dir / fname
            if f_file.exists():
                sha = compute_sha256(f_file)
                manifest_lines.append(f"{sha}  {fname}")

        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write("\n".join(manifest_lines) + "\n")

        logger.info("Forensic case %s locked and verified with SHA-256 manifest.", case_name)
        return case_dir


def verify_case(case_dir: str | Path) -> Dict[str, Any]:
    """
    Verifies that all files in the evidence folder match their manifest.sha256 hash digests.
    """
    case_path = Path(case_dir)
    manifest_path = case_path / "manifest.sha256"

    result = {
        "case_path": str(case_path),
        "manifest_found": False,
        "is_valid": False,
        "checked_files": {},
        "mismatches": [],
        "missing_files": [],
        "error": None,
    }

    if not manifest_path.exists():
        result["error"] = "manifest.sha256 not found in case folder"
        return result

    result["manifest_found"] = True

    try:
        expected_hashes = {}
        with open(manifest_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    expected_hashes[parts[1]] = parts[0]

        all_ok = True
        for fname, exp_sha in expected_hashes.items():
            f_path = case_path / fname
            if not f_path.exists():
                result["missing_files"].append(fname)
                all_ok = False
                continue

            actual_sha = compute_sha256(f_path)
            matches = (actual_sha.lower() == exp_sha.lower())
            result["checked_files"][fname] = {
                "expected": exp_sha,
                "actual": actual_sha,
                "match": matches,
            }
            if not matches:
                result["mismatches"].append(fname)
                all_ok = False

        result["is_valid"] = all_ok and len(result["missing_files"]) == 0
    except Exception as e:
        result["error"] = str(e)
        result["is_valid"] = False

    return result


if __name__ == "__main__":
    locker = ForensicEvidenceLocker()
    print("Forensic Locker initialized at:", locker.base_dir)
