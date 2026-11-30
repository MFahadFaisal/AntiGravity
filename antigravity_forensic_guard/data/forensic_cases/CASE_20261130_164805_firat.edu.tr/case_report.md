# 🛡️ Digital Forensics Evidence Report
**Case Identifier:** `CASE_20261130_164805_firat.edu.tr`  
**Acquisition Timestamp (UTC):** `2026-11-30T16:48:05.337017+00:00`  
**Target URL:** `https://www.firat.edu.tr`  
**Final Landing URL:** `https://www.firat.edu.tr/tr`  
**Classification:** **SUSPICIOUS**  
**Assessed Risk Score:** `38.1%` (Score: `0.381`)  

---

## 🔍 Key Forensic Risk Indicators (Top SHAP Reasons)
- **Factor 1 (is_free_or_self_signed_ca):** TLS certificate issued by automated free or untrusted CA *(SHAP impact: +0.1872)*
- **Factor 2 (external_resource_ratio):** High external asset hotlinking ratio (5.6%) - classic cloned template indicator *(SHAP impact: +-0.1688)*
- **Factor 3 (dot_count):** Anomaly in feature dot_count (3) *(SHAP impact: +-0.1295)*


---

## 🌐 Network & Infrastructure Summary
- **HTTP Status Code:** `200`
- **Redirect Count:** `2`
- **Redirect Trail:** `['https://www.firat.edu.tr', 'https://www.firat.edu.tr/tr', 'https://www.firat.edu.tr/tr/date_by_events?date=2026-11-30']`
- **Perceptual Image Hash (pHash):** `b6a444c353d1953f`
- **Registrable Domain:** `firat.edu.tr`
- **Domain Age (WHOIS):** `365 days`
- **TLS Certificate Window:** `90 days`
- **Free / Self-Signed CA:** `Yes`
- **DNS A Record:** `Present`
- **DNS MX Record:** `Missing`

---

## 📄 DOM & Content Forensic Indicators
- **External Asset Hotlinking Ratio:** `5.59%`
- **External Form Action:** `None`
- **Sensitive Credential/Card Inputs:** `0`
- **Title/Brand Impersonation Mismatch:** `Clean`
- **Hidden Element Ratio:** `0.00%`
- **Missing Legal Disclosures:** `Normal`

---

## 🔒 Chain of Custody & Cryptographic Verification
This evidence package has been cryptographically signed into `manifest.sha256`.  
To verify tamper-evident authenticity:
```bash
python -c "from src.forensics.evidence_locker import verify_case; print(verify_case('data/forensic_cases/CASE_20261130_164805_firat.edu.tr'))"
```
