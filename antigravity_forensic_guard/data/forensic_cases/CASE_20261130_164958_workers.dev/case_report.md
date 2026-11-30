# 🛡️ Digital Forensics Evidence Report
**Case Identifier:** `CASE_20261130_164958_workers.dev`  
**Acquisition Timestamp (UTC):** `2026-11-30T16:49:58.880085+00:00`  
**Target URL:** `https://kie3ei-5.lulitagood544305gw10tr7g.workers.dev/`  
**Final Landing URL:** `https://kie3ei-5.lulitagood544305gw10tr7g.workers.dev/verify?r=%2F&hl=tr`  
**Classification:** **SUSPICIOUS**  
**Assessed Risk Score:** `53.2%` (Score: `0.5323`)  

---

## 🔍 Key Forensic Risk Indicators (Top SHAP Reasons)
- **Factor 1 (is_free_or_self_signed_ca):** TLS certificate issued by automated free or untrusted CA *(SHAP impact: +0.1872)*
- **Factor 2 (hostname_entropy):** Elevated hostname Shannon entropy (4.32) indicating domain randomization *(SHAP impact: +0.1782)*
- **Factor 3 (hostname_length):** Elevated risk indicator: hostname_length = 45 *(SHAP impact: +0.1013)*


---

## 🌐 Network & Infrastructure Summary
- **HTTP Status Code:** `200`
- **Redirect Count:** `1`
- **Redirect Trail:** `['https://kie3ei-5.lulitagood544305gw10tr7g.workers.dev/', '/verify?r=%2F&hl=tr']`
- **Perceptual Image Hash (pHash):** `b399cc6666cc3331`
- **Registrable Domain:** `workers.dev`
- **Domain Age (WHOIS):** `365 days`
- **TLS Certificate Window:** `90 days`
- **Free / Self-Signed CA:** `Yes`
- **DNS A Record:** `Present`
- **DNS MX Record:** `Missing`

---

## 📄 DOM & Content Forensic Indicators
- **External Asset Hotlinking Ratio:** `50.00%`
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
python -c "from src.forensics.evidence_locker import verify_case; print(verify_case('data/forensic_cases/CASE_20261130_164958_workers.dev'))"
```
