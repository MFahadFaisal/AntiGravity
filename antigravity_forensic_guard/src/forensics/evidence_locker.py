"""Tamper-Evident & Cryptographically Signed Forensic Evidence Locker for CloakTrace-AI / AntiGravity."""

import base64
import hashlib
import json
import logging
import platform
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    ED25519_AVAILABLE = True
except ImportError:
    ED25519_AVAILABLE = False

logger = logging.getLogger("EvidenceLocker")


def compute_sha256(file_path: Path) -> str:
    """Computes standard SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Computes SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def public_key_fingerprint(pub_pem: str) -> str:
    """Computes canonical SHA-256 fingerprint of a PEM-encoded public key."""
    return compute_bytes_sha256((pub_pem or "").strip().encode("utf-8"))


def sanitize_filename(text: str) -> str:
    """Converts a domain or string into a safe directory slug."""
    clean = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", text)
    return clean[:40]


def _load_or_create_signing_key(keys_dir: Path) -> Tuple[Optional[Any], str]:
    """Loads or generates a persistent Ed25519 collector signing keypair."""
    if not ED25519_AVAILABLE:
        return None, ""

    keys_dir.mkdir(parents=True, exist_ok=True)
    priv_path = keys_dir / "collector_ed25519.key"
    pub_path = keys_dir / "collector_ed25519.pub"

    if priv_path.exists():
        private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    else:
        private_key = Ed25519PrivateKey.generate()
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        priv_path.write_bytes(priv_pem)
        try:
            priv_path.chmod(0o600)
        except OSError:
            pass

    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if not pub_path.exists():
        pub_path.write_bytes(pub_pem)

    return private_key, pub_pem.decode("utf-8")


def _append_custody_event(case_dir: Path, event_type: str, actor: str, details: str) -> Dict[str, Any]:
    """Appends a hash-chained chain-of-custody audit entry to custody_log.jsonl and returns it."""
    log_path = case_dir / "custody_log.jsonl"
    prev_hash = "0" * 64
    if log_path.exists():
        lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            try:
                prev_hash = json.loads(lines[-1]).get("entry_sha256", prev_hash)
            except Exception:
                pass

    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        "actor": actor,
        "details": details,
        "prev_sha256": prev_hash,
    }
    canonical = json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
    entry["entry_sha256"] = compute_bytes_sha256(canonical)

    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


class ForensicEvidenceLocker:
    """Preserves cryptographically signed digital forensic evidence packages for suspicious/fake websites."""

    def __init__(
        self,
        base_cases_dir: str = "data/forensic_cases",
        collector_id: str = "CloakTrace-AI/AntiGravity-Collector-v3.0",
    ):
        self.base_dir = Path(base_cases_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.collector_id = collector_id
        self.keys_dir = self.base_dir / "_keys"
        self._private_key, self.public_key_pem = _load_or_create_signing_key(self.keys_dir)
        self.public_key_fp = public_key_fingerprint(self.public_key_pem) if self.public_key_pem else ""

    def create_case(
        self,
        url: str,
        risk_data: Dict[str, Any],
        render_artifacts: Dict[str, Any],
        extracted_features: Dict[str, Any],
        acquisition_metadata: Optional[Dict[str, Any]] = None,
    ) -> Path:
        """
        Builds a sealed and Ed25519-signed forensic case folder containing:
        - screenshot.png
        - dom_snapshot.html
        - network_and_features.json
        - case_report.md
        - manifest.sha256
        - manifest.json (structured signed manifest with collector & custody metadata)
        - manifest.sig (base64 Ed25519 signature over canonical manifest.json)
        - collector_public.pem (public verification key)
        - custody_log.jsonl (hash-chained chain-of-custody audit log)
        """
        now = datetime.now(timezone.utc)
        ts_str = now.strftime("%Y%m%d_%H%M%S_%f")

        # Extract domain slug for folder naming
        domain_slug = sanitize_filename(extracted_features.get("registrable_domain", "") or "target")
        case_name = f"CASE_{ts_str}_{domain_slug}"
        case_dir = self.base_dir / case_name
        case_dir.mkdir(parents=True, exist_ok=True)

        logger.info("Initializing Forensic Evidence Case at: %s", case_dir)

        acq_meta = {
            "collector_id": self.collector_id,
            "collector_host": platform.node() or "localhost",
            "collector_os": f"{platform.system()} {platform.release()}",
            "acquisition_mode": "browser_extension_live",
            "acquisition_timestamp_utc": now.isoformat(),
            "signature_algorithm": "Ed25519" if self._private_key else "UNAVAILABLE",
            "signer_key_fingerprint": self.public_key_fp,
            **(acquisition_metadata or {}),
        }

        _append_custody_event(
            case_dir,
            "ACQUIRED",
            acq_meta["collector_id"],
            f"Captured rendered artifacts for {url} via {acq_meta['acquisition_mode']}",
        )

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

        # 5. Finalize custody log BEFORE sealing so custody_log.jsonl is cryptographically anchored
        sealed_entry = _append_custody_event(
            case_dir,
            "SEALED",
            acq_meta["collector_id"],
            f"Sealing forensic artifacts with SHA-256 + {acq_meta['signature_algorithm']} (key={self.public_key_fp[:16]})",
        )
        custody_path = case_dir / "custody_log.jsonl"
        custody_lines = [ln.strip() for ln in custody_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

        # 6. Build and write manifest.sha256 + Ed25519-signed manifest.json (anchoring custody_log.jsonl)
        manifest_path = case_dir / "manifest.sha256"
        files_to_hash = [
            "screenshot.png",
            "dom_snapshot.html",
            "network_and_features.json",
            "case_report.md",
            "custody_log.jsonl",
        ]
        manifest_lines = [
            f"# CloakTrace-AI / AntiGravity Chain-of-Custody Manifest",
            f"# Acquisition UTC: {now.isoformat()}",
            f"# Collector: {acq_meta['collector_id']} ({acq_meta['acquisition_mode']})",
            f"# Signer Key FP: {self.public_key_fp}",
            f"# Target: {url}",
            "",
        ]
        artifact_digests: Dict[str, Dict[str, Any]] = {}
        for fname in files_to_hash:
            f_file = case_dir / fname
            if f_file.exists():
                sha = compute_sha256(f_file)
                manifest_lines.append(f"{sha}  {fname}")
                artifact_digests[fname] = {
                    "sha256": sha,
                    "size_bytes": f_file.stat().st_size,
                }

        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write("\n".join(manifest_lines) + "\n")

        signed_manifest = {
            "schema_version": "3.0",
            "case_id": case_name,
            "target_url": url,
            "final_landing_url": render_artifacts.get("final_url", url),
            "acquisition": acq_meta,
            "artifacts": artifact_digests,
            "custody_anchor": {
                "custody_log_file": "custody_log.jsonl",
                "custody_log_sha256": compute_sha256(custody_path),
                "custody_head_sha256": sealed_entry["entry_sha256"],
                "entry_count": len(custody_lines),
            },
            "manifest_sha256_digest": compute_sha256(manifest_path),
        }
        manifest_json_path = case_dir / "manifest.json"
        canonical_manifest_bytes = json.dumps(signed_manifest, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
        manifest_json_path.write_bytes(canonical_manifest_bytes)

        if self._private_key is None:
            raise RuntimeError("Ed25519 signing key unavailable; refusing to seal unsigned forensic case.")

        sig_bytes = self._private_key.sign(canonical_manifest_bytes)
        (case_dir / "manifest.sig").write_text(base64.b64encode(sig_bytes).decode("ascii") + "\n", encoding="utf-8")
        # Stored solely for key identification; NEVER trusted by verify_case() in strict mode.
        (case_dir / "collector_public.pem").write_text(self.public_key_pem, encoding="utf-8")

        logger.info("Forensic case %s locked and Ed25519-signed (key=%s).", case_name, self.public_key_fp[:16])
        return case_dir


def verify_case(
    case_dir: str | Path,
    trusted_public_key_pem: Optional[str] = None,
    *,
    trusted_key_path: Optional[str | Path] = None,
    revoked_key_fingerprints: Optional[set[str] | List[str]] = None,
    strict: bool = True,
) -> Dict[str, Any]:
    """
    Cryptographically verifies a sealed forensic evidence package.

    Security invariants enforced when strict=True (default):
      1. Mandatory Ed25519 signature: missing manifest.json, missing manifest.sig, or missing
         cryptographic support ALWAYS fails verification (never falls back to unsigned pass).
      2. Externally trusted public key ONLY: the bundle-local collector_public.pem is NEVER used
         to establish trust (prevents self-signed attacker key replacement). Callers must provide
         trusted_public_key_pem, trusted_key_path, or verify within a locker whose external
         _keys/collector_ed25519.pub trust store exists outside the case folder.
      3. Key revocation & identity binding: checks signer_key_fingerprint against trusted key and
         rejects any key listed in revoked_key_fingerprints.
      4. Signed custody-log anchoring: requires custody_log.jsonl, validates genesis-to-head
         hash-chain continuity, AND verifies custody_log_sha256 + custody_head_sha256 +
         entry_count against the Ed25519-signed custody_anchor in manifest.json (prevents
         complete custody-log rewriting from genesis).
    """
    case_path = Path(case_dir)
    manifest_path = case_path / "manifest.sha256"
    manifest_json_path = case_path / "manifest.json"
    sig_path = case_path / "manifest.sig"
    custody_path = case_path / "custody_log.jsonl"

    result: Dict[str, Any] = {
        "case_path": str(case_path),
        "strict_mode": strict,
        "manifest_found": False,
        "signature_checked": False,
        "signature_valid": False,
        "key_trusted": False,
        "key_revoked": False,
        "signer_key_fingerprint": "",
        "custody_chain_valid": False,
        "custody_anchor_valid": False,
        "is_valid": False,
        "checked_files": {},
        "mismatches": [],
        "missing_files": [],
        "error": None,
    }

    if not manifest_path.exists():
        result["missing_files"].append("manifest.sha256")
        result["error"] = "manifest.sha256 not found in case folder"
        return result

    result["manifest_found"] = True

    try:
        # 1. Strict requirements: Ed25519 crypto, manifest.json, manifest.sig, custody_log.jsonl
        if strict:
            if not ED25519_AVAILABLE:
                result["error"] = "Ed25519 cryptographic library unavailable in strict mode"
                return result
            if not manifest_json_path.exists():
                result["missing_files"].append("manifest.json")
                result["error"] = "Unsigned bundle rejected: manifest.json missing"
                return result
            if not sig_path.exists():
                result["missing_files"].append("manifest.sig")
                result["error"] = "Unsigned bundle rejected: manifest.sig missing"
                return result
            if not custody_path.exists():
                result["missing_files"].append("custody_log.jsonl")
                result["error"] = "Incomplete custody record: custody_log.jsonl missing"
                return result

        # 2. Resolve EXTERNALLY trusted public key (NEVER trust case_path / collector_public.pem!)
        pub_pem_str: Optional[str] = trusted_public_key_pem
        if not pub_pem_str and trusted_key_path:
            tk_path = Path(trusted_key_path)
            if tk_path.exists():
                pub_pem_str = tk_path.read_text(encoding="utf-8")
        if not pub_pem_str:
            # External locker trust store located outside the case bundle directory
            locker_pub = case_path.parent / "_keys" / "collector_ed25519.pub"
            if locker_pub.exists():
                pub_pem_str = locker_pub.read_text(encoding="utf-8")

        m_data: Dict[str, Any] = {}
        if manifest_json_path.exists():
            manifest_bytes = manifest_json_path.read_bytes()
            m_data = json.loads(manifest_bytes.decode("utf-8"))

            if sig_path.exists() and ED25519_AVAILABLE:
                result["signature_checked"] = True
                if not pub_pem_str:
                    result["key_trusted"] = False
                    result["signature_valid"] = False
                    result["mismatches"].append("trusted_public_key (missing external trust anchor; bundle-local key ignored)")
                    result["error"] = "No externally trusted public key supplied; refusing to trust bundle-local collector_public.pem"
                else:
                    key_fp = public_key_fingerprint(pub_pem_str)
                    result["signer_key_fingerprint"] = key_fp
                    revoked_set = {str(x).strip().lower() for x in (revoked_key_fingerprints or ())}
                    if key_fp.lower() in revoked_set:
                        result["key_revoked"] = True
                        result["key_trusted"] = False
                        result["signature_valid"] = False
                        result["mismatches"].append(f"revoked_key ({key_fp[:16]})")
                        result["error"] = f"Signing key {key_fp[:16]} has been revoked"
                    else:
                        result["key_trusted"] = True
                        claimed_fp = (m_data.get("acquisition") or {}).get("signer_key_fingerprint")
                        if claimed_fp and claimed_fp.lower() != key_fp.lower():
                            result["signature_valid"] = False
                            result["mismatches"].append("signer_key_fingerprint mismatch")
                            result["error"] = "Manifest signer_key_fingerprint does not match trusted public key"
                        else:
                            try:
                                pub_key = serialization.load_pem_public_key(pub_pem_str.encode("utf-8"))
                                sig_bytes = base64.b64decode(sig_path.read_text(encoding="utf-8").strip())
                                pub_key.verify(sig_bytes, manifest_bytes)
                                result["signature_valid"] = True
                            except (InvalidSignature, ValueError, Exception) as sig_err:
                                result["signature_valid"] = False
                                result["mismatches"].append("manifest.json (Ed25519 signature invalid)")
                                result["error"] = f"Ed25519 signature verification failed: {sig_err}"

        # 3. Verify every artifact against signed manifest.json and manifest.sha256
        expected_hashes: Dict[str, str] = {}
        if m_data:
            for fname, meta in (m_data.get("artifacts") or {}).items():
                expected_hashes[fname] = meta["sha256"]
            expected_msha = m_data.get("manifest_sha256_digest")
            if expected_msha:
                actual_msha = compute_sha256(manifest_path)
                if actual_msha.lower() != expected_msha.lower():
                    result["mismatches"].append("manifest.sha256 (forged relative to signed manifest.json)")

        with open(manifest_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[1] not in expected_hashes:
                    expected_hashes[parts[1]] = parts[0]

        all_ok = len(result["mismatches"]) == 0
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

        # 4. Verify hash-chained custody_log.jsonl AND its signed custody_anchor in manifest.json
        if custody_path.exists():
            chain_ok = True
            prev = "0" * 64
            entry_count = 0
            for raw in custody_path.read_text(encoding="utf-8").splitlines():
                raw = raw.strip()
                if not raw:
                    continue
                rec = json.loads(raw)
                recorded_hash = rec.pop("entry_sha256", "")
                if rec.get("prev_sha256") != prev:
                    chain_ok = False
                    break
                recomputed = compute_bytes_sha256(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode("utf-8"))
                if recomputed != recorded_hash:
                    chain_ok = False
                    break
                prev = recorded_hash
                entry_count += 1

            result["custody_chain_valid"] = chain_ok and entry_count > 0
            if not result["custody_chain_valid"]:
                result["mismatches"].append("custody_log.jsonl (hash chain broken)")
                all_ok = False

            anchor = m_data.get("custody_anchor")
            if anchor:
                actual_clog_sha = compute_sha256(custody_path)
                anchor_ok = (
                    actual_clog_sha.lower() == str(anchor.get("custody_log_sha256", "")).lower()
                    and prev.lower() == str(anchor.get("custody_head_sha256", "")).lower()
                    and entry_count == int(anchor.get("entry_count", -1))
                )
                result["custody_anchor_valid"] = anchor_ok
                if not anchor_ok:
                    result["mismatches"].append("custody_log.jsonl (rewritten/unanchored relative to signed custody_anchor)")
                    all_ok = False
            elif strict:
                result["custody_anchor_valid"] = False
                result["mismatches"].append("manifest.json (missing signed custody_anchor)")
                all_ok = False

        if strict:
            result["is_valid"] = (
                all_ok
                and result["signature_checked"]
                and result["key_trusted"]
                and not result["key_revoked"]
                and result["signature_valid"]
                and result["custody_chain_valid"]
                and result["custody_anchor_valid"]
                and len(result["missing_files"]) == 0
            )
        else:
            result["is_valid"] = all_ok and len(result["missing_files"]) == 0
    except Exception as e:
        result["error"] = str(e)
        result["is_valid"] = False

    return result


if __name__ == "__main__":
    locker = ForensicEvidenceLocker()
    print("Forensic Locker initialized at:", locker.base_dir)
