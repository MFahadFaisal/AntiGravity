# CloakTrace-AI Forensic Evidence Locker — Security & Trust Model (v3.0)

This document defines the exact cryptographic guarantees, trust assumptions, and threat boundaries of [`evidence_locker.py`](../antigravity_forensic_guard/src/forensics/evidence_locker.py).

## 1. Cryptographic Guarantees (What Verification Proves)
When `verify_case(case_dir, trusted_public_key_pem=..., strict=True)` returns `is_valid = True`, it proves:
1. **Artifact Integrity (SHA-256):** None of `screenshot.png`, `dom_snapshot.html`, `network_and_features.json`, `case_report.md`, `custody_log.jsonl`, or `manifest.sha256` have been altered by even 1 bit since sealing.
2. **Collector Key Authenticity (Ed25519):** The canonical `manifest.json` was signed by the holder of the private key corresponding to an **externally trusted, non-revoked** public key (`trusted_public_key_pem` or external trust store). Bundle-local `collector_public.pem` files are used strictly for key identification and are **never trusted** to validate a bundle.
3. **Anchored Custody History:** `custody_log.jsonl` forms an unbroken SHA-256 hash chain from genesis (`0x00...00`) **and** its file digest, head entry hash, and entry count match the Ed25519-signed `custody_anchor` inside `manifest.json`. Complete log rewrites from genesis are detected and rejected.

## 2. Explicit Threat Boundaries (What Verification Does NOT Prove)
In accordance with digital forensics rigor (ISO/IEC 27037):
- **Compromised Collector Endpoint:** If an adversary obtains root/user control of the collector host *before* sealing, they can forge the captured DOM/screenshot or abuse the local signing key before signing. Cryptographic signatures prove post-sealing integrity and key provenance, not host-level truthfulness.
- **Unanchored Local Timestamps:** Prototype timestamps rely on the local system UTC clock (`datetime.now(timezone.utc)`). To defend against clock backdating by a malicious insider, production deployments must submit `manifest.json`'s SHA-256 digest to an independent **RFC 3161 Time-Stamping Authority (TSA)** or transparency log (e.g., Sigstore Rekor).
- **Legal Admissibility:** Cryptographic verification supports technical integrity and chain-of-custody documentation, but legal admissibility depends on jurisdiction-specific rules of evidence, operator testimony, and documented collection SOPs.

## 3. Key Lifecycle: Protection, Rotation, Revocation, and Recovery
| Lifecycle Stage | Prototype Implementation (v3.0) | Production Deployment Requirement |
| :--- | :--- | :--- |
| **Private Key Storage** | PKCS#8 PEM file (`_keys/collector_ed25519.key`) with `0600` POSIX permissions outside case bundles. | Hardware-backed key storage (macOS Secure Enclave / Keychain, TPM 2.0, or PKCS#11 HSM) with non-exportable signing key. |
| **Trust Distribution** | Verifiers pin the collector's public key PEM out-of-band (`trusted_public_key_pem` / `trusted_key_path`). | Organization-managed public-key trust store / PKI certificate pinned per collector ID. |
| **Key Rotation** | Each sealed `manifest.json` records `signer_key_fingerprint` (SHA-256 of PEM public key), allowing old cases to verify against archived historical public keys while new cases use rotated keys. | Scheduled quarterly rotation with overlapping trust-store validity windows. |
| **Key Compromise & Revocation** | `verify_case(..., revoked_key_fingerprints=[...])` immediately rejects bundles signed by compromised keys. | Publish compromised `signer_key_fingerprint` to an append-only revocation list; evidence sealed *before* compromise remains auditable only if anchored to an external RFC 3161 TSA timestamp prior to the revocation time. |
| **Recovery** | Generating a new keypair produces a new fingerprint without overwriting historical cases; archived public keys remain required to verify pre-rotation cases. | Escrow encrypted public-key registry and revocation timestamps in offline institutional storage. |
