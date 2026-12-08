import re
import json
import hashlib
import datetime

def defang_url(url: str) -> str:
    """Defangs a malicious URL to prevent accidental execution."""
    if not url:
        return ""
    clean = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return clean.replace(".", "[.]")

def _parse_forensics(raw_forensics) -> dict:
    if isinstance(raw_forensics, dict):
        return raw_forensics
    if isinstance(raw_forensics, str) and raw_forensics.strip():
        try:
            parsed = json.loads(raw_forensics)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}

def generate_takedown_notice(log_entry: dict) -> dict:
    """
    Generates an RFC-compliant abuse complaint and domain takedown request
    for domain registrars, hosting providers, and CSIRT response teams.
    """
    raw_url = log_entry.get("url") or ""
    defanged = defang_url(raw_url)
    domain = (log_entry.get("domain") or "").replace(".", "[.]")
    timestamp = log_entry.get("timestamp") or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    mitre = log_entry.get("detector") or log_entry.get("mitre_tag") or "T1566.002: Spearphishing Link"
    score = log_entry.get("url_score") or 100
    reason = log_entry.get("reason") or "Malicious phishing activity detected"
    log_id = log_entry.get("id") or "N/A"

    forensics = _parse_forensics(log_entry.get("forensics_data") or log_entry.get("forensics"))
    registrar = forensics.get("registrar") or "Unknown / Pending RDAP Lookup"
    ips = forensics.get("ips") or []
    nameservers = forensics.get("nameservers") or []
    created = (forensics.get("created") or "")[:10] if forensics.get("created") else None
    age_days = forensics.get("age_days")

    forensics_block = ""
    if forensics:
        ip_str = ", ".join(ips) if ips else "Unresolved"
        ns_str = ", ".join(nameservers[:4]) if nameservers else "Unknown"
        age_str = f"{age_days} days (registered {created})" if age_days is not None and created else (f"{age_days} days" if age_days is not None else "Unknown")
        forensics_block = f"""
DOMAIN FORENSICS INTELLIGENCE (RDAP/DNS):
=========================================
- Registrar: {registrar}
- Resolved IP(s): {ip_str}
- Domain Age: {age_str}
- Nameservers: {ns_str}
- Forensics Risk Score: {forensics.get('risk_score', 'N/A')}/100 ({forensics.get('risk_level', 'UNKNOWN')})
"""

    evidence = log_entry.get("evidence") or ""
    evidence_hash = ""
    if evidence:
        evidence_hash = hashlib.sha256(evidence.encode("utf-8")).hexdigest()
    else:
        evidence_hash = hashlib.sha256(f"{raw_url}:{timestamp}".encode("utf-8")).hexdigest()

    subject = f"[URGENT ABUSE COMPLAINT] Phishing / Malicious Infrastructure Takedown: {domain}"

    plain_body = f"""To: Abuse Team / Registrar Security Operations ({registrar})
Subject: {subject}
Date: {timestamp}
Incident ID: AG-INC-{log_id}

Dear Security Team,

We are writing from the AntiGravity Zero-Trust Security Operations Center (SOC) to report an active, confirmed malicious phishing attack hosted on your network/registry:

INCIDENT TELEMETRY:
===================
- Target Malicious Domain: {domain}
- Defanged Malicious URL: {defanged}
- Incident Timestamp: {timestamp}
- Attack Vector: {mitre}
- Threat Severity Index: %{score}
- Detection Summary: {reason}
- Evidence SHA-256 Digest: {evidence_hash}
{forensics_block}
ANALYSIS & EVIDENCE:
====================
The URL above was intercepted while attempting to harvest credentials and impersonate protected services. This activity directly violates standard Terms of Service and ICANN Registrar Accreditation Agreement (RAA) provisions regarding malicious domain abuse.

REQUESTED ACTION:
=================
In accordance with standard incident response guidelines and ICANN abuse mitigation procedures, we urgently request that you:
1. Immediately suspend or revoke DNS resolution for the abusive domain '{domain}'.
2. Null-route / terminate the hosting service hosting this credential harvester.
3. Preserve server logs and registrant telemetry for law enforcement / CSIRT review.

Please confirm receipt of this notice and provide an update on remediation actions taken.

Sincerely,
AntiGravity SOC Automated Incident Response
Digital Forensics & Zero-Trust Defense Unit
Email: abuse-report@antigravity-defense.local
"""

    return {
        "subject": subject,
        "target_domain": domain,
        "defanged_url": defanged,
        "evidence_sha256": evidence_hash,
        "timestamp": timestamp,
        "registrar": registrar,
        "resolved_ips": ips,
        "plain_text": plain_body
    }
