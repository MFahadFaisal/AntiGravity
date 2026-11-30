#!/usr/bin/env python3
"""AntiGravity-ForensicGuard CLI Scanner: Two-Tier Explainable Website Detection & Forensic Locker."""

import argparse
import os
import sys
from pathlib import Path

# Fix matplotlib cache dir
os.environ["MPLCONFIGDIR"] = "/tmp/matplotlib"

# Add package root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.forensics.evidence_locker import verify_case
from src.pipeline import ForensicGuardPipeline


def print_banner():
    print("""
================================================================================
 🛡️  ANTIGRAVITY-FORENSICGUARD : TWO-TIER EXPLAINABLE WEB DETECTOR & LOCKER
================================================================================
    """)


def print_results(res: dict):
    print("\n" + "=" * 80)
    print(" 📋 SCAN INVESTIGATION REPORT")
    print("=" * 80)
    print(f" Target URL          : {res['target_url']}")
    print(f" Final Landing URL   : {res['final_url']}")
    print(f" Registrable Domain  : {res['registrable_domain']}")
    print(f" Tier 2 Deep Scan    : {'EXECUTED (Playwright Headless)' if res['tier2_executed'] else 'SKIPPED (Clean T1)'}")
    print(f" Risk Assessment     : {res['risk_percentage']}% (Score: {res['risk_score']})")

    # Classification Badge
    status = res["classification"]
    badge = f"🟢 [{status}]" if status == "BENIGN" else (f"🟡 [{status}]" if status == "SUSPICIOUS" else f"🔴 [{status}]")
    print(f" Threat Decision     : {badge}")
    print("-" * 80)

    print(" 🔍 TOP 3 FORENSIC RISK DRIVERS (SHAP TreeExplainer):")
    top_reasons = res.get("top_reasons", [])
    if top_reasons:
        for idx, r in enumerate(top_reasons, 1):
            feat = r.get("feature", "N/A")
            expl = r.get("explanation", "")
            impact = r.get("shap_impact", 0.0)
            val = r.get("feature_value", "")
            print(f"   {idx}. {expl}")
            print(f"      [Metric: {feat}={val} | SHAP Risk Contribution: +{impact}]")
    else:
        print("   • Clean profile: No anomalous or deceptive signals detected.")

    print("-" * 80)
    print(" 🌐 EXTRACTED MULTIMODAL INDICATORS:")
    feats = res.get("extracted_features", {})
    print(f"   • Domain Age (WHOIS)          : {feats.get('domain_age_days', 'N/A')} days")
    print(f"   • TLS Validity Window         : {feats.get('tls_validity_days', 'N/A')} days (Free/Untrusted CA: {bool(feats.get('is_free_or_self_signed_ca'))})")
    print(f"   • DNS Records                 : A-Record: {bool(feats.get('has_dns_a_record'))} | MX-Record: {bool(feats.get('has_dns_mx_record'))} | TTL: {feats.get('dns_ttl_value', 0)}s")
    print(f"   • External Asset Hotlink Ratio: {feats.get('external_resource_ratio', 0.0):.1%}")
    print(f"   • Cross-Domain Form Action    : {bool(feats.get('external_form_action'))}")
    print(f"   • Sensitive / Card Inputs     : {feats.get('password_or_card_input_count', 0)}")
    print(f"   • Brand Impersonation Mismatch: {'⚠️ YES (DETECTED)' if feats.get('title_domain_mismatch') else 'Clean'}")
    print(f"   • Concealed Elements Ratio    : {feats.get('hidden_element_ratio', 0.0):.1%}")
    print(f"   • Missing Disclosures Flag    : {bool(feats.get('missing_disclosures_flag'))}")

    print("-" * 80)
    if res.get("evidence_locked"):
        case_dir = res.get("case_dir")
        print(" 🔒 TAMPER-EVIDENT EVIDENCE LOCKER:")
        print(f"   • Case Directory : {case_dir}")
        v = res.get("verification", {})
        is_valid = v.get("is_valid", False)
        status_text = "✅ PASS (All file hashes match manifest.sha256)" if is_valid else "❌ FAIL (Cryptographic hash mismatch)"
        print(f"   • SHA-256 Chain  : {status_text}")
        if is_valid:
            print("   • Preserved Files: screenshot.png, dom_snapshot.html, network_and_features.json, case_report.md")
    else:
        print(" 🔒 EVIDENCE LOCKER: Inactive (URL is below forensic threshold). Use --force-preserve to force lock.")
    print("=" * 80 + "\n")


def main():
    parser = argparse.ArgumentParser(description="AntiGravity ForensicGuard Two-Tier Website Risk & Forensic Scanner")
    parser.add_argument("url", nargs="?", help="URL to analyze (e.g. https://www.firat.edu.tr)")
    parser.add_argument("--force-preserve", action="store_true", help="Force preservation of forensic case locker regardless of risk score")
    parser.add_argument("--fast-triage", action="store_true", help="Skip Tier 2 Playwright rendering if Tier 1 score is low")
    parser.add_argument("--verify-case", type=str, help="Verify integrity of an existing forensic case folder")
    parser.add_argument("--config", type=str, default="config/settings.yaml", help="Path to settings.yaml")

    args = parser.parse_args()

    print_banner()

    if args.verify_case:
        print(f"Verifying integrity of forensic case: {args.verify_case}")
        v = verify_case(args.verify_case)
        print("\nVerification Summary:")
        print(f"  Valid: {v.get('is_valid')}")
        print(f"  Manifest: {v.get('manifest_found')}")
        for f, d in v.get("checked_files", {}).items():
            match_str = "MATCH" if d["match"] else "MISMATCH"
            print(f"  - {f}: {match_str} ({d['actual'][:16]}...)")
        if v.get("mismatches"):
            print("  Mismatches:", v["mismatches"])
        sys.exit(0 if v.get("is_valid") else 1)

    if not args.url:
        parser.print_help()
        sys.exit(1)

    try:
        pipeline = ForensicGuardPipeline(config_path=args.config)
        res = pipeline.analyze_url(
            url=args.url,
            deep_scan=(not args.fast_triage),
            force_preserve=args.force_preserve,
        )
        print_results(res)
    except Exception as e:
        print(f"\n[ERROR] Pipeline scan execution failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
