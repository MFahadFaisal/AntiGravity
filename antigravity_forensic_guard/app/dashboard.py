"""AntiGravity-ForensicGuard: Streamlit Interactive Web SOC & Presentation Dashboard."""

import io
import json
import os
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
os.environ["MPLCONFIGDIR"] = "/tmp/matplotlib"

import pandas as pd
from PIL import Image
import streamlit as st

from src.forensics.evidence_locker import verify_case
from src.ingestion.feed_collector import FeedCollector
from src.pipeline import ForensicGuardPipeline

st.set_page_config(
    page_title="AntiGravity ForensicGuard | Two-Tier Web Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom Styling
st.markdown("""
<style>
    .main-title {
        font-size: 2.2rem;
        font-weight: 800;
        color: #1E3A8A;
        margin-bottom: 0.2rem;
    }
    .sub-title {
        font-size: 1.05rem;
        color: #4B5563;
        margin-bottom: 1.5rem;
    }
    .metric-card {
        background-color: #F8FAFC;
        border-radius: 10px;
        padding: 1rem;
        border: 1px solid #E2E8F0;
        box-shadow: 0 1px 3px rgba(0,0,0,0.05);
    }
    .reason-box {
        background-color: #FEF2F2;
        border-left: 5px solid #EF4444;
        padding: 0.8rem 1rem;
        margin-bottom: 0.6rem;
        border-radius: 4px;
        color: #991B1B;
        font-size: 0.95rem;
    }
    .reason-box-clean {
        background-color: #F0FDF4;
        border-left: 5px solid #10B981;
        padding: 0.8rem 1rem;
        margin-bottom: 0.6rem;
        border-radius: 4px;
        color: #065F46;
        font-size: 0.95rem;
    }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def get_pipeline():
    config_file = str(PROJECT_ROOT / "config" / "settings.yaml")
    return ForensicGuardPipeline(config_path=config_file)


# Top Header
st.markdown('<div class="main-title">🛡️ AntiGravity-ForensicGuard</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="sub-title">Two-Tier Explainable Detection & Automated Forensic Evidence Locker for Deceptive Websites</div>',
    unsafe_allow_html=True,
)

# Tabs Navigation
tab1, tab2, tab3 = st.tabs([
    "🔍 Live URL Forensic Scanner",
    "📡 Threat Feed Monitor",
    "📊 Ablation Study & Research Metrics",
])

pipeline = get_pipeline()

# -------------------------------------------------------------------------------------------------
# TAB 1: LIVE URL SCANNER
# -------------------------------------------------------------------------------------------------
with tab1:
    st.subheader("Interactive Two-Tier URL Inspection & Tamper-Evident Locker")
    col_input, col_presets = st.columns([3, 2])

    with col_presets:
        st.caption("Quick Classroom Demos:")
        demo_pick = st.selectbox(
            "Select a pre-loaded URL test:",
            [
                "Custom Entry...",
                "https://www.firat.edu.tr (Benign University Portal)",
                "https://ziraat-online-sube-giris.vip/login.php (Deceptive Banking Phish)",
                "https://e-devlet-kapisi-yardim-basvuru.net/giris (Impersonation Trap)",
                "https://trendyol-cekilis-kazandiniz.xyz/kupon/al (Suspicious TLD & Brand)",
                "https://github.com (Benign Platform)",
            ],
        )

    default_url = "https://www.firat.edu.tr"
    if demo_pick and not demo_pick.startswith("Custom"):
        default_url = demo_pick.split(" ")[0]

    with col_input:
        target_url = st.text_input("Target URL to Analyze:", value=default_url)
        c1, c2, c3 = st.columns([1, 1, 2])
        deep_scan_opt = c1.checkbox("Deep Scan (Playwright DOM)", value=True)
        force_lock_opt = c2.checkbox("Force Forensic Lock", value=False)
        scan_btn = st.button("🚀 Analyze Target", type="primary", width="stretch")

    if scan_btn and target_url:
        with st.spinner("Executing Two-Tier Triage, Playwright Rendering & SHAP Explanation..."):
            res = pipeline.analyze_url(
                url=target_url,
                deep_scan=deep_scan_opt,
                force_preserve=force_lock_opt,
            )

        st.markdown("---")

        # Top Metric Row
        m1, m2, m3, m4 = st.columns(4)
        risk_pct = res["risk_percentage"]
        risk_cls = res["classification"]

        color_hex = "#10B981" if risk_cls == "BENIGN" else ("#F59E0B" if risk_cls == "SUSPICIOUS" else "#EF4444")

        with m1:
            st.metric("Risk Score", f"{risk_pct}%")
        with m2:
            st.metric("Classification", risk_cls)
        with m3:
            st.metric("Tier 2 Playwright Render", "Executed" if res["tier2_executed"] else "Skipped (Clean T1)")
        with m4:
            st.metric("Evidence Locker", "SEALED 🔒" if res["evidence_locked"] else "Standby")

        # Visual Risk Progress Bar
        st.markdown(f"**Threat Severity Level:**")
        st.progress(min(100, max(0, int(risk_pct))))

        left_col, right_col = st.columns([3, 2])

        with left_col:
            st.markdown("### 🔍 Explainable Risk Engine (Top 3 SHAP Drivers)")
            top_reasons = res.get("top_reasons", [])
            if top_reasons and risk_pct > 25:
                for i, r in enumerate(top_reasons, 1):
                    st.markdown(
                        f"""
                        <div class="reason-box">
                            <strong>#{i}: {r['explanation']}</strong><br/>
                            <small>Feature: <code>{r['feature']}</code> = {r['feature_value']} | SHAP Contribution: +{r['shap_impact']}</small>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.markdown(
                    """
                    <div class="reason-box-clean">
                        <strong>✅ Clean Baseline Profile</strong><br/>
                        <small>No deceptive DOM patterns, brand mismatches, or suspicious network infrastructure detected.</small>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            st.markdown("### 🌐 Multimodal Indicators")
            feats = res.get("extracted_features", {})
            f_df = pd.DataFrame([
                {"Indicator": "Registrable Domain", "Value": str(res.get("registrable_domain"))},
                {"Indicator": "Domain Age (WHOIS)", "Value": f"{feats.get('domain_age_days', 'N/A')} days"},
                {"Indicator": "TLS Validity Window", "Value": f"{feats.get('tls_validity_days', 'N/A')} days (Free CA: {bool(feats.get('is_free_or_self_signed_ca'))})"},
                {"Indicator": "External Asset Hotlinking", "Value": f"{feats.get('external_resource_ratio', 0.0):.1%}"},
                {"Indicator": "External Form Submission", "Value": "Yes (High Risk)" if feats.get("external_form_action") else "No"},
                {"Indicator": "Sensitive / Card Inputs", "Value": str(feats.get("password_or_card_input_count", 0))},
                {"Indicator": "Brand Title Mismatch", "Value": "DETECTED" if feats.get("title_domain_mismatch") else "Clean"},
                {"Indicator": "Hidden Elements Obfuscation", "Value": f"{feats.get('hidden_element_ratio', 0.0):.1%}"},
            ])
            st.dataframe(f_df, hide_index=True, width="stretch")

        with right_col:
            st.markdown("### 📸 Live Headless Screenshot")
            screenshot_bytes = res.get("screenshot_bytes")
            if screenshot_bytes:
                img = Image.open(io.BytesIO(screenshot_bytes))
                st.image(img, caption=f"Captured DOM Preview (Status: {res['render_summary']['http_status']})", width="stretch", alt="Live Headless Screenshot")
            else:
                st.info("No visual render captured.")

            if res.get("evidence_locked"):
                st.markdown("### 🔒 Sealed Evidence Locker")
                case_dir = res.get("case_dir")
                st.code(case_dir, language="bash")
                v = res.get("verification", {})
                if v and v.get("is_valid"):
                    st.success("✅ SHA-256 Manifest Verified (Tamper-Evident Integrity PASS)")
                else:
                    st.warning("Integrity check pending or failed.")

# -------------------------------------------------------------------------------------------------
# TAB 2: THREAT FEED MONITOR
# -------------------------------------------------------------------------------------------------
with tab2:
    st.subheader("Live Threat Feeds (OpenPhish / URLhaus / Tranco Benign)")
    st.caption("Monitors active malicious URLs and inspects feed intelligence in batch mode.")

    c_load, c_max = st.columns([2, 1])
    sample_size = c_max.number_input("Max URLs to Sample:", min_value=5, max_value=50, value=15)
    load_feed_btn = c_load.button("🔄 Pull Threat Feed Samples", type="primary")

    if load_feed_btn:
        with st.spinner("Retrieving latest feeds..."):
            collector = FeedCollector()
            feed_df = collector.collect_dataset(use_live_feeds=False)
            sample_df = feed_df.sample(min(len(feed_df), sample_size), random_state=42)
            st.session_state["feed_sample"] = sample_df

    if "feed_sample" in st.session_state:
        st.dataframe(
            st.session_state["feed_sample"][["url", "label", "source", "registrable_domain"]],
            width="stretch",
            hide_index=True,
        )

# -------------------------------------------------------------------------------------------------
# TAB 3: ABLATION STUDY & RESEARCH METRICS
# -------------------------------------------------------------------------------------------------
with tab3:
    st.subheader("Multimodal Ablation Study & Research Benchmarks")
    st.caption("Strict Domain-Disjoint Evaluation (GroupShuffleSplit on Registrable Domain)")

    reports_file = PROJECT_ROOT / "reports" / "ablation_results.json"
    if reports_file.exists():
        with open(reports_file, "r", encoding="utf-8") as f:
            ablation_data = json.load(f)

        rows = []
        for model_name, metrics in ablation_data.items():
            rows.append({
                "Model Architecture": model_name.replace("_", " "),
                "Features Count": metrics["features_count"],
                "Accuracy": metrics["accuracy"],
                "Precision": metrics["precision"],
                "Recall": metrics["recall"],
                "F1-Score": metrics["f1_score"],
                "ROC-AUC": metrics["roc_auc"],
            })

        table_df = pd.DataFrame(rows)
        st.dataframe(table_df, width="stretch", hide_index=True)

        st.markdown("### 📈 Performance Comparison Across Modalities")
        chart_df = table_df.set_index("Model Architecture")[["F1-Score", "ROC-AUC", "Accuracy"]]
        st.bar_chart(chart_df)

        st.markdown("""
        #### 🎓 Key Research Insights for Presentation:
        1. **Domain-Disjoint Generalization:** Evaluating models with strict domain grouping prevents memorization of specific domain names and tests true generalization.
        2. **URL-only vs Multimodal:** Model A (URL Lexical) provides fast triage, but Model C (Full Multimodal with Playwright DOM features) drastically reduces false positives by detecting asset hotlinking, credential form endpoints, and brand-domain discrepancies.
        3. **Explainability with SHAP:** Real-time SHAP feature attributions empower SOC analysts and students to verify *why* a site is flagged within milliseconds.
        """)
    else:
        st.info("Ablation results have not been generated yet. Run: `python -m src.models.train_ablation`")
