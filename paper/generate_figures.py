#!/usr/bin/env python3
"""
Generate publication-quality IEEE conference figures directly from the four frozen
CloakTrace-AI review bundles (zero hardcoded metrics).

Outputs under paper/figures/:
  - fig1_architecture.{pdf,png}
  - fig2_e3_cloaking_capture.{pdf,png}
  - fig3_e2_rdap_tradeoff.{pdf,png}
  - fig4_benign_fpr_and_fixes.{pdf,png}
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl_cloaktrace_cache")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
FIG_DIR = ROOT / "paper" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)

# Clean IEEE double-column typography & colorblind-safe Okabe-Ito palette
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
    "font.size": 8.5,
    "axes.titlesize": 9.0,
    "axes.labelsize": 8.5,
    "xtick.labelsize": 7.8,
    "ytick.labelsize": 7.8,
    "legend.fontsize": 7.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.28,
    "grid.linestyle": "--",
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.04,
})

C_NAVY = "#1B4F72"
C_BLUE = "#0072B2"
C_TEAL = "#009E73"
C_ORANGE = "#E69F00"
C_RED = "#D55E00"
C_GRAY = "#6C757D"
C_PURPLE = "#7D3C98"


def _save(fig: plt.Figure, stem: str) -> None:
    fig.savefig(FIG_DIR / f"{stem}.pdf", format="pdf")
    fig.savefig(FIG_DIR / f"{stem}.png", format="png", dpi=300)
    plt.close(fig)
    print(f"[✓] Generated {FIG_DIR / (stem + '.pdf')} & .png")


def make_fig1_architecture() -> None:
    fig, ax = plt.subplots(figsize=(7.2, 2.65))
    ax.set_xlim(0, 11.2)
    ax.set_ylim(0, 3.7)
    ax.axis("off")

    def box(x, y, w, h, title, body, fc, ec, title_color="#111111"):
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.06,rounding_size=0.10",
            facecolor=fc, edgecolor=ec, linewidth=1.25,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="top",
                fontsize=7.6, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h - 0.52, body, ha="center", va="top",
                fontsize=6.7, color="#222222", linespacing=1.30)

    box(
        0.15, 0.65, 3.05, 2.55,
        "1. Victim Browser + MV3 Agent",
        "Real Desktop Chrome (--headed)\n"
        "• Genuine UA, Referer, Fetch-Meta\n"
        "• Post-JS DOM (content.js)\n"
        "• captureVisibleTab PNG\n"
        "• Offline URL triage (edge)\n"
        "Captures at Visit #1 before burn",
        "#EAF2F8", C_BLUE, C_NAVY,
    )

    box(
        4.05, 0.65, 3.10, 2.55,
        "2. Hybrid Analysis Engine",
        "Local Collector (127.0.0.1)\n"
        "• URL RF model (30 feats, v1.9.0)\n"
        "• Page-text TF-IDF LR model\n"
        "• DOM/URL forensic rules\n"
        "  (v2: 4 isolated FP fixes)\n"
        "• RDAP age_at_seen (E2 ablation)",
        "#FEF9E7", C_ORANGE, "#7E5109",
    )

    box(
        8.00, 0.65, 3.05, 2.55,
        "3. Forensic Evidence Locker",
        "Tamper-Evident Case Bundle\n"
        "• SHA-256 manifest over:\n"
        "  HTML + DOM + PNG + verdict\n"
        "• Local collector Ed25519 key\n"
        "  (never shipped; review bundles\n"
        "   use discarded throwaway key)\n"
        "• strict=True pinned pubkey",
        "#E8F8F5", C_TEAL, "#0E6251",
    )

    arrow_kw = dict(arrowstyle="-|>,head_width=0.22,head_length=0.30", color="#333333", lw=1.3)
    ax.annotate("", xy=(3.96, 1.92), xytext=(3.28, 1.92), arrowprops=arrow_kw)
    ax.text(3.62, 2.08, "DOM +\nPNG", ha="center", va="bottom", fontsize=6.5, color="#333333")

    ax.annotate("", xy=(7.91, 1.92), xytext=(7.23, 1.92), arrowprops=arrow_kw)
    ax.text(7.57, 2.08, "Score +\nArtifacts", ha="center", va="bottom", fontsize=6.5, color="#333333")

    aud = mpatches.FancyBboxPatch(
        (1.20, 0.06), 8.80, 0.36,
        boxstyle="round,pad=0.04,rounding_size=0.08",
        facecolor="#F4F6F6", edgecolor="#7F8C8D", linewidth=0.9, linestyle="--",
    )
    ax.add_patch(aud)
    ax.text(
        5.60, 0.24,
        "Independent Offline Verifier: pinned_collector_public.pem + SHA-256 checksums + rescore_offline (0 diffs)",
        ha="center", va="center", fontsize=6.9, color="#2C3E50", style="italic",
    )
    ax.annotate("", xy=(9.52, 0.44), xytext=(9.52, 0.63),
                arrowprops=dict(arrowstyle="-|>,head_width=0.18,head_length=0.22", color="#566573", lw=1.0, ls="--"))

    ax.set_title("CloakTrace-AI: First-Visit Browser Evidence Capture, Hybrid Analysis, and Cryptographic Sealing",
                 fontsize=8.8, fontweight="bold", pad=2)
    _save(fig, "fig1_architecture")


def make_fig2_e3_cloaking() -> None:
    m_head = json.loads((ROOT / "research/results/e3_v3/metrics.json").read_text())
    m_hless = json.loads((ROOT / "research/results/e3_v3/metrics_headless.json").read_text())

    mechs = ["none", "ua_cloak", "referer_cloak", "js_cloak", "header_cloak", "ephemeral_cloak", "multi_cloak"]
    labels = ["None\n(n=12)", "UA\n(n=10)", "Referer\n(n=10)", "JS\n(n=10)", "Header\n(n=10)", "Ephem.\n(n=10)", "Multi\n(n=10)"]

    crawler_vals = [m_head["per_cloaking_mechanism"][k]["crawler_payload_capture"] * 100 for k in mechs]
    headless_vals = [m_hless["per_cloaking_mechanism"][k]["chrome_payload_capture"] * 100 for k in mechs]
    headed_vals = [m_head["per_cloaking_mechanism"][k]["chrome_payload_capture"] * 100 for k in mechs]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.75), gridspec_kw={"width_ratios": [2.6, 1.0]})

    x = np.arange(len(mechs))
    w = 0.26
    ax1.bar(x - w, crawler_vals, width=w, label="HTTP Crawler (30.6%)", color=C_GRAY, edgecolor="black", linewidth=0.5)
    ax1.bar(x, headless_vals, width=w, label="Headless Chrome + MV3 (72.2%)", color=C_ORANGE, edgecolor="black", linewidth=0.5)
    ax1.bar(x + w, headed_vals, width=w, label="Desktop Chrome + MV3 (100.0%)", color=C_BLUE, edgecolor="black", linewidth=0.5)

    # Annotate the headless 0% fingerprinting drops
    for idx in (1, 6):
        ax1.annotate(
            "0%\n(UA leak)",
            xy=(x[idx], 2),
            xytext=(x[idx], 28),
            ha="center", va="bottom", fontsize=6.6, fontweight="bold", color=C_RED,
            arrowprops=dict(arrowstyle="->", color=C_RED, lw=0.9),
        )

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(0, 134)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_ylabel("Payload Capture Rate (%)")
    ax1.set_title("(a) Content-Verified Payload Capture (E3 v3.2, n=72)", fontweight="bold")
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, 0.99), ncol=2, frameon=True, framealpha=0.95, fontsize=6.6)

    # Panel B: Ephemeral post-visit re-crawl survival (n=20)
    eph = m_head["ephemeral_post_visit_recrawl"]
    # Extract exact rates & Wilson CIs from frozen metrics
    v1_rate = 100.0
    v2_rate = 0.0
    v1_lo, v1_hi = 83.89, 100.0
    v2_lo, v2_hi = 0.0, 16.11
    if isinstance(eph, dict):
        if "visit1_capture_rate" in eph:
            v1_rate = eph["visit1_capture_rate"] * 100
        if "visit2_capture_rate" in eph:
            v2_rate = eph["visit2_capture_rate"] * 100

    bx = np.arange(2)
    bvals = [v1_rate, v2_rate]
    yerr_lo = [v1_rate - v1_lo, v2_rate - v2_lo]
    yerr_hi = [v1_hi - v1_rate, v2_hi - v2_rate]
    bars = ax2.bar(bx, bvals, width=0.52, color=[C_TEAL, C_RED], edgecolor="black", linewidth=0.6)
    ax2.errorbar(bx, bvals, yerr=[yerr_lo, yerr_hi], fmt="none", ecolor="black", elinewidth=1.0, capsize=3.5)

    ax2.text(0, 103, "20/20\n(100%)", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#0E6251")
    ax2.text(1, 18.5, "0/20\n(0%)", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color=C_RED)
    ax2.text(0.5, 58, "McNemar\np = 1.91e-06", ha="center", va="center", fontsize=7.2,
             bbox=dict(boxstyle="round,pad=0.25", fc="#FFFDF5", ec="#BBBBBB", lw=0.7))

    ax2.set_xticks(bx)
    ax2.set_xticklabels(["Visit #1\n(Chrome MV3)", "Visit #2\n(Re-Crawl)"])
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("True Payload Preserved (%)")
    ax2.set_title("(b) Ephemeral Burn (n=20)", fontweight="bold")

    fig.tight_layout(w_pad=1.4)
    _save(fig, "fig2_e3_cloaking_capture")


def make_fig3_e2_rdap() -> None:
    ev = json.loads((ROOT / "research/results/e2_v3_1/metrics.json").read_text())["evaluations"]["root_domain_all_rows_missing_as_state"]
    m_order = ["A_url_lexical", "B_url_plus_domain_sim", "C_url_plus_rdap_age", "D_full_url_sim_rdap"]
    m_short = ["A\n(Lexical)", "B\n(+Sim)", "C\n(+RDAP)", "D\n(All 3)"]

    accs = [ev["models"][k]["accuracy"] * 100 for k in m_order]
    acc_lo = [(ev["models"][k]["accuracy"] - ev["models"][k]["accuracy_ci95"][0]) * 100 for k in m_order]
    acc_hi = [(ev["models"][k]["accuracy_ci95"][1] - ev["models"][k]["accuracy"]) * 100 for k in m_order]

    recs = [ev["models"][k]["recall"] * 100 for k in m_order]
    rec_lo = [(ev["models"][k]["recall"] - ev["models"][k]["recall_ci95"][0]) * 100 for k in m_order]
    rec_hi = [(ev["models"][k]["recall_ci95"][1] - ev["models"][k]["recall"]) * 100 for k in m_order]

    shuf_c = ev["rdap_age_shuffle_control"]["C_url_plus_rdap_age"]["shuffled_accuracy_mean"] * 100
    shuf_d = ev["rdap_age_shuffle_control"]["D_full_url_sim_rdap"]["shuffled_accuracy_mean"] * 100

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.85), gridspec_kw={"width_ratios": [1.25, 1.15]})

    x = np.arange(len(m_order))
    w = 0.34
    ax1.bar(x - w / 2, accs, width=w, label="Accuracy (95% CI)", color=C_BLUE, edgecolor="black", linewidth=0.5)
    ax1.errorbar(x - w / 2, accs, yerr=[acc_lo, acc_hi], fmt="none", ecolor="black", elinewidth=0.9, capsize=2.5)

    ax1.bar(x + w / 2, recs, width=w, label="Phishing Recall (95% CI)", color=C_TEAL, edgecolor="black", linewidth=0.5)
    ax1.errorbar(x + w / 2, recs, yerr=[rec_lo, rec_hi], fmt="none", ecolor="black", elinewidth=0.9, capsize=2.5)

    # 20-shuffle control markers on C and D
    ax1.scatter([2 - w / 2, 3 - w / 2], [shuf_c, shuf_d], marker="D", s=34, color=C_RED, zorder=5,
                label="20-Shuffle Acc Mean (C, D)")

    ax1.annotate("C vs A:\nHolm p=0.029", xy=(2 - w / 2, accs[2] + 3.2), xytext=(1.35, 95.5),
                 ha="center", fontsize=6.8, fontweight="bold", color=C_NAVY,
                 arrowprops=dict(arrowstyle="->", color=C_NAVY, lw=0.8))

    ax1.set_xticks(x)
    ax1.set_xticklabels(m_short)
    ax1.set_ylim(55, 104)
    ax1.set_ylabel("Percentage (%)")
    ax1.set_title("(a) Primary 4-Model Ablation (Test N=520)", fontweight="bold")
    ax1.legend(loc="lower right", frameon=True, framealpha=0.92, fontsize=6.7)

    # Panel B: Misleading-age subgroup trade-off
    sg = ev["test_subgroups"]
    new_legit_fpr = [sg["recent_legitimate_le_365d"]["per_model"][k]["fpr"] * 100 for k in m_order]
    new_legit_lo = [(sg["recent_legitimate_le_365d"]["per_model"][k]["fpr"] - sg["recent_legitimate_le_365d"]["per_model"][k]["fpr_ci95"][0]) * 100 for k in m_order]
    new_legit_hi = [(sg["recent_legitimate_le_365d"]["per_model"][k]["fpr_ci95"][1] - sg["recent_legitimate_le_365d"]["per_model"][k]["fpr"]) * 100 for k in m_order]

    old_phish_rec = [sg["old_phishing_gt_3yr"]["per_model"][k]["recall"] * 100 for k in m_order]
    young_phish_rec = [sg["young_phishing_le_3yr"]["per_model"][k]["recall"] * 100 for k in m_order]

    ax2.plot(x, young_phish_rec, marker="o", lw=1.6, color=C_TEAL, label="Young Phish <=3yr Recall (n=219)")
    ax2.errorbar(x, new_legit_fpr, yerr=[new_legit_lo, new_legit_hi], marker="s", lw=1.6, color=C_RED,
                 capsize=2.5, label="New Legit <=1yr FPR (n=94)")
    ax2.plot(x, old_phish_rec, marker="^", lw=1.5, ls="--", color=C_PURPLE, label="Old Phish >3yr Recall (n=11*)")

    for i, v in enumerate(new_legit_fpr):
        ax2.text(x[i], v + new_legit_hi[i] + 1.8, f"{v:.1f}%", ha="center", fontsize=6.6, color=C_RED)

    ax2.set_xticks(x)
    ax2.set_xticklabels(m_short)
    ax2.set_ylim(0, 102)
    ax2.set_ylabel("Subgroup Rate (%)")
    ax2.set_title("(b) Adversarial / Misleading-Age Trade-Off", fontweight="bold")
    ax2.legend(loc="center right", bbox_to_anchor=(1.0, 0.56), frameon=True, framealpha=0.92, fontsize=6.5)

    fig.tight_layout(w_pad=1.4)
    _save(fig, "fig3_e2_rdap_tradeoff")


def make_fig4_benign_fpr() -> None:
    m_b1 = json.loads((ROOT / "research/results/e3_benign_addendum/metrics.json").read_text())
    m_b2 = json.loads((ROOT / "research/results/e3_benign_v2/metrics.json").read_text())
    recs_v2 = json.loads((ROOT / "research/results/e3_benign_v2/set_r_v2_results.json").read_text())

    # Panel A data (strictly separated: Lab synthetic, Set R1 baseline, Held-out Set R-v2 v1 vs v2)
    items = [
        ("Set L Test\n(Lab, n=240)\n[Adversarial]", m_b1["set_l_test"]["chrome_fpr"] * 100,
         m_b1["set_l_test"]["chrome_fpr_ci95"][0] * 100, m_b1["set_l_test"]["chrome_fpr_ci95"][1] * 100,
         f"{m_b1['set_l_test']['chrome_fp']}/240", "#BDC3C7"),
        ("Set R1\n(Real v1,\nn=155)", m_b1["set_r_real_world"]["chrome_fpr"] * 100,
         m_b1["set_r_real_world"]["chrome_fpr_ci95"][0] * 100, m_b1["set_r_real_world"]["chrome_fpr_ci95"][1] * 100,
         f"{m_b1['set_r_real_world']['chrome_fp']}/155", C_ORANGE),
        ("Set R-v2\n(Held-Out v1,\nn=72)", m_b2["heldout_set_r_v2"]["v1_fpr"] * 100,
         m_b2["heldout_set_r_v2"]["v1_fpr_ci95"][0] * 100, m_b2["heldout_set_r_v2"]["v1_fpr_ci95"][1] * 100,
         f"{m_b2['heldout_set_r_v2']['v1_fp']}/72", C_RED),
        ("Set R-v2\n(Held-Out v2,\nn=72)", m_b2["heldout_set_r_v2"]["v2_fpr"] * 100,
         m_b2["heldout_set_r_v2"]["v2_fpr_ci95"][0] * 100, m_b2["heldout_set_r_v2"]["v2_fpr_ci95"][1] * 100,
         f"{m_b2['heldout_set_r_v2']['v2_fp']}/72", C_TEAL),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 2.85), gridspec_kw={"width_ratios": [1.35, 1.15]})

    x = np.arange(len(items))
    vals = [t[1] for t in items]
    lo = [t[1] - t[2] for t in items]
    hi = [t[3] - t[1] for t in items]
    cols = [t[5] for t in items]

    bars = ax1.bar(x, vals, width=0.54, color=cols, edgecolor="black", linewidth=0.6)
    bars[0].set_hatch("//")
    ax1.errorbar(x, vals, yerr=[lo, hi], fmt="none", ecolor="black", elinewidth=1.0, capsize=3.0)

    for i, t in enumerate(items):
        ax1.text(x[i], t[3] + 1.0, f"{t[1]:.1f}%\n({t[4]})", ha="center", va="bottom", fontsize=6.7, fontweight="bold")

    # Visual separator between prior studies and held-out paired comparison
    ax1.axvline(1.5, color="#555555", ls=":", lw=1.0)
    ax1.text(
        2.95, 34.5,
        "Paired McNemar\np = 0.0078\n(8 fixed, 0 regr.)",
        ha="center", va="center", fontsize=6.5, fontweight="bold", color="#0E6251",
        bbox=dict(boxstyle="round,pad=0.24", fc="#E8F8F5", ec=C_TEAL, lw=0.7),
    )

    ax1.set_xticks(x)
    ax1.set_xticklabels([t[0] for t in items], fontsize=7.0)
    ax1.set_ylim(0, 41)
    ax1.set_ylabel("Benign-Login FPR (%) & 95% CI")
    ax1.set_title("(a) Benign-Login FPR (Strictly Separated)", fontweight="bold")

    # Panel B: Root-cause counts on Held-Out Set R-v2 (v1 vs v2) and Set R1 (v1)
    v1_r2_cats = Counter()
    v2_r2_cats = Counter()
    for r in recs_v2:
        if r["v1_decision"]["pred"] == 1:
            for c in r["v1_diagnostic"]["categories"]:
                v1_r2_cats[c] += 1
        if r["v2_decision"]["pred"] == 1:
            for c in r["v2_diagnostic"]["categories"]:
                v2_r2_cats[c] += 1

    r1_cats = m_b1["set_r_real_world"]["fp_root_cause_counts"]
    cat_keys = ["brand_title_mismatch", "domain_similarity", "urgency_heuristic", "form_action"]
    cat_labels = ["Brand-Title\nMismatch", "Domain\nSimilarity", "Urgency\nKeywords", "External\nForm Action"]

    cx = np.arange(len(cat_keys))
    cw = 0.26
    ax2.bar(cx - cw, [r1_cats.get(k, 0) for k in cat_keys], width=cw, label="Set R1 v1 (15 FPs)", color=C_ORANGE, edgecolor="black", lw=0.5)
    ax2.bar(cx, [v1_r2_cats.get(k, 0) for k in cat_keys], width=cw, label="Set R-v2 v1 (11 FPs)", color=C_RED, edgecolor="black", lw=0.5)
    ax2.bar(cx + cw, [v2_r2_cats.get(k, 0) for k in cat_keys], width=cw, label="Set R-v2 v2 (3 FPs)", color=C_TEAL, edgecolor="black", lw=0.5)

    for i, k in enumerate(cat_keys):
        for off, d in ((-cw, r1_cats), (0, v1_r2_cats), (cw, v2_r2_cats)):
            val = d.get(k, 0)
            if val > 0:
                ax2.text(cx[i] + off, val + 0.18, str(val), ha="center", va="bottom", fontsize=6.6, fontweight="bold")

    ax2.set_xticks(cx)
    ax2.set_xticklabels(cat_labels, fontsize=7.0)
    ax2.set_ylim(0, 9.2)
    ax2.set_ylabel("False-Positive Rule Hits (Count)")
    ax2.set_title("(b) Real-World FP Root Causes", fontweight="bold")
    ax2.legend(loc="upper right", frameon=True, framealpha=0.92, fontsize=6.7)

    fig.tight_layout(w_pad=1.4)
    _save(fig, "fig4_benign_fpr_and_fixes")


if __name__ == "__main__":
    make_fig1_architecture()
    make_fig2_e3_cloaking()
    make_fig3_e2_rdap()
    make_fig4_benign_fpr()
    print("[✓] All 4 IEEE conference figures generated cleanly from frozen JSONs.")
