#!/usr/bin/env python3
"""
Generate 3 beginner-friendly educational diagrams for the CloakTrace-AI Learning Book
and copy the 4 verified IEEE figures from paper/figures/ into book/figures/.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl_cloaktrace_book")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
BOOK_FIGS = ROOT / "book" / "figures"
PAPER_FIGS = ROOT / "paper" / "figures"
BOOK_FIGS.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.0,
    "axes.titlesize": 10.0,
    "axes.labelsize": 9.0,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.08,
})

C_NAVY = "#1B4F72"
C_BLUE = "#0072B2"
C_TEAL = "#009E73"
C_ORANGE = "#E69F00"
C_RED = "#D55E00"
C_GRAY = "#5D6D7E"


def copy_paper_figs() -> None:
    for name in (
        "fig1_architecture.png",
        "fig2_e3_cloaking_capture.png",
        "fig3_e2_rdap_tradeoff.png",
        "fig4_benign_fpr_and_fixes.png",
    ):
        src = PAPER_FIGS / name
        dst = BOOK_FIGS / name
        assert src.is_file(), f"Missing paper figure: {src}"
        shutil.copy2(src, dst)
        print(f"[✓] Copied {dst.name}")


def make_cloaking_types_diagram() -> None:
    fig, ax = plt.subplots(figsize=(8.0, 4.3))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6.6)
    ax.axis("off")

    ax.text(5.0, 6.35, "How the Six Cloaking Types Hide Phishing Pages from Scanners",
            ha="center", va="center", fontsize=11.0, fontweight="bold", color=C_NAVY)
    ax.text(5.0, 6.00, "(Each box shows the gatekeeper check in CloakTrace-AI's E3 v3.2 local cloaking lab)",
            ha="center", va="center", fontsize=8.3, color=C_GRAY)

    cards = [
        ("1. UA Cloak\n(ua_cloak)", "Checks User-Agent header.\nBlocks python-requests &\nHeadlessChrome -> 404/decoy.", "#FDEDEC", C_RED),
        ("2. Referer Cloak\n(referer_cloak)", "Checks Referer header.\nOnly shows fake login if user\nclicked from a launcher link.", "#FEF5E7", C_ORANGE),
        ("3. JS Cloak\n(js_cloak)", "Sends empty HTML shell.\nReal password form is injected\nlater by JavaScript in browser.", "#EAF2F8", C_BLUE),
        ("4. Header Cloak\n(header_cloak)", "Checks Fetch Metadata\n(Sec-Fetch-Mode / Site / Dest)\nthat plain HTTP crawlers omit.", "#E8F8F5", C_TEAL),
        ("5. Ephemeral Cloak\n(ephemeral_cloak)", "Single-use URL token.\nVisit #1 gets phishing form;\nVisit #2 re-crawl gets 404!", "#F4ECF7", "#7D3C98"),
        ("6. Multi Cloak\n(multi_cloak)", "Combines UA + Referer + JS +\nHeader + Ephemeral together.\nOnly Visit #1 Desktop Chrome wins!", "#EBDEF0", C_NAVY),
    ]

    positions = [
        (0.2, 3.25), (3.5, 3.25), (6.8, 3.25),
        (0.2, 0.45), (3.5, 0.45), (6.8, 0.45),
    ]
    for (title, body, fc, ec), (x, y) in zip(cards, positions):
        rect = mpatches.FancyBboxPatch(
            (x, y), 3.0, 2.35,
            boxstyle="round,pad=0.08,rounding_size=0.14",
            facecolor=fc, edgecolor=ec, linewidth=1.4,
        )
        ax.add_patch(rect)
        ax.text(x + 1.5, y + 2.15, title, ha="center", va="top",
                fontsize=7.9, fontweight="bold", color=ec, linespacing=1.18)
        ax.text(x + 1.5, y + 1.38, body, ha="center", va="top",
                fontsize=7.4, color="#222222", linespacing=1.32)

    fig.savefig(BOOK_FIGS / "fig_edu_cloaking_types.png", dpi=260)
    plt.close(fig)
    print("[✓] Generated fig_edu_cloaking_types.png")


def make_ml_confusion_diagram() -> None:
    # Pull real E2 v3.1 Model C confusion matrix directly from frozen metrics.json!
    ev = json.loads((ROOT / "research/results/e2_v3_1/metrics.json").read_text())["evaluations"]["root_domain_all_rows_missing_as_state"]
    cm = ev["models"]["C_url_plus_rdap_age"]["confusion_matrix"]
    tn, fp, fn, tp = cm["tn"], cm["fp"], cm["fn"], cm["tp"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.0, 3.3), gridspec_kw={"width_ratios": [1.15, 1.35]})

    # Left: 2x2 Confusion Matrix for E2 v3.1 Model C (N=520)
    ax1.set_xlim(0, 2)
    ax1.set_ylim(0, 2)
    ax1.set_xticks([0.5, 1.5])
    ax1.set_xticklabels(["Predicted\nSafe (0)", "Predicted\nPhishing (1)"], fontsize=8.3, fontweight="bold")
    ax1.set_yticks([0.5, 1.5])
    ax1.set_yticklabels(["Actual\nPhishing (1)", "Actual\nLegitimate (0)"], fontsize=8.3, fontweight="bold")
    ax1.tick_params(length=0)

    cells = [
        (0, 1, f"TN = {tn}\n(Correct Safe)", "#E8F8F5", C_TEAL),
        (1, 1, f"FP = {fp}\n(False Alarm!)", "#FDEDEC", C_RED),
        (0, 0, f"FN = {fn}\n(Missed Phish!)", "#FEF5E7", C_ORANGE),
        (1, 0, f"TP = {tp}\n(Caught Phish)", "#EAF2F8", C_BLUE),
    ]
    for cx, cy, label, fc, ec in cells:
        ax1.add_patch(mpatches.Rectangle((cx + 0.04, cy + 0.04), 0.92, 0.92, facecolor=fc, edgecolor=ec, lw=1.6))
        ax1.text(cx + 0.5, cy + 0.5, label, ha="center", va="center", fontsize=8.6, fontweight="bold", color="#1A1A1A")
    ax1.set_title("Example: E2 v3.1 Model C (N=520)", fontweight="bold", color=C_NAVY, pad=8)

    # Right: Formulas in plain English
    ax2.axis("off")
    ax2.set_xlim(0, 10)
    ax2.set_ylim(0, 10)
    lines = [
        ("Accuracy (Doğruluk)", f"(TP + TN) / N = ({tp} + {tn}) / 520 = 85.77%", C_NAVY),
        ("Recall / TPR (Duyarlılık)", f"TP / (TP + FN) = {tp} / ({tp} + {fn}) = 85.77%", C_BLUE),
        ("Precision (Kesinlik)", f"TP / (TP + FP) = {tp} / ({tp} + {fp}) = 85.77%", C_TEAL),
        ("FPR (Yanlış Pozitif Oranı)", f"FP / (FP + TN) = {fp} / ({fp} + {tn}) = 14.23%", C_RED),
        ("Why one number is never enough:", "High Recall + High FPR = too many false alarms.\nLow FPR + Low Recall = misses real phishing!", C_GRAY),
    ]
    y = 9.2
    for title, desc, col in lines:
        ax2.text(0.2, y, title, fontsize=8.6, fontweight="bold", color=col, va="top")
        ax2.text(0.2, y - 0.62, desc, fontsize=7.8, color="#222222", va="top")
        y -= 1.88

    fig.tight_layout()
    fig.savefig(BOOK_FIGS / "fig_edu_ml_confusion.png", dpi=260)
    plt.close(fig)
    print("[✓] Generated fig_edu_ml_confusion.png")


def make_wilson_0of12_diagram() -> None:
    m_e3 = json.loads((ROOT / "research/results/e3_v3/metrics.json").read_text())
    m_b1 = json.loads((ROOT / "research/results/e3_benign_addendum/metrics.json").read_text())
    m_b2 = json.loads((ROOT / "research/results/e3_benign_v2/metrics.json").read_text())

    labels = [
        "E3 v3.2 Lab\n(0/12 FPs)",
        "Set R1 Real\nv1 (15/155)",
        "Set R-v2 Real\nv1 (11/72)",
        "Set R-v2 Real\nv2 (3/72)",
    ]
    pts = [
        m_e3["overall_fair_visit1"]["chrome_mv3"]["benign_login_fpr"] * 100,
        m_b1["set_r_real_world"]["chrome_fpr"] * 100,
        m_b2["heldout_set_r_v2"]["v1_fpr"] * 100,
        m_b2["heldout_set_r_v2"]["v2_fpr"] * 100,
    ]
    cis = [
        [c * 100 for c in m_e3["overall_fair_visit1"]["chrome_mv3"]["benign_login_fpr_ci95"]],
        [c * 100 for c in m_b1["set_r_real_world"]["chrome_fpr_ci95"]],
        [c * 100 for c in m_b2["heldout_set_r_v2"]["v1_fpr_ci95"]],
        [c * 100 for c in m_b2["heldout_set_r_v2"]["v2_fpr_ci95"]],
    ]

    fig, ax = plt.subplots(figsize=(7.6, 3.0))
    y = np.arange(len(labels))[::-1]
    colors = [C_GRAY, C_ORANGE, C_RED, C_TEAL]

    for i in range(len(labels)):
        lo, hi = cis[i]
        ax.plot([lo, hi], [y[i], y[i]], color=colors[i], lw=3.2, solid_capstyle="round")
        ax.scatter([pts[i]], [y[i]], color=colors[i], s=62, zorder=5, edgecolor="black", lw=0.8)
        ax.text(hi + 0.8, y[i], f"{pts[i]:.2f}%  (95% CI: [{lo:.2f}%, {hi:.2f}%])",
                va="center", fontsize=7.8, fontweight="bold", color="#222222")

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.3, fontweight="bold")
    ax.set_xlim(-1, 46)
    ax.set_xlabel("Benign-Login False-Positive Rate (%) with 95% Wilson Confidence Interval")
    ax.set_title("Why 0/12 Did NOT Prove Zero Errors: Sample Size Controls Uncertainty", fontweight="bold", color=C_NAVY)
    ax.grid(axis="x", alpha=0.35, ls="--")

    fig.tight_layout()
    fig.savefig(BOOK_FIGS / "fig_edu_wilson_0of12.png", dpi=260)
    plt.close(fig)
    print("[✓] Generated fig_edu_wilson_0of12.png")


if __name__ == "__main__":
    copy_paper_figs()
    make_cloaking_types_diagram()
    make_ml_confusion_diagram()
    make_wilson_0of12_diagram()
    print("[✓] All 7 book figures ready under book/figures/.")
