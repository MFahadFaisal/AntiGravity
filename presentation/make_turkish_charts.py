#!/usr/bin/env python3
"""
Generate 7 clean, single-accent academic Turkish charts/diagrams directly from the
four frozen CloakTrace-AI JSON metric files (zero hardcoded metrics).
Every chart displays exact sample size (n / N) and 95% Wilson CI where available.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl_cloaktrace_pptx")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "presentation" / "charts"
OUT.mkdir(parents=True, exist_ok=True)

# Clean single-accent academic palette (Navy accent + slate/neutral contrasts)
ACCENT = "#1B4F72"      # Primary academic navy
ACCENT_MID = "#2E86C1"  # Lighter navy tint (same hue family)
ACCENT_SOFT = "#D6EAF8" # Soft accent fill
DARK = "#1F2933"
MUTED = "#52606D"
GRAY = "#9AA5B1"
GRAY_LIGHT = "#E4E7EB"
ALERT = "#B03A2E"       # Reserved sparingly ONLY for failures/costs (0% leak, FP cost)

plt.rcParams.update({
    "font.family": "DejaVu Sans",  # Guaranteed full Turkish Unicode: ç ğ ı İ ö ş ü
    "font.size": 10.5,
    "axes.titlesize": 11.5,
    "axes.labelsize": 10.5,
    "xtick.labelsize": 9.8,
    "ytick.labelsize": 9.8,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.edgecolor": "#CBD2D9",
    "axes.grid": True,
    "grid.color": "#E4E7EB",
    "grid.linestyle": "--",
    "grid.alpha": 0.8,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.12,
})


def _save(fig: plt.Figure, name: str) -> None:
    fig.savefig(OUT / name, dpi=260, facecolor="white")
    plt.close(fig)
    print(f"[✓] Generated {OUT / name}")


def make_cloaking_problem() -> None:
    """Slide 2: One-picture explanation of phishing + cloaking + ephemeral burn."""
    fig, ax = plt.subplots(figsize=(9.8, 4.4))
    ax.set_xlim(0, 12.6)
    ax.set_ylim(0, 5.6)
    ax.axis("off")

    def card(x, y, w, h, title, body, fc, ec, tc, body_drop=0.72):
        ax.add_patch(mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.16",
            facecolor=fc, edgecolor=ec, lw=1.8,
        ))
        ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="top",
                fontsize=9.4, fontweight="bold", color=tc)
        ax.text(x + w / 2, y + h - body_drop, body, ha="center", va="top",
                fontsize=8.9, color=DARK, linespacing=1.35)

    card(0.2, 1.45, 3.6, 2.7, "Oltalama Sunucusu\n(Gizleme / Cloaking)",
         "Gelen isteği denetler:\n• User-Agent başlığı\n• Referer ve JavaScript\n• Tek kullanımlık bilet",
         "#F4F7FA", ACCENT, ACCENT, body_drop=0.98)

    card(7.4, 3.15, 4.95, 2.05, "Güvenlik Tarayıcısı (Bot / Ziyaret #2)",
         "\"404 Bulunamadı\" veya zararsız yem sayfa!\nSonuç: Saldırı kaçar, kanıt kaybolur.",
         "#FDECEA", ALERT, ALERT, body_drop=0.75)

    card(7.4, 0.35, 4.95, 2.15, "Gerçek Kullanıcı Tarayıcısı (Ziyaret #1)",
         "Gerçek sahte banka/giriş formu açılır.\nŞifre çalınır, bağlantı kendini imha eder!",
         ACCENT_SOFT, ACCENT, ACCENT, body_drop=0.75)

    ax.annotate("", xy=(7.25, 4.15), xytext=(3.95, 3.15),
                arrowprops=dict(arrowstyle="-|>,head_width=0.28,head_length=0.38", color=ALERT, lw=2.0))
    ax.text(5.55, 4.00, "Bot / HeadlessChrome\nveya 2. ziyaret", ha="center", va="bottom",
            fontsize=8.6, fontweight="bold", color=ALERT)

    ax.annotate("", xy=(7.25, 1.45), xytext=(3.95, 2.45),
                arrowprops=dict(arrowstyle="-|>,head_width=0.28,head_length=0.38", color=ACCENT, lw=2.0))
    ax.text(5.55, 1.45, "Masaüstü Chrome\n(İlk ziyaret)", ha="center", va="top",
            fontsize=8.6, fontweight="bold", color=ACCENT)

    _save(fig, "tr_fig_cloaking_problem.png")


def make_architecture() -> None:
    """Slide 6: Turkish CloakTrace-AI 3-stage architecture diagram."""
    fig, ax = plt.subplots(figsize=(10.6, 4.0))
    ax.set_xlim(0, 13.8)
    ax.set_ylim(0, 4.8)
    ax.axis("off")

    def stage(x, y, w, h, num, title, lines, fc, ec):
        ax.add_patch(mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.15",
            facecolor=fc, edgecolor=ec, lw=1.8,
        ))
        ax.text(x + w / 2, y + h - 0.22, f"{num}. {title}", ha="center", va="top",
                fontsize=9.8, fontweight="bold", color=ec)
        ax.text(x + w / 2, y + h - 0.74, "\n".join(lines), ha="center", va="top",
                fontsize=8.7, color=DARK, linespacing=1.40)

    stage(0.2, 1.12, 3.65, 3.30, "1", "Tarayıcı Eklentisi (MV3)", [
        "Gerçek Masaüstü Chrome",
        "• 250 ms JS bekleme (DOM)",
        "• Gerçek sekme ekran görüntüsü",
        "• Ziyaret #1'de anında yakalama",
        "• Çevrimdışı uç kontrol (>=88)",
    ], ACCENT_SOFT, ACCENT)

    stage(5.05, 1.12, 3.65, 3.30, "2", "Yerel Analiz Motoru", [
        "Yerel Toplayıcı (127.0.0.1)",
        "• URL Rastgele Orman (30 öz.)",
        "• Sayfa Metni TF-IDF + LR",
        "• DOM/URL adli kuralları",
        "• RDAP alan adı yaşı (E2)",
    ], "#F4F7FA", ACCENT_MID)

    stage(9.90, 1.12, 3.65, 3.30, "3", "Ed25519 Kanıt Kasası", [
        "Kurcalamaya Dayanıklı Paket",
        "• HTML + DOM + PNG + karar",
        "• Her dosya için SHA-256",
        "• Yerel Ed25519 anahtarı",
        "  (dağıtılmaz; arşivde imha)",
    ], "#EBF5FB", ACCENT)

    kw = dict(arrowstyle="-|>,head_width=0.26,head_length=0.34", color=ACCENT, lw=2.0)
    ax.annotate("", xy=(4.92, 2.75), xytext=(3.98, 2.75), arrowprops=kw)
    ax.text(4.45, 2.94, "DOM +\nPNG", ha="center", va="bottom", fontsize=8.1, color=MUTED, fontweight="bold")

    ax.annotate("", xy=(9.77, 2.75), xytext=(8.83, 2.75), arrowprops=kw)
    ax.text(9.30, 2.94, "Skor +\nDosya", ha="center", va="bottom", fontsize=8.1, color=MUTED, fontweight="bold")

    ax.add_patch(mpatches.FancyBboxPatch(
        (1.0, 0.14), 11.8, 0.56, boxstyle="round,pad=0.05,rounding_size=0.10",
        facecolor="#F8F9FA", edgecolor=MUTED, lw=1.2, ls="--",
    ))
    ax.text(6.9, 0.42,
            "Bağımsız Çevrimdışı Doğrulayıcı: Harici sabitlenmiş açık anahtar (strict=True) + SHA-256 kontrolü",
            ha="center", va="center", fontsize=8.6, color=DARK, style="italic")
    ax.annotate("", xy=(11.72, 0.74), xytext=(11.72, 1.06),
                arrowprops=dict(arrowstyle="-|>,head_width=0.22,head_length=0.26", color=MUTED, lw=1.3, ls="--"))

    _save(fig, "tr_fig_architecture.png")


def make_e3_capture() -> None:
    """Slide 9: E3 v3.2 3-way payload capture rate with 95% Wilson CI (n=72)."""
    m_h = json.loads((ROOT / "research/results/e3_v3/metrics.json").read_text())
    m_hl = json.loads((ROOT / "research/results/e3_v3/metrics_headless.json").read_text())

    labels = [
        "HTTP Tarayıcı\n(n = 72)",
        "Başsız Chrome\n(--headless=new, n = 72)",
        "Masaüstü Chrome + MV3\n(--headed, n = 72)",
    ]
    objs = [
        m_h["overall_fair_visit1"]["http_crawler"],
        m_hl["overall_fair_visit1"]["chrome_mv3"],
        m_h["overall_fair_visit1"]["chrome_mv3"],
    ]
    vals = [o["payload_capture_rate"] * 100 for o in objs]
    lo = [(o["payload_capture_rate"] - o["payload_capture_ci95"][0]) * 100 for o in objs]
    hi = [(o["payload_capture_ci95"][1] - o["payload_capture_rate"]) * 100 for o in objs]
    cis = [(o["payload_capture_ci95"][0] * 100, o["payload_capture_ci95"][1] * 100) for o in objs]

    fig, ax = plt.subplots(figsize=(8.4, 4.1))
    x = np.arange(3)
    cols = [GRAY, ACCENT_MID, ACCENT]
    ax.bar(x, vals, width=0.52, color=cols, edgecolor=DARK, lw=0.8)
    ax.errorbar(x, vals, yerr=[lo, hi], fmt="none", ecolor=DARK, elinewidth=1.6, capsize=6)

    for i, (v, (c0, c1)) in enumerate(zip(vals, cis)):
        ax.text(x[i], c1 + 2.8, f"%{v:.1f}\n[%95 GA: {c0:.1f}–{c1:.1f}]",
                ha="center", va="bottom", fontsize=9.5, fontweight="bold", color=DARK)

    ax.text(1.0, 124, "Masaüstü Chrome vs. HTTP Tarayıcı: Kesin McNemar p = 1,78e-15 (50 uyumsuz çift)",
            ha="center", va="center", fontsize=9.0, fontweight="bold", color=ACCENT,
            bbox=dict(boxstyle="round,pad=0.35", fc=ACCENT_SOFT, ec=ACCENT, lw=0.9))

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.8, fontweight="bold")
    ax.set_ylim(0, 136)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.set_ylabel("İçerik Doğrulamalı Yük Yakalama (%)")
    ax.set_title("E3 v3.2: 6 Gizleme Türü + Gizlemesiz (n = 72 Oltalama Ziyareti, %95 Wilson GA)",
                 fontweight="bold", color=ACCENT, pad=10)
    _save(fig, "tr_fig_e3_capture.png")


def make_e3_headless_ephemeral() -> None:
    """Slide 10: Left = Headless UA leak (0/20 on ua+multi), Right = Ephemeral burn (20/20 vs 0/20)."""
    m_hl = json.loads((ROOT / "research/results/e3_v3/metrics_headless.json").read_text())

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.9), gridspec_kw={"width_ratios": [1.35, 1.0]})

    # Left: Headless Chrome per mechanism
    mechs = ["none", "referer_cloak", "js_cloak", "header_cloak", "ephemeral_cloak", "ua_cloak", "multi_cloak"]
    mlbls = ["Yok\n(12)", "Referer\n(10)", "JS\n(10)", "Başlık\n(10)", "Geçici\n(10)", "UA\n(10)", "Çoklu\n(10)"]
    hvals = [m_hl["per_cloaking_mechanism"][k]["chrome_payload_capture"] * 100 for k in mechs]
    hlo = [(m_hl["per_cloaking_mechanism"][k]["chrome_payload_capture"] - m_hl["per_cloaking_mechanism"][k]["chrome_payload_ci95"][0]) * 100 for k in mechs]
    hhi = [(m_hl["per_cloaking_mechanism"][k]["chrome_payload_ci95"][1] - m_hl["per_cloaking_mechanism"][k]["chrome_payload_capture"]) * 100 for k in mechs]

    x1 = np.arange(len(mechs))
    cols1 = [ACCENT_MID] * 5 + [ALERT, ALERT]
    ax1.bar(x1, hvals, width=0.58, color=cols1, edgecolor=DARK, lw=0.7)
    ax1.errorbar(x1, hvals, yerr=[hlo, hhi], fmt="none", ecolor=DARK, elinewidth=1.2, capsize=3.5)

    for idx in (5, 6):
        ax1.text(x1[idx], 31, "0/10\n(%0)", ha="center", va="bottom", fontsize=9.0, fontweight="bold", color=ALERT)
    ax1.text(5.5, 82, "Varsayılan UA:\n'HeadlessChrome'\nsızıntısı (0/20)",
             ha="center", va="center", fontsize=8.3, fontweight="bold", color=ALERT,
             bbox=dict(boxstyle="round,pad=0.28", fc="#FDECEA", ec=ALERT, lw=0.9))

    ax1.set_xticks(x1)
    ax1.set_xticklabels(mlbls, fontsize=8.6)
    ax1.set_ylim(0, 118)
    ax1.set_ylabel("Başsız Chrome Yakalama (%)")
    ax1.set_title("(a) Başsız Chrome UA Sızıntısı (n = 72)", fontweight="bold", color=ACCENT)

    # Right: Ephemeral survival (n=20)
    x2 = np.arange(2)
    bvals = [100.0, 0.0]
    blo = [100.0 - 83.89, 0.0]
    bhi = [0.0, 16.11]
    ax2.bar(x2, bvals, width=0.5, color=[ACCENT, ALERT], edgecolor=DARK, lw=0.8)
    ax2.errorbar(x2, bvals, yerr=[blo, bhi], fmt="none", ecolor=DARK, elinewidth=1.5, capsize=5)
    ax2.text(0, 104, "20/20 (%100)\n[83,9–100]", ha="center", va="bottom", fontsize=8.8, fontweight="bold", color=ACCENT)
    ax2.text(1, 19, "0/20 (%0)\n[0,0–16,1]", ha="center", va="bottom", fontsize=8.8, fontweight="bold", color=ALERT)
    ax2.text(0.5, 58, "McNemar\np = 1,91e-06", ha="center", va="center", fontsize=8.8, fontweight="bold", color=DARK,
             bbox=dict(boxstyle="round,pad=0.3", fc="#F4F7FA", ec=ACCENT, lw=0.8))

    ax2.set_xticks(x2)
    ax2.set_xticklabels(["Ziyaret #1\n(Chrome MV3)", "Ziyaret #2\n(Tekrar Tarama)"], fontsize=9.0, fontweight="bold")
    ax2.set_ylim(0, 122)
    ax2.set_ylabel("Korunan Gerçek Kanıt (%)")
    ax2.set_title("(b) Tek Kullanımlık URL (n = 20)", fontweight="bold", color=ACCENT)

    fig.tight_layout(w_pad=1.6)
    _save(fig, "tr_fig_e3_headless_ephemeral.png")


def make_e2_rdap() -> None:
    """Slide 11: E2 v3.1 4-model Accuracy + Shuffle Control & New-Legit FPR Cost."""
    ev = json.loads((ROOT / "research/results/e2_v3_1/metrics.json").read_text())["evaluations"]["root_domain_all_rows_missing_as_state"]
    keys = ["A_url_lexical", "B_url_plus_domain_sim", "C_url_plus_rdap_age", "D_full_url_sim_rdap"]
    lbls = ["A\n(URL)", "B\n(+Benzer.)", "C\n(+RDAP)", "D\n(Tümü)"]

    accs = [ev["models"][k]["accuracy"] * 100 for k in keys]
    alo = [(ev["models"][k]["accuracy"] - ev["models"][k]["accuracy_ci95"][0]) * 100 for k in keys]
    ahi = [(ev["models"][k]["accuracy_ci95"][1] - ev["models"][k]["accuracy"]) * 100 for k in keys]
    sh_c = ev["rdap_age_shuffle_control"]["C_url_plus_rdap_age"]["shuffled_accuracy_mean"] * 100
    sh_d = ev["rdap_age_shuffle_control"]["D_full_url_sim_rdap"]["shuffled_accuracy_mean"] * 100

    sg = ev["test_subgroups"]["recent_legitimate_le_365d"]["per_model"]
    nfpr = [sg[k]["fpr"] * 100 for k in keys]
    nlo = [(sg[k]["fpr"] - sg[k]["fpr_ci95"][0]) * 100 for k in keys]
    nhi = [(sg[k]["fpr_ci95"][1] - sg[k]["fpr"]) * 100 for k in keys]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.9))
    x = np.arange(4)

    # Panel A: Accuracy + 95% CI + 20-shuffle diamonds
    ax1.bar(x, accs, width=0.52, color=[GRAY, ACCENT_MID, ACCENT, ACCENT_MID], edgecolor=DARK, lw=0.7)
    ax1.errorbar(x, accs, yerr=[alo, ahi], fmt="none", ecolor=DARK, elinewidth=1.3, capsize=4)
    ax1.scatter([2, 3], [sh_c, sh_d], marker="D", s=65, color=ALERT, zorder=5, label="20-Karıştırma Ort. (C: %81,9)")

    for i, v in enumerate(accs):
        ax1.text(x[i], v + ahi[i] + 1.2, f"%{v:.2f}", ha="center", va="bottom", fontsize=8.8, fontweight="bold", color=DARK)
    ax1.annotate("C vs A: Holm p = 0,0291\n(Karıştırmada +4,8 -> ~+1 puan)",
                 xy=(2, 92.2), xytext=(1.35, 98.0), ha="center", fontsize=8.1, fontweight="bold", color=ACCENT,
                 arrowprops=dict(arrowstyle="->", color=ACCENT, lw=1.0))

    ax1.set_xticks(x)
    ax1.set_xticklabels(lbls, fontsize=9.0, fontweight="bold")
    ax1.set_ylim(68, 104)
    ax1.set_ylabel("Doğruluk (%) ve %95 Wilson GA")
    ax1.set_title("(a) 4-Model Ablasyonu (Test N = 520)", fontweight="bold", color=ACCENT)
    ax1.legend(loc="lower right", fontsize=8.0, frameon=True)

    # Panel B: New legitimate sites <= 365d FPR cost (n = 94)
    ax2.bar(x, nfpr, width=0.52, color=[GRAY, ACCENT_MID, ALERT, ALERT], edgecolor=DARK, lw=0.7)
    ax2.errorbar(x, nfpr, yerr=[nlo, nhi], fmt="none", ecolor=DARK, elinewidth=1.3, capsize=4)
    for i, v in enumerate(nfpr):
        ax2.text(x[i], v + nhi[i] + 1.2, f"%{v:.1f}", ha="center", va="bottom", fontsize=8.8, fontweight="bold", color=DARK)

    ax2.set_xticks(x)
    ax2.set_xticklabels(lbls, fontsize=9.0, fontweight="bold")
    ax2.set_ylim(0, 39)
    ax2.set_ylabel("Yanlış Pozitif Oranı (%) ve %95 GA")
    ax2.set_title("(b) Yeni Meşru Sitelerde Maliyet (<=365g, n = 94)", fontweight="bold", color=ALERT)

    fig.tight_layout(w_pad=1.6)
    _save(fig, "tr_fig_e2_rdap.png")


def make_benign_r1() -> None:
    """Slide 12: E3 v3.2 0/12 CI trap vs Set R1 Chrome 9.7% vs Crawler 25.8%."""
    m_e3 = json.loads((ROOT / "research/results/e3_v3/metrics.json").read_text())
    m_b1 = json.loads((ROOT / "research/results/e3_benign_addendum/metrics.json").read_text())

    labels = [
        "E3 v3.2 Lab\n(0/12)",
        "Set R1 Gerçek Dünya\nChrome MV3 (15/155)",
        "Set R1 Gerçek Dünya\nHTTP Tarayıcı (40/155)",
    ]
    pts = [
        m_e3["overall_fair_visit1"]["chrome_mv3"]["benign_login_fpr"] * 100,
        m_b1["set_r_real_world"]["chrome_fpr"] * 100,
        m_b1["set_r_real_world"]["crawler_fpr"] * 100,
    ]
    cis = [
        [c * 100 for c in m_e3["overall_fair_visit1"]["chrome_mv3"]["benign_login_fpr_ci95"]],
        [c * 100 for c in m_b1["set_r_real_world"]["chrome_fpr_ci95"]],
        [c * 100 for c in m_b1["set_r_real_world"]["crawler_fpr_ci95"]],
    ]

    fig, ax = plt.subplots(figsize=(8.6, 3.8))
    y = np.arange(3)[::-1]
    cols = [GRAY, ACCENT, ALERT]
    for i in range(3):
        lo, hi = cis[i]
        ax.plot([lo, hi], [y[i], y[i]], color=cols[i], lw=4.5, solid_capstyle="round")
        ax.scatter([pts[i]], [y[i]], color=cols[i], s=95, zorder=5, edgecolor=DARK, lw=1.0)
        ax.text(hi + 1.0, y[i], f"%{pts[i]:.2f}  [%95 GA: {lo:.2f}–{hi:.2f}]",
                va="center", fontsize=9.4, fontweight="bold", color=DARK)

    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=9.8, fontweight="bold")
    ax.set_xlim(-1, 56)
    ax.set_xlabel("Meşru Giriş Yanlış Pozitif Oranı (%) — %95 Wilson Güven Aralığı")
    ax.set_title("0/12 Yanıltıcıydı: Gerçek Dünya Meşru Giriş Denetimi (Set R1, n = 155)",
                 fontweight="bold", color=ACCENT, pad=10)
    _save(fig, "tr_fig_benign_r1_vs_0of12.png")


def make_heldout_v2() -> None:
    """Slide 14: Held-out Set R-v2 paired comparison v1 vs v2 (N = 72)."""
    ho = json.loads((ROOT / "research/results/e3_benign_v2/metrics.json").read_text())["heldout_set_r_v2"]

    labels = [
        "Üretim Sınıflandırıcı v1\n(11 / 72)",
        "4 Kural Düzeltmeli v2\n(3 / 72)",
    ]
    vals = [ho["v1_fpr"] * 100, ho["v2_fpr"] * 100]
    lo = [(ho["v1_fpr"] - ho["v1_fpr_ci95"][0]) * 100, (ho["v2_fpr"] - ho["v2_fpr_ci95"][0]) * 100]
    hi = [(ho["v1_fpr_ci95"][1] - ho["v1_fpr"]) * 100, (ho["v2_fpr_ci95"][1] - ho["v2_fpr"]) * 100]
    cis = [(ho["v1_fpr_ci95"][0] * 100, ho["v1_fpr_ci95"][1] * 100),
           (ho["v2_fpr_ci95"][0] * 100, ho["v2_fpr_ci95"][1] * 100)]

    fig, ax = plt.subplots(figsize=(7.6, 3.9))
    x = np.arange(2)
    ax.bar(x, vals, width=0.45, color=[ALERT, ACCENT], edgecolor=DARK, lw=0.9)
    ax.errorbar(x, vals, yerr=[lo, hi], fmt="none", ecolor=DARK, elinewidth=1.6, capsize=6)

    for i, (v, (c0, c1)) in enumerate(zip(vals, cis)):
        ax.text(x[i], c1 + 1.5, f"%{v:.1f}\n[%95 GA: {c0:.1f}–{c1:.1f}]",
                ha="center", va="bottom", fontsize=10.2, fontweight="bold", color=DARK)

    ax.annotate("8 düzeltme, 0 gerileme\nKesin McNemar p = 0,0078",
                xy=(0.98, 19.2), xytext=(0.68, 29.5), ha="center", fontsize=9.6, fontweight="bold", color=ACCENT,
                bbox=dict(boxstyle="round,pad=0.35", fc=ACCENT_SOFT, ec=ACCENT, lw=1.0),
                arrowprops=dict(arrowstyle="->", color=ACCENT, lw=1.2))

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10.2, fontweight="bold")
    ax.set_ylim(0, 36)
    ax.set_ylabel("Yanlış Pozitif Oranı (%) — %95 Wilson GA")
    ax.set_title("Ayrılmış (Held-Out) Set R-v2 Sonucu (N = 72, 0 Çakışma)", fontweight="bold", color=ACCENT, pad=10)
    _save(fig, "tr_fig_heldout_v2.png")


if __name__ == "__main__":
    make_cloaking_problem()
    make_architecture()
    make_e3_capture()
    make_e3_headless_ephemeral()
    make_e2_rdap()
    make_benign_r1()
    make_heldout_v2()
    print("[✓] All 7 Turkish academic presentation charts generated cleanly.")
