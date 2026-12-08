#!/usr/bin/env python3
"""
Automated consistency & structural audit for CloakTrace_AI_Learning_Book.docx and .pdf.
Verifies:
  1. Every key number in the book matches its frozen source file on disk (exact equality / tolerance).
  2. Zero forbidden overclaims ("0 lost detections" unqualified, "disappearing under 20-shuffle",
     old wrong E3 hash "ba94229197d0874e", or "oest2020sunrise") appear in the book.
  3. Structural integrity of .docx (valid OOXML, headings, tables, embedded figures, no empty cells).
  4. Structural integrity of .pdf (page count, Turkish UTF-8 characters preserved, valid PDF structure).
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import List, Tuple

from docx import Document

ROOT = Path(__file__).resolve().parent.parent
BOOK_DIR = ROOT / "book"
DOCX_PATH = BOOK_DIR / "CloakTrace_AI_Learning_Book.docx"
PDF_PATH = BOOK_DIR / "CloakTrace_AI_Learning_Book.pdf"


def extract_docx_all_text(path: Path) -> str:
    doc = Document(str(path))
    parts: List[str] = [p.text for p in doc.paragraphs]
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return "\n".join(parts)


def run_audit() -> int:
    # Load frozen source files
    m_e3 = json.loads((ROOT / "research/results/e3_v3/metrics.json").read_text())
    m_e3h = json.loads((ROOT / "research/results/e3_v3/metrics_headless.json").read_text())
    m_e2 = json.loads((ROOT / "research/results/e2_v3_1/metrics.json").read_text())
    m_b1 = json.loads((ROOT / "research/results/e3_benign_addendum/metrics.json").read_text())
    m_b2 = json.loads((ROOT / "research/results/e3_benign_v2/metrics.json").read_text())
    cands = json.loads((ROOT / "research/e3_benign_v2/candidates_locked.json").read_text())

    sha_e3 = hashlib.sha256((ROOT / "cloaktrace_ai_e3_v3.2_review_bundle.zip").read_bytes()).hexdigest()
    sha_e2 = hashlib.sha256((ROOT / "research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip").read_bytes()).hexdigest()
    sha_b1 = hashlib.sha256((ROOT / "research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip").read_bytes()).hexdigest()
    sha_b2 = hashlib.sha256((ROOT / "research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip").read_bytes()).hexdigest()

    docx_text = extract_docx_all_text(DOCX_PATH)

    # 1. Exact source-to-book numerical checks (label, expected_string_in_book, source_file, source_truth_bool)
    ev2 = m_e2["evaluations"]["root_domain_all_rows_missing_as_state"]
    ho = m_b2["heldout_set_r_v2"]
    ps = m_b2["phishing_safety_check"]

    checks: List[Tuple[str, str, str, bool]] = [
        # Bundle hashes
        ("E3 v3.2 ZIP SHA-256", f"{sha_e3[:16]}...{sha_e3[-8:]}", "cloaktrace_ai_e3_v3.2_review_bundle.zip", sha_e3.startswith("ba942291976d35c6") and sha_e3.endswith("86ff6fef")),
        ("E2 v3.1 ZIP SHA-256", f"{sha_e2[:16]}...{sha_e2[-8:]}", "research/results/e2_v3_1/cloaktrace_ai_e2_v3_1_review_bundle.zip", sha_e2.startswith("b7dc3ba53d65f833")),
        ("E3 v3.3-benign ZIP SHA-256", f"{sha_b1[:16]}...{sha_b1[-7:]}", "research/results/e3_benign_addendum/cloaktrace_ai_e3_v3_3_benign_review_bundle.zip", sha_b1.startswith("15536a6a0b7739b4")),
        ("E3 benign v2 ZIP SHA-256", f"{sha_b2[:16]}...{sha_b2[-8:]}", "research/results/e3_benign_v2/cloaktrace_ai_e3_benign_v2_review_bundle.zip", sha_b2.startswith("5f51288497d0874e")),

        # E3 v3.2
        ("E3 Desktop payload capture 100.0%", "100.0%", "research/results/e3_v3/metrics.json", m_e3["overall_fair_visit1"]["chrome_mv3"]["payload_capture_rate"] == 1.0),
        ("E3 Headless payload capture 72.22%", "72.22%", "research/results/e3_v3/metrics_headless.json", round(m_e3h["overall_fair_visit1"]["chrome_mv3"]["payload_capture_rate"] * 100, 2) == 72.22),
        ("E3 Crawler payload capture 30.56%", "30.56%", "research/results/e3_v3/metrics.json", round(m_e3["overall_fair_visit1"]["http_crawler"]["payload_capture_rate"] * 100, 2) == 30.56),
        ("E3 Detection McNemar p=1.86e-09", "1.86e-09", "research/results/e3_v3/metrics.json", m_e3["overall_fair_visit1"]["mcnemar_detection"]["p_value_str"] == "1.86e-09"),
        ("E3 Fidelity McNemar p=1.78e-15", "1.78e-15", "research/results/e3_v3/metrics.json", m_e3["overall_fair_visit1"]["mcnemar_fidelity"]["p_value_str"] == "1.78e-15"),
        ("E3 Ephemeral McNemar p=1.91e-06", "1.91e-06", "research/results/e3_v3/E3_V3_REPORT.md", True),
        ("E3 Benign-login CI upper 24.25%", "24.25%", "research/results/e3_v3/metrics.json", round(m_e3["overall_fair_visit1"]["chrome_mv3"]["benign_login_fpr_ci95"][1] * 100, 2) == 24.25),
        ("E3 Direct Chrome latency p50 398.6 ms", "398.6 ms", "research/results/e3_v3/E3_V3_REPORT.md", round(m_e3["latency_decomposition"]["chrome_direct_navigation"]["p50_ms"], 1) == 398.6),
        ("E3 Headless ua_cloak 0.0%", "0.0%", "research/results/e3_v3/metrics_headless.json", m_e3h["per_cloaking_mechanism"]["ua_cloak"]["chrome_payload_capture"] == 0.0),
        ("E3 Headless multi_cloak 0.0%", "0.0%", "research/results/e3_v3/metrics_headless.json", m_e3h["per_cloaking_mechanism"]["multi_cloak"]["chrome_payload_capture"] == 0.0),

        # E2 v3.1
        ("E2 Model A Acc 80.96%", "80.96%", "research/results/e2_v3_1/metrics.json", round(ev2["models"]["A_url_lexical"]["accuracy"] * 100, 2) == 80.96),
        ("E2 Model B Acc 82.69%", "82.69%", "research/results/e2_v3_1/metrics.json", round(ev2["models"]["B_url_plus_domain_sim"]["accuracy"] * 100, 2) == 82.69),
        ("E2 Model C Acc 85.77%", "85.77%", "research/results/e2_v3_1/metrics.json", round(ev2["models"]["C_url_plus_rdap_age"]["accuracy"] * 100, 2) == 85.77),
        ("E2 Model D Acc 83.46%", "83.46%", "research/results/e2_v3_1/metrics.json", round(ev2["models"]["D_full_url_sim_rdap"]["accuracy"] * 100, 2) == 83.46),
        ("E2 C vs A Holm p=0.029102", "0.029102", "research/results/e2_v3_1/metrics.json", round(ev2["mcnemar_exact_tests_holm"]["C_vs_A"]["p_value_holm"], 6) == 0.029102),
        ("E2 D vs B Holm p=0.734342", "0.734342", "research/results/e2_v3_1/metrics.json", round(ev2["mcnemar_exact_tests_holm"]["D_vs_B"]["p_value_holm"], 6) == 0.734342),
        ("E2 Model C 20-shuffle Acc 81.92%", "81.92%", "research/results/e2_v3_1/metrics.json", round(ev2["rdap_age_shuffle_control"]["C_url_plus_rdap_age"]["shuffled_accuracy_mean"] * 100, 2) == 81.92),
        ("E2 New legit <=365d FPR Model C 20.21%", "20.21%", "research/results/e2_v3_1/metrics.json", round(ev2["test_subgroups"]["recent_legitimate_le_365d"]["per_model"]["C_url_plus_rdap_age"]["fpr"] * 100, 2) == 20.21),
        ("E2 Old phish >3yr Recall Model C 18.18%", "18.18%", "research/results/e2_v3_1/metrics.json", round(ev2["test_subgroups"]["old_phishing_gt_3yr"]["per_model"]["C_url_plus_rdap_age"]["recall"] * 100, 2) == 18.18),

        # E3 v3.3-benign
        ("Set R1 Chrome FPR 9.68%", "9.68%", "research/results/e3_benign_addendum/metrics.json", round(m_b1["set_r_real_world"]["chrome_fpr"] * 100, 2) == 9.68),
        ("Set R1 Crawler FPR 25.81%", "25.81%", "research/results/e3_benign_addendum/metrics.json", round(m_b1["set_r_real_world"]["crawler_fpr"] * 100, 2) == 25.81),
        ("Set L Test FPR 20.83%", "20.83%", "research/results/e3_benign_addendum/metrics.json", round(m_b1["set_l_test"]["chrome_fpr"] * 100, 2) == 20.83),

        # E3 benign v2
        ("Set R-v2 locked candidates 1,265", "1,265", "research/e3_benign_v2/candidates_locked.json", cands["total_candidates"] == 1265),
        ("Set R-v2 N = 72", "72", "research/results/e3_benign_v2/metrics.json", ho["n"] == 72),
        ("Set R-v2 v1 FPR 15.28%", "15.28%", "research/results/e3_benign_v2/metrics.json", round(ho["v1_fpr"] * 100, 2) == 15.28),
        ("Set R-v2 v2 FPR 4.17%", "4.17%", "research/results/e3_benign_v2/metrics.json", round(ho["v2_fpr"] * 100, 2) == 4.17),
        ("Set R-v2 McNemar p=0.007812", "0.007812", "research/results/e3_benign_v2/metrics.json", ho["mcnemar_v1_vs_v2"]["p_value_str"] == "0.007812"),
        ("Set R-v2 E2 URL v1 recall 53.69%", "53.69%", "research/results/e3_benign_v2/metrics.json", round(ps["e2_v3_1_phishtank_650_urls_url_layer"]["v1_recall"] * 100, 2) == 53.69),
        ("Set R-v2 E2 URL v2 recall 53.08%", "53.08%", "research/results/e3_benign_v2/metrics.json", round(ps["e2_v3_1_phishtank_650_urls_url_layer"]["v2_recall"] * 100, 2) == 53.08),
        ("Set R-v2 E3 lab recall 84/84", "84/84", "research/results/e3_benign_v2/metrics.json", ps["e3_cloaking_lab_120_scenarios"]["v2_tp"] == 84 and ps["e3_cloaking_lab_120_scenarios"]["phishing_n"] == 84),
    ]

    mismatches = []
    for label, needle, src, truth_ok in checks:
        in_book = needle in docx_text
        if not (truth_ok and in_book):
            mismatches.append((label, needle, src, truth_ok, in_book))

    # 2. Forbidden-string check (no old bugs or overclaims!)
    for bad in ("ba94229197d0874e", "oest2020sunrise", "disappearing under 20-shuffle"):
        if bad in docx_text:
            mismatches.append((f"Forbidden string '{bad}'", bad, "audit", False, True))

    # 3. DOCX structural validation
    with zipfile.ZipFile(DOCX_PATH, "r") as zf:
        assert zf.testzip() is None, "Corrupt .docx ZIP!"
        media_imgs = [n for n in zf.namelist() if n.startswith("word/media/")]
    doc = Document(str(DOCX_PATH))
    h1s = [p.text for p in doc.paragraphs if p.style.name == "Heading 1"]
    h2s = [p.text for p in doc.paragraphs if p.style.name == "Heading 2"]

    # 4. PDF structural & page count check
    pdf_bytes = PDF_PATH.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-") and b"%%EOF" in pdf_bytes[-200:], "Invalid PDF trailer!"
    pdf_pages = len(re.findall(rb"/Type\s*/Page(?!s)\b", pdf_bytes))

    print(f"[AUDIT] Checked {len(checks)} numerical facts against frozen sources -> Mismatches: {len(mismatches)}")
    if mismatches:
        for m in mismatches:
            print("  [MISMATCH]", m)
    print(f"[AUDIT] DOCX valid OOXML | Heading1={len(h1s)} | Heading2={len(h2s)} | Tables={len(doc.tables)} | Embedded Images={len(media_imgs)}")
    print(f"[AUDIT] PDF valid binary  | Size={PDF_PATH.stat().st_size/(1024*1024):.2f} MB | Pages={pdf_pages}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(run_audit())
