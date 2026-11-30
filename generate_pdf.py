#!/usr/bin/env python3
"""Converts FORENSIC_GUARD_COMPLETE_BOOK.md into an executive, publication-grade PDF using Playwright."""

import os
import re
import sys
from pathlib import Path

import markdown
from playwright.sync_api import sync_playwright

WORKSPACE_DIR = Path(__file__).resolve().parent
MD_PATH = WORKSPACE_DIR / "FORENSIC_GUARD_COMPLETE_BOOK.md"
PDF_PATH = WORKSPACE_DIR / "FORENSIC_GUARD_COMPLETE_BOOK.pdf"
DOCS_PDF_PATH = WORKSPACE_DIR / "docs" / "FORENSIC_GUARD_COMPLETE_BOOK.pdf"


def build_html_document(md_content: str) -> str:
    # Pre-process mermaid blocks
    def replace_mermaid(match):
        code = match.group(1).strip()
        return f'<div class="mermaid">\n{code}\n</div>'

    processed_md = re.sub(r"```mermaid\n(.*?)\n```", replace_mermaid, md_content, flags=re.DOTALL)

    # Convert Markdown to HTML
    html_body = markdown.markdown(
        processed_md,
        extensions=["tables", "fenced_code", "attr_list", "def_list"],
    )

    # Wrap chapters in section breaks
    html_body = re.sub(r"(<h2[^>]*>Chapter \d+:)", r'<div class="page-break"></div>\1', html_body)

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>AntiGravity-ForensicGuard Complete Guide</title>
  <!-- Mermaid.js for Vector Flowcharts -->
  <script src="https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js"></script>
  <script>
    mermaid.initialize({{ startOnLoad: true, theme: 'neutral' }});
  </script>
  <style>
    @page {{
      size: A4;
      margin: 20mm 16mm 20mm 16mm;
    }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 10pt;
      line-height: 1.6;
      color: #1F2937;
      background-color: #FFFFFF;
      margin: 0;
      padding: 0;
    }}
    .page-break {{
      page-break-before: always;
    }}
    /* Cover Page */
    .cover-page {{
      text-align: center;
      padding-top: 60px;
      padding-bottom: 80px;
      page-break-after: always;
    }}
    .cover-icon {{
      font-size: 64px;
      margin-bottom: 15px;
    }}
    .cover-title {{
      font-size: 26pt;
      font-weight: 800;
      color: #1E3A8A;
      margin-bottom: 8px;
      letter-spacing: -0.5px;
    }}
    .cover-subtitle {{
      font-size: 14pt;
      font-style: italic;
      color: #4B5563;
      margin-bottom: 30px;
      max-width: 600px;
      margin-left: auto;
      margin-right: auto;
    }}
    .cover-badge-container {{
      display: flex;
      justify-content: center;
      gap: 10px;
      margin-bottom: 40px;
    }}
    .badge {{
      display: inline-block;
      padding: 5px 12px;
      font-size: 8.5pt;
      font-weight: 600;
      border-radius: 9999px;
      background-color: #EFF6FF;
      color: #1D4ED8;
      border: 1px solid #BFDBFE;
    }}
    .cover-meta {{
      margin-top: 80px;
      font-size: 9pt;
      color: #6B7280;
      border-top: 1px solid #E5E7EB;
      padding-top: 20px;
      max-width: 400px;
      margin-left: auto;
      margin-right: auto;
    }}
    /* Headings */
    h1 {{
      color: #1E3A8A;
      font-size: 18pt;
      border-bottom: 2px solid #DBEAFE;
      padding-bottom: 6px;
      margin-top: 24px;
    }}
    h2 {{
      color: #1E40AF;
      font-size: 14pt;
      border-bottom: 1px solid #E5E7EB;
      padding-bottom: 4px;
      margin-top: 22px;
    }}
    h3 {{
      color: #1F2937;
      font-size: 11.5pt;
      margin-top: 16px;
    }}
    /* Tables */
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 16px 0;
      font-size: 9pt;
    }}
    th, td {{
      padding: 8px 10px;
      text-align: left;
      border: 1px solid #E5E7EB;
    }}
    th {{
      background-color: #F8FAFC;
      color: #1E293B;
      font-weight: 600;
    }}
    tr:nth-child(even) {{
      background-color: #F9FAFB;
    }}
    /* Code Blocks */
    pre {{
      background-color: #F8FAFC;
      border: 1px solid #E2E8F0;
      border-radius: 6px;
      padding: 10px 14px;
      font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
      font-size: 8.5pt;
      overflow-x: auto;
      line-height: 1.45;
    }}
    code {{
      background-color: #F1F5F9;
      color: #0F172A;
      padding: 2px 4px;
      border-radius: 4px;
      font-size: 8.5pt;
      font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace;
    }}
    pre code {{
      background-color: transparent;
      padding: 0;
    }}
    /* Blockquotes */
    blockquote {{
      background-color: #EFF6FF;
      border-left: 4px solid #3B82F6;
      margin: 14px 0;
      padding: 10px 14px;
      color: #1E3A8A;
      font-style: italic;
      border-radius: 0 4px 4px 0;
    }}
    /* Mermaid diagram container */
    .mermaid {{
      text-align: center;
      margin: 20px 0;
      background: #F8FAFC;
      padding: 15px;
      border-radius: 8px;
      border: 1px solid #E2E8F0;
    }}
    /* Lists */
    ul, ol {{
      padding-left: 20px;
      margin: 8px 0;
    }}
    li {{
      margin-bottom: 4px;
    }}
  </style>
</head>
<body>

  <!-- Cover Page -->
  <div class="cover-page">
    <div class="cover-icon">🛡️</div>
    <div class="cover-title">AntiGravity-ForensicGuard</div>
    <div class="cover-subtitle">The Plain-English Guide to Detecting Fake Websites, Unmasking Scammers, and Securing Court-Ready Digital Evidence</div>
    
    <div class="cover-badge-container">
      <span class="badge">Two-Tier Multimodal Architecture</span>
      <span class="badge">Explainable AI (SHAP)</span>
      <span class="badge">Cryptographic Evidence Locker</span>
    </div>

    <div class="cover-meta">
      <strong>AntiGravity Cyber Threat Intelligence Platform</strong><br>
      Enterprise Zero-Trust Defense & Forensic Preservation<br>
      Automated Publication Release &bull; 2026 Edition
    </div>
  </div>

  <!-- Book Content -->
  <div class="content">
    {html_body}
  </div>

</body>
</html>
"""
    return full_html


def generate_pdf():
    if not MD_PATH.exists():
        print(f"[ERROR] Markdown file not found at {MD_PATH}")
        sys.exit(1)

    print(f"Reading markdown content from: {MD_PATH}")
    with open(MD_PATH, "r", encoding="utf-8") as f:
        md_text = f.read()

    print("Building HTML document with typography and Mermaid styling...")
    html_content = build_html_document(md_text)

    temp_html_path = WORKSPACE_DIR / "temp_book_preview.html"
    with open(temp_html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    print("Launching Playwright Chromium to render PDF...")
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-setuid-sandbox"]
        )
        page = browser.new_page()
        page.goto(f"file://{temp_html_path.resolve()}", wait_until="networkidle")

        # Give mermaid 1 second to render SVGs
        page.wait_for_timeout(1000)

        header_footer_style = """
        <style>
          .hf {
            font-family: -apple-system, sans-serif;
            font-size: 8pt;
            color: #9CA3AF;
            width: 100%;
            display: flex;
            justify-content: space-between;
            padding: 0 16mm;
          }
        </style>
        """

        header_template = f"""
        {header_footer_style}
        <div class="hf">
          <span>AntiGravity-ForensicGuard &bull; Student & SOC Handbook</span>
          <span>Digital Forensics & AI Defense</span>
        </div>
        """

        footer_template = f"""
        {header_footer_style}
        <div class="hf">
          <span>Cryptographically Sealed Forensic System</span>
          <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
        </div>
        """

        print(f"Printing PDF to: {PDF_PATH} ...")
        page.pdf(
            path=str(PDF_PATH),
            format="A4",
            print_background=True,
            display_header_footer=True,
            header_template=header_template,
            footer_template=footer_template,
            margin={
                "top": "22mm",
                "bottom": "22mm",
                "left": "16mm",
                "right": "16mm",
            },
        )

        browser.close()

    # Also copy to docs/ folder
    DOCS_PDF_PATH.parent.mkdir(parents=True, exist_ok=True)
    import shutil
    shutil.copy2(PDF_PATH, DOCS_PDF_PATH)

    # Clean up temp html
    if temp_html_path.exists():
        temp_html_path.unlink()

    print("\n" + "=" * 80)
    print(" ✅ PDF EXPORT COMPLETE!")
    print("=" * 80)
    print(f" Main PDF File: {PDF_PATH}")
    print(f" Docs Backup  : {DOCS_PDF_PATH}")
    size_mb = PDF_PATH.stat().st_size / (1024 * 1024)
    print(f" File Size    : {size_mb:.2f} MB")
    print("=" * 80 + "\n")


if __name__ == "__main__":
    generate_pdf()
