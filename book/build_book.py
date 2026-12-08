#!/usr/bin/env python3
"""
Build the complete CloakTrace-AI Learning Book in BOTH:
  - book/CloakTrace_AI_Learning_Book.docx  (python-docx, styled Word document)
  - book/CloakTrace_AI_Learning_Book.pdf   (ReportLab Platypus, Unicode Turkish-safe PDF with real TOC & bookmarks)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from xml.sax.saxutils import escape as xml_escape

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl_cloaktrace_book")

ROOT = Path(__file__).resolve().parent.parent
BOOK_DIR = ROOT / "book"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib
from PIL import Image as PILImage

# python-docx imports
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

# ReportLab imports
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    Flowable,
    Image as RLImage,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.doctemplate import BaseDocTemplate, Frame
from reportlab.platypus.tableofcontents import TableOfContents

from book.content_part0_part1a import get_part0_and_part1a
from book.content_part1b import get_part1b
from book.content_part2_part3 import get_part2_and_part3
from book.content_part4_to_7 import get_part4_to_7


def load_all_chapters() -> List[Dict[str, Any]]:
    chapters = (
        get_part0_and_part1a()
        + get_part1b()
        + get_part2_and_part3()
        + get_part4_to_7()
    )
    # Optional deep-dive supplement module if present
    try:
        from book.content_deep_dives import enrich_chapters
        chapters = enrich_chapters(chapters)
    except ImportError:
        pass
    return chapters


# =============================================================================
# PART A — WORD (.docx) BUILDER
# =============================================================================

NAVY_HEX = "1B4F72"
BLUE_HEX = "0072B2"
TEAL_HEX = "0E6251"
RED_HEX = "A93226"
KEY_BG = "E8F8F5"
MISTAKE_BG = "FDEDEC"
CHECK_BG = "EAF2F8"
CODE_BG = "F4F6F7"
ZEBRA_BG = "F8F9F9"

RGB_NAVY = RGBColor(0x1B, 0x4F, 0x72)
RGB_BLUE = RGBColor(0x00, 0x72, 0xB2)
RGB_TEAL = RGBColor(0x0E, 0x62, 0x51)
RGB_RED = RGBColor(0xA9, 0x32, 0x26)
RGB_TEXT = RGBColor(0x22, 0x22, 0x22)
RGB_MUTED = RGBColor(0x55, 0x55, 0x55)


def _set_cell_shading(cell, fill_hex: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tcPr.append(shd)


def _set_cell_margins(cell, top=90, bottom=90, left=130, right=130) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for name, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{name}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def _set_cell_borders(cell, left_color: str, left_sz: str = "24", other_color: str = "D5D8DC") -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcBorders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{other_color}"/>'
        f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="{other_color}"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="{other_color}"/>'
        f'<w:left w:val="single" w:sz="{left_sz}" w:space="0" w:color="{left_color}"/>'
        f'</w:tcBorders>'
    )
    tcPr.append(tcBorders)


def _add_word_field(paragraph, field_text: str) -> None:
    run = paragraph.add_run()
    fldChar1 = OxmlElement("w:fldChar")
    fldChar1.set(qn("w:fldCharType"), "begin")
    instrText = OxmlElement("w:instrText")
    instrText.set(qn("xml:space"), "preserve")
    instrText.text = f" {field_text} "
    fldChar2 = OxmlElement("w:fldChar")
    fldChar2.set(qn("w:fldCharType"), "separate")
    fldChar3 = OxmlElement("w:fldChar")
    fldChar3.set(qn("w:fldCharType"), "end")
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    run._r.append(fldChar3)


def _clean_callout_title(label: str, title: str) -> str:
    t = (title or "").strip()
    for prefix in (f"{label} —", f"{label} -", f"{label.title()} —", f"{label.title()} -"):
        if t.lower().startswith(prefix.lower()):
            t = t[len(prefix):].strip()
    return f"{label} — {t}" if t else label


def _add_callout_docx(doc: Document, label: str, title: str, lines: List[str], bg_hex: str, accent_hex: str, title_rgb: RGBColor) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.5)
    _set_cell_shading(cell, bg_hex)
    _set_cell_margins(cell, top=120, bottom=120, left=180, right=150)
    _set_cell_borders(cell, left_color=accent_hex, left_sz="24", other_color=accent_hex)

    p0 = cell.paragraphs[0]
    p0.paragraph_format.space_before = Pt(0)
    p0.paragraph_format.space_after = Pt(4)
    r_lbl = p0.add_run(_clean_callout_title(label, title))
    r_lbl.bold = True
    r_lbl.font.name = "Calibri"
    r_lbl.font.size = Pt(10.5)
    r_lbl.font.color.rgb = title_rgb

    for idx, text in enumerate(lines):
        p = cell.add_paragraph()
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(3 if idx < len(lines) - 1 else 0)
        p.paragraph_format.line_spacing = 1.18
        r = p.add_run(text)
        r.font.name = "Calibri"
        r.font.size = Pt(10.0)
        r.font.color.rgb = RGB_TEXT

    # Prevent row split across pages if small
    trPr = tbl.rows[0]._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)


def _add_table_docx(doc: Document, headers: List[str], rows: List[List[str]]) -> None:
    ncols = len(headers)
    tbl = doc.add_table(rows=1 + len(rows), cols=ncols)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False

    # Set clean thin borders on the whole table
    tblPr = tbl._tbl.tblPr
    tblBorders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="6" w:space="0" w:color="{NAVY_HEX}"/>'
        f'<w:bottom w:val="single" w:sz="8" w:space="0" w:color="{NAVY_HEX}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="D5D8DC"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E5E8E8"/>'
        f'<w:left w:val="none"/><w:right w:val="none"/>'
        f'</w:tblBorders>'
    )
    tblPr.append(tblBorders)

    col_w = Inches(6.5 / ncols)
    # Header row
    hdr_row = tbl.rows[0]
    trPr = hdr_row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))
    trPr.append(OxmlElement("w:cantSplit"))
    for j, h in enumerate(headers):
        cell = hdr_row.cells[j]
        cell.width = col_w
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_shading(cell, NAVY_HEX)
        _set_cell_margins(cell, top=80, bottom=80, left=90, right=90)
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h)
        r.bold = True
        r.font.name = "Calibri"
        r.font.size = Pt(9.0)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    # Data rows
    for i, row_vals in enumerate(rows):
        row = tbl.rows[i + 1]
        r_trPr = row._tr.get_or_add_trPr()
        r_trPr.append(OxmlElement("w:cantSplit"))
        fill = ZEBRA_BG if i % 2 == 1 else "FFFFFF"
        for j, val in enumerate(row_vals):
            cell = row.cells[j]
            cell.width = col_w
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            _set_cell_shading(cell, fill)
            _set_cell_margins(cell, top=65, bottom=65, left=90, right=90)
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.12
            r = p.add_run(str(val))
            r.font.name = "Calibri"
            r.font.size = Pt(8.8)
            r.font.color.rgb = RGB_TEXT

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)


def build_docx(chapters: List[Dict[str, Any]], out_path: Path) -> None:
    doc = Document()

    # Page setup: Letter with clean 1-inch margins (6.5 in content width)
    for sec in doc.sections:
        sec.page_width = Inches(8.5)
        sec.page_height = Inches(11.0)
        sec.top_margin = Inches(0.95)
        sec.bottom_margin = Inches(0.95)
        sec.left_margin = Inches(1.0)
        sec.right_margin = Inches(1.0)
        sec.different_first_page_header_footer = True

        # Running header & footer
        hdr = sec.header.paragraphs[0]
        hdr.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        rh = hdr.add_run("CloakTrace-AI: From Scratch to Defense — Complete Learning Book")
        rh.font.name = "Calibri"
        rh.font.size = Pt(8.5)
        rh.font.color.rgb = RGB_MUTED

        ftr = sec.footer.paragraphs[0]
        ftr.alignment = WD_ALIGN_PARAGRAPH.CENTER
        rf1 = ftr.add_run("Page ")
        rf1.font.name = "Calibri"
        rf1.font.size = Pt(8.5)
        rf1.font.color.rgb = RGB_MUTED
        _add_word_field(ftr, "PAGE")
        rf2 = ftr.add_run(" of ")
        rf2.font.name = "Calibri"
        rf2.font.size = Pt(8.5)
        rf2.font.color.rgb = RGB_MUTED
        _add_word_field(ftr, "NUMPAGES")

    # Configure base styles
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.8)
    normal.font.color.rgb = RGB_TEXT
    normal.paragraph_format.line_spacing = 1.22
    normal.paragraph_format.space_after = Pt(6)

    for level, sz, col in ((1, 17, RGB_NAVY), (2, 13, RGB_BLUE), (3, 11.2, RGB_NAVY)):
        st = doc.styles[f"Heading {level}"]
        st.font.name = "Calibri"
        st.font.size = Pt(sz)
        st.font.bold = True
        st.font.color.rgb = col
        st.paragraph_format.space_before = Pt(12 if level > 1 else 6)
        st.paragraph_format.space_after = Pt(5)
        st.paragraph_format.keep_with_next = True

    # ---- COVER PAGE ----
    for _ in range(3):
        doc.add_paragraph()
    p_tag = doc.add_paragraph()
    p_tag.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rt = p_tag.add_run("COMPLETE STUDENT LEARNING & DEFENSE HANDBOOK")
    rt.bold = True
    rt.font.size = Pt(11)
    rt.font.color.rgb = RGB_BLUE

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(10)
    p_title.paragraph_format.space_after = Pt(10)
    r_ti = p_title.add_run("CloakTrace-AI\nFrom Scratch to Defense")
    r_ti.bold = True
    r_ti.font.size = Pt(28)
    r_ti.font.color.rgb = RGB_NAVY

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_sub.paragraph_format.space_after = Pt(18)
    r_sub = p_sub.add_run(
        "A Plain-English (with Turkish Terms) Guide to Browser-Side Phishing Forensics,\n"
        "Web Cloaking, Ed25519 Evidence Sealing, RDAP Domain Age,\n"
        "Pre-Registered Empirical Auditing, and Defending Your Research Honestly"
    )
    r_sub.font.size = Pt(12.5)
    r_sub.font.color.rgb = RGB_MUTED

    _add_callout_docx(
        doc,
        "SOURCES OF TRUTH",
        "100% Grounded in Frozen Repository Artifacts",
        [
            "Every statistic, p-value, confidence interval, and code line in this book comes directly from the four frozen, independently audited bundles (E3 v3.2, E2 v3.1, E3 v3.3-benign, E3 benign v2), REPRODUCTION.md, and paper/main.tex.",
            "Pinned Environment: Python 3.14.6 · scikit-learn==1.9.0 · numpy==2.4.6 · Chrome/159.0.8154.6.",
            "Honesty Principle: This book states clearly both what CloakTrace-AI proves (first-visit capture, headless UA leak, RDAP trade-offs, held-out FP-rule fixes) and what it does NOT prove (real-world URL-layer phishing recall remains ~53–54%).",
        ],
        CHECK_BG, NAVY_HEX, RGB_NAVY,
    )
    doc.add_page_break()

    # ---- TABLE OF CONTENTS PAGE ----
    h_toc = doc.add_heading("Table of Contents", level=1)
    p_toc_note = doc.add_paragraph(
        "In Microsoft Word, right-click the Table of Contents field below and select 'Update Field' to refresh exact page numbers. A complete chapter roadmap is also printed below."
    )
    p_toc_note.runs[0].italic = True
    p_toc_note.runs[0].font.size = Pt(9.2)
    p_toc_note.runs[0].font.color.rgb = RGB_MUTED

    p_toc_fld = doc.add_paragraph()
    _add_word_field(p_toc_fld, 'TOC \\o "1-3" \\h \\z \\u')

    toc_rows = []
    cur_part = "PART 0"
    for ch in chapters:
        if ch.get("part_banner"):
            cur_part = ch["part_banner"].split("—")[0].strip()
        toc_rows.append([cur_part, f"Chapter {ch['chapter_num']}", ch["title"]])
    _add_table_docx(doc, ["Part", "Chapter", "Title"], toc_rows)

    # ---- CHAPTERS ----
    for ch in chapters:
        doc.add_page_break()
        if ch.get("part_banner"):
            p_part = doc.add_paragraph()
            p_part.paragraph_format.space_before = Pt(0)
            p_part.paragraph_format.space_after = Pt(4)
            rp = p_part.add_run(ch["part_banner"])
            rp.bold = True
            rp.font.size = Pt(10.5)
            rp.font.color.rgb = RGB_TEAL

        doc.add_heading(f"Chapter {ch['chapter_num']}: {ch['title']}", level=1)
        if ch.get("subtitle"):
            p_s = doc.add_paragraph()
            p_s.paragraph_format.space_after = Pt(10)
            rs = p_s.add_run(ch["subtitle"])
            rs.italic = True
            rs.font.size = Pt(10.5)
            rs.font.color.rgb = RGB_MUTED

        for blk in ch["blocks"]:
            btype = blk["type"]
            if btype == "heading2":
                doc.add_heading(blk["text"], level=2)
            elif btype == "heading3":
                doc.add_heading(blk["text"], level=3)
            elif btype == "p":
                p = doc.add_paragraph(blk["text"])
                p.paragraph_format.space_after = Pt(6)
            elif btype == "bullets":
                for item in blk["items"]:
                    p = doc.add_paragraph(item, style="List Bullet")
                    p.paragraph_format.space_after = Pt(3.5)
                    p.paragraph_format.line_spacing = 1.18
            elif btype == "table":
                _add_table_docx(doc, blk["headers"], blk["rows"])
            elif btype == "figure":
                img_path = ROOT / blk["path"]
                if img_path.is_file():
                    p_img = doc.add_paragraph()
                    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    p_img.paragraph_format.space_before = Pt(6)
                    p_img.paragraph_format.space_after = Pt(3)
                    p_img.paragraph_format.keep_with_next = True
                    p_img.add_run().add_picture(str(img_path), width=Inches(6.25))
                    p_cap = doc.add_paragraph()
                    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    p_cap.paragraph_format.space_after = Pt(8)
                    rc = p_cap.add_run(blk["caption"])
                    rc.italic = True
                    rc.font.size = Pt(9.0)
                    rc.font.color.rgb = RGB_MUTED
            elif btype == "code":
                _add_callout_docx(
                    doc, "COMMAND / CODE", "",
                    blk["text"].splitlines(),
                    CODE_BG, "7F8C8D", RGB_NAVY,
                )
            elif btype == "callout_key":
                lines = blk.get("items") or [blk["text"]]
                _add_callout_docx(doc, "KEY IDEA", blk["title"], lines, KEY_BG, TEAL_HEX, RGB_TEAL)
            elif btype == "callout_mistake":
                lines = blk.get("items") or [blk["text"]]
                _add_callout_docx(doc, "COMMON MISTAKE", blk["title"], lines, MISTAKE_BG, RED_HEX, RGB_RED)
            elif btype == "check_yourself":
                lines = []
                for q, a in blk["items"]:
                    lines.append(q)
                    lines.append(f"    {a}")
                _add_callout_docx(doc, "CHECK YOURSELF", "3 Quick Review Questions & Model Answers", lines, CHECK_BG, BLUE_HEX, RGB_BLUE)

    doc.save(str(out_path))
    print(f"[✓] Built Word document: {out_path} ({out_path.stat().st_size / (1024*1024):.2f} MB)")


# =============================================================================
# PART B — REPORTLAB UNICODE PDF BUILDER (WITH REAL PAGE-NUMBERED TOC)
# =============================================================================

def _register_unicode_fonts() -> None:
    ttf_dir = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
    fonts = {
        "DJSerif": "DejaVuSerif.ttf",
        "DJSerif-Bold": "DejaVuSerif-Bold.ttf",
        "DJSerif-Italic": "DejaVuSerif-Italic.ttf",
        "DJSans": "DejaVuSans.ttf",
        "DJSans-Bold": "DejaVuSans-Bold.ttf",
        "DJSans-Oblique": "DejaVuSans-Oblique.ttf",
        "DJMono": "DejaVuSansMono.ttf",
        "DJMono-Bold": "DejaVuSansMono-Bold.ttf",
    }
    for name, fname in fonts.items():
        pdfmetrics.registerFont(TTFont(name, str(ttf_dir / fname)))
    from reportlab.pdfbase.pdfmetrics import registerFontFamily
    registerFontFamily("DJSerif", normal="DJSerif", bold="DJSerif-Bold", italic="DJSerif-Italic", boldItalic="DJSerif-Bold")
    registerFontFamily("DJSans", normal="DJSans", bold="DJSans-Bold", italic="DJSans-Oblique", boldItalic="DJSans-Bold")


class BookDocTemplate(BaseDocTemplate):
    def __init__(self, filename: str, **kw):
        super().__init__(filename, **kw)
        self.page_count_final = 0
        frame_cover = Frame(0.95 * inch, 0.9 * inch, letter[0] - 1.9 * inch, letter[1] - 1.8 * inch, id="cover_frame")
        frame_body = Frame(0.95 * inch, 0.9 * inch, letter[0] - 1.9 * inch, letter[1] - 1.8 * inch, id="body_frame")
        self.addPageTemplates([
            PageTemplate(id="Cover", frames=[frame_cover], onPage=self._draw_cover_bg),
            PageTemplate(id="Body", frames=[frame_body], onPage=self._draw_header_footer),
        ])

    def _draw_cover_bg(self, canvas, doc):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor("#1B4F72"))
        canvas.rect(0, letter[1] - 0.35 * inch, letter[0], 0.35 * inch, fill=1, stroke=0)
        canvas.rect(0, 0, letter[0], 0.25 * inch, fill=1, stroke=0)
        canvas.restoreState()

    def _draw_header_footer(self, canvas, doc):
        self.page_count_final = max(self.page_count_final, doc.page)
        canvas.saveState()
        # Top subtle header rule & label
        canvas.setStrokeColor(colors.HexColor("#D5D8DC"))
        canvas.setLineWidth(0.5)
        canvas.line(0.95 * inch, letter[1] - 0.72 * inch, letter[0] - 0.95 * inch, letter[1] - 0.72 * inch)
        canvas.setFont("DJSans", 7.8)
        canvas.setFillColor(colors.HexColor("#5D6D7E"))
        canvas.drawRightString(letter[0] - 0.95 * inch, letter[1] - 0.64 * inch, "CloakTrace-AI: From Scratch to Defense — Complete Learning Book")
        # Bottom footer page number
        canvas.line(0.95 * inch, 0.72 * inch, letter[0] - 0.95 * inch, 0.72 * inch)
        canvas.drawCentredString(letter[0] / 2.0, 0.52 * inch, f"Page {doc.page}")
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            sname = flowable.style.name
            text = flowable.getPlainText()
            if sname == "BookH1":
                key = f"ch_{hash(text) & 0xFFFFFF}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=0, closed=False)
                self.notify("TOCEntry", (0, text, self.page, key))
            elif sname == "BookH2":
                key = f"sec_{hash(text) & 0xFFFFFF}"
                self.canv.bookmarkPage(key)
                self.canv.addOutlineEntry(text, key, level=1, closed=False)
                self.notify("TOCEntry", (1, text, self.page, key))


def _rl_callout(label: str, title: str, lines: List[str], bg_hex: str, border_hex: str, title_hex: str, st_body: ParagraphStyle) -> Table:
    st_t = ParagraphStyle("CT", parent=st_body, fontName="DJSans-Bold", fontSize=9.8, leading=13, textColor=colors.HexColor(title_hex), spaceAfter=4)
    st_p = ParagraphStyle("CP", parent=st_body, fontName="DJSerif", fontSize=9.3, leading=13.5, spaceAfter=3)
    cell_flow = [Paragraph(xml_escape(_clean_callout_title(label, title)), st_t)]
    for ln in lines:
        cell_flow.append(Paragraph(xml_escape(ln), st_p))
    tbl = Table([[cell_flow]], colWidths=[6.55 * inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg_hex)),
        ("LINEBEFORE", (0, 0), (0, -1), 3.5, colors.HexColor(border_hex)),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor(border_hex)),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 11),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
    ]))
    return tbl


def _rl_table(headers: List[str], rows: List[List[str]]) -> Table:
    st_hdr = ParagraphStyle("TH", fontName="DJSans-Bold", fontSize=8.0, leading=10.5, textColor=colors.white)
    st_cell = ParagraphStyle("TD", fontName="DJSans", fontSize=7.8, leading=10.5, textColor=colors.HexColor("#222222"))

    data = [[Paragraph(xml_escape(h), st_hdr) for h in headers]]
    for r in rows:
        data.append([Paragraph(xml_escape(str(c)), st_cell) for c in r])

    ncols = len(headers)
    # Give smarter proportional widths for common table shapes
    total_w = 6.55 * inch
    if ncols == 3:
        col_widths = [total_w * 0.24, total_w * 0.26, total_w * 0.50]
    elif ncols == 4:
        col_widths = [total_w * 0.16, total_w * 0.27, total_w * 0.30, total_w * 0.27]
    elif ncols == 2:
        col_widths = [total_w * 0.42, total_w * 0.58]
    else:
        col_widths = [total_w / ncols] * ncols

    tbl = Table(data, colWidths=col_widths, repeatRows=1)
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(f"#{NAVY_HEX}")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 0), (-1, 0), 1.0, colors.HexColor(f"#{NAVY_HEX}")),
        ("LINEBELOW", (0, -1), (-1, -1), 1.0, colors.HexColor(f"#{NAVY_HEX}")),
        ("INNERGRID", (0, 1), (-1, -1), 0.35, colors.HexColor("#D5D8DC")),
    ]
    for idx in range(1, len(data)):
        if idx % 2 == 0:
            style_cmds.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor(f"#{ZEBRA_BG}")))
    tbl.setStyle(TableStyle(style_cmds))
    return tbl


def build_pdf(chapters: List[Dict[str, Any]], out_path: Path) -> int:
    _register_unicode_fonts()

    st_body = ParagraphStyle("BookBody", fontName="DJSerif", fontSize=10.2, leading=15.2, textColor=colors.HexColor("#222222"), spaceAfter=7, alignment=TA_LEFT)
    st_bullet = ParagraphStyle("BookBullet", parent=st_body, leftIndent=16, firstLineIndent=-10, spaceAfter=4.5, leading=14.6)
    st_part = ParagraphStyle("BookPart", fontName="DJSans-Bold", fontSize=10.0, leading=13, textColor=colors.HexColor(f"#{TEAL_HEX}"), spaceAfter=4)
    st_h1 = ParagraphStyle("BookH1", fontName="DJSans-Bold", fontSize=16.0, leading=20.5, textColor=colors.HexColor(f"#{NAVY_HEX}"), spaceBefore=4, spaceAfter=6, keepWithNext=True)
    st_sub = ParagraphStyle("BookSub", fontName="DJSerif-Italic", fontSize=10.0, leading=14.0, textColor=colors.HexColor("#555555"), spaceAfter=12)
    st_h2 = ParagraphStyle("BookH2", fontName="DJSans-Bold", fontSize=12.0, leading=16.0, textColor=colors.HexColor(f"#{BLUE_HEX}"), spaceBefore=12, spaceAfter=5, keepWithNext=True)
    st_h3 = ParagraphStyle("BookH3", fontName="DJSans-Bold", fontSize=10.4, leading=14.0, textColor=colors.HexColor(f"#{NAVY_HEX}"), spaceBefore=9, spaceAfter=4, keepWithNext=True)
    st_cap = ParagraphStyle("BookCap", fontName="DJSerif-Italic", fontSize=8.6, leading=12.0, textColor=colors.HexColor("#555555"), alignment=TA_CENTER, spaceBefore=3, spaceAfter=10)
    st_code = ParagraphStyle("BookCode", fontName="DJMono", fontSize=7.8, leading=11.0, textColor=colors.HexColor("#1B2631"), backColor=colors.HexColor(f"#{CODE_BG}"), leftIndent=8, rightIndent=8, spaceBefore=4, spaceAfter=8)

    story: List[Any] = []

    # ---- COVER PAGE ----
    story.append(Spacer(1, 1.0 * inch))
    story.append(Paragraph("COMPLETE STUDENT LEARNING & DEFENSE HANDBOOK", ParagraphStyle("CovTag", fontName="DJSans-Bold", fontSize=10.5, textColor=colors.HexColor(f"#{BLUE_HEX}"), alignment=TA_CENTER, spaceAfter=12)))
    story.append(Paragraph("CloakTrace-AI<br/>From Scratch to Defense", ParagraphStyle("CovTitle", fontName="DJSans-Bold", fontSize=26.0, leading=32.0, textColor=colors.HexColor(f"#{NAVY_HEX}"), alignment=TA_CENTER, spaceAfter=14)))
    story.append(Paragraph(
        "A Plain-English (with Turkish Equivalents) Guide to Browser-Side Phishing Forensics,<br/>"
        "Web Cloaking, Ed25519 Evidence Sealing, RDAP Domain Age,<br/>"
        "Pre-Registered Empirical Auditing, and Honest Academic Defense",
        ParagraphStyle("CovSub", fontName="DJSerif", fontSize=11.2, leading=16.5, textColor=colors.HexColor("#444444"), alignment=TA_CENTER, spaceAfter=28),
    ))
    story.append(_rl_callout(
        "SOURCES OF TRUTH",
        "100% Grounded in Frozen Repository Artifacts",
        [
            "Every statistic, p-value, Wilson 95% confidence interval, and code line in this book comes verbatim from the four frozen, independently audited review bundles (E3 v3.2, E2 v3.1, E3 v3.3-benign, E3 benign v2), REPRODUCTION.md, and paper/main.tex.",
            "Pinned Environment: Python 3.14.6 | scikit-learn==1.9.0 | numpy==2.4.6 | Chrome/159.0.8154.6.",
            "Honesty Guarantee: This book clearly distinguishes proven claims (first-visit capture, headless UA leak, RDAP trade-offs, held-out FP-rule reduction) from unproven/open weaknesses (shipped URL-layer phishing recall on 650 PhishTank URLs remains ~53-54%).",
        ],
        f"#{CHECK_BG}", f"#{NAVY_HEX}", f"#{NAVY_HEX}", st_body,
    ))
    story.append(NextPageTemplate("Body"))
    story.append(PageBreak())

    # ---- AUTOMATIC PAGE-NUMBERED TABLE OF CONTENTS ----
    story.append(Paragraph("Table of Contents", ParagraphStyle("TOCTitle", fontName="DJSans-Bold", fontSize=16.5, textColor=colors.HexColor(f"#{NAVY_HEX}"), spaceAfter=10)))
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(name="TOCLevel0", fontName="DJSans-Bold", fontSize=9.2, leftIndent=0, firstLineIndent=0, spaceBefore=5, leading=12.5, textColor=colors.HexColor(f"#{NAVY_HEX}")),
        ParagraphStyle(name="TOCLevel1", fontName="DJSans", fontSize=8.2, leftIndent=14, firstLineIndent=0, spaceBefore=1, leading=11.0, textColor=colors.HexColor("#333333")),
    ]
    story.append(toc)

    # ---- CHAPTERS ----
    for ch in chapters:
        story.append(PageBreak())
        if ch.get("part_banner"):
            story.append(Paragraph(xml_escape(ch["part_banner"]), st_part))
        story.append(Paragraph(xml_escape(f"Chapter {ch['chapter_num']}: {ch['title']}"), st_h1))
        if ch.get("subtitle"):
            story.append(Paragraph(xml_escape(ch["subtitle"]), st_sub))

        n_blks = len(ch["blocks"])
        for b_idx, blk in enumerate(ch["blocks"]):
            is_last = (b_idx == n_blks - 1)
            btype = blk["type"]
            if btype == "heading2":
                story.append(Paragraph(xml_escape(blk["text"]), st_h2))
            elif btype == "heading3":
                story.append(Paragraph(xml_escape(blk["text"]), st_h3))
            elif btype == "p":
                story.append(Paragraph(xml_escape(blk["text"]), st_body))
            elif btype == "bullets":
                for item in blk["items"]:
                    story.append(Paragraph(f"•&nbsp;&nbsp;{xml_escape(item)}", st_bullet))
                if not is_last:
                    story.append(Spacer(1, 3))
            elif btype == "table":
                story.append(Spacer(1, 3))
                story.append(_rl_table(blk["headers"], blk["rows"]))
                if not is_last:
                    story.append(Spacer(1, 8))
            elif btype == "figure":
                img_path = ROOT / blk["path"]
                if img_path.is_file():
                    with PILImage.open(img_path) as im:
                        iw, ih = im.size
                    w_pt = 6.3 * inch
                    h_pt = w_pt * (ih / iw)
                    if h_pt > 4.2 * inch:
                        h_pt = 4.2 * inch
                        w_pt = h_pt * (iw / ih)
                    story.append(KeepTogether([
                        Spacer(1, 4),
                        RLImage(str(img_path), width=w_pt, height=h_pt),
                        Paragraph(xml_escape(blk["caption"]), st_cap),
                    ]))
            elif btype == "code":
                story.append(Spacer(1, 3))
                story.append(_rl_callout("COMMAND / CODE", "", blk["text"].splitlines(), f"#{CODE_BG}", "#7F8C8D", f"#{NAVY_HEX}", st_body))
                if not is_last:
                    story.append(Spacer(1, 6))
            elif btype == "callout_key":
                lines = blk.get("items") or [blk["text"]]
                story.append(Spacer(1, 4))
                story.append(_rl_callout("KEY IDEA", blk["title"], lines, f"#{KEY_BG}", f"#{TEAL_HEX}", f"#{TEAL_HEX}", st_body))
                if not is_last:
                    story.append(Spacer(1, 6))
            elif btype == "callout_mistake":
                lines = blk.get("items") or [blk["text"]]
                story.append(Spacer(1, 4))
                story.append(_rl_callout("COMMON MISTAKE", blk["title"], lines, f"#{MISTAKE_BG}", f"#{RED_HEX}", f"#{RED_HEX}", st_body))
                if not is_last:
                    story.append(Spacer(1, 6))
            elif btype == "check_yourself":
                lines = []
                for q, a in blk["items"]:
                    lines.append(q)
                    lines.append(f"  {a}")
                story.append(Spacer(1, 4))
                story.append(_rl_callout("CHECK YOURSELF", "3 Quick Review Questions & Model Answers", lines, f"#{CHECK_BG}", f"#{BLUE_HEX}", f"#{BLUE_HEX}", st_body))
                if not is_last:
                    story.append(Spacer(1, 6))

    doc = BookDocTemplate(str(out_path), pagesize=letter, title="CloakTrace-AI: From Scratch to Defense", author="CloakTrace-AI Research")
    doc.multiBuild(story)
    print(f"[✓] Built PDF document:  {out_path} ({out_path.stat().st_size / (1024*1024):.2f} MB, {doc.page_count_final} pages)")
    return doc.page_count_final


if __name__ == "__main__":
    all_chapters = load_all_chapters()
    build_docx(all_chapters, BOOK_DIR / "CloakTrace_AI_Learning_Book.docx")
    build_pdf(all_chapters, BOOK_DIR / "CloakTrace_AI_Learning_Book.pdf")
