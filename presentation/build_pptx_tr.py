"""
Build the professional Turkish academic PowerPoint presentation:
    presentation/CloakTrace_AI_Sunum_TR.pptx
and companion printable Q&A sheet:
    presentation/Soru_Cevap_Hazirligi_25_Soru_TR.md

Design principles:
- 16:9 widescreen (13.333 x 7.5 in)
- Clean academic theme, ONE primary accent color (#1B4F72 Navy), pure white canvas
- Calibri font throughout (native Turkish glyph support: ç ğ ı İ ö ş ü)
- Big readable fonts, generous padding, exact aspect-ratio preservation on all charts
- 18 main slides (<= 35 words each) + 7 backup slides = 25 slides total
- Turkish speaker notes on every slide; all 25 professor Q&As on Slide 25 notes
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Tuple

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.oxml.xmlchemy import OxmlElement
from pptx.util import Inches, Pt

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "presentation"))
import slides_data_tr as sd  # noqa: E402

OUT_PPTX = REPO_ROOT / "presentation" / "CloakTrace_AI_Sunum_TR.pptx"
OUT_QA_MD = REPO_ROOT / "presentation" / "Soru_Cevap_Hazirligi_25_Soru_TR.md"

# Single primary accent color + neutral academic palette
NAVY = RGBColor(0x1B, 0x4F, 0x72)       # Primary accent
NAVY_DARK = RGBColor(0x12, 0x35, 0x4D)  # Deep title band
NAVY_TINT = RGBColor(0xEE, 0xF4, 0xF8)  # Subtle takeaway / accent tint
CARD_BG = RGBColor(0xF6, 0xF8, 0xFA)    # Light card fill
CARD_BORDER = RGBColor(0xD0, 0xDC, 0xE5)
TEXT_DARK = RGBColor(0x1F, 0x29, 0x33)  # Main body text
TEXT_MUTED = RGBColor(0x52, 0x60, 0x6D) # Captions / footers
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
ROW_ALT = RGBColor(0xF3, 0xF6, 0xF9)

FONT_FAMILY = "Calibri"
SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.5)


def set_cell_border(cell, color_hex: str = "D0DCE5", width_pt: float = 0.5) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    w_emu = str(int(width_pt * 12700))
    for edge in ("lnL", "lnR", "lnT", "lnB"):
        existing = tcPr.find(qn(f"a:{edge}"))
        if existing is not None:
            tcPr.remove(existing)
        ln = OxmlElement(f"a:{edge}")
        ln.set("w", w_emu)
        ln.set("cap", "flat")
        ln.set("cmpd", "sng")
        ln.set("algn", "ctr")
        solidFill = OxmlElement("a:solidFill")
        srgbClr = OxmlElement("a:srgbClr")
        srgbClr.set("val", color_hex)
        solidFill.append(srgbClr)
        ln.append(solidFill)
        tcPr.append(ln)


def set_cell_margins(cell, lr_in: float = 0.08, tb_in: float = 0.05) -> None:
    cell.margin_left = Inches(lr_in)
    cell.margin_right = Inches(lr_in)
    cell.margin_top = Inches(tb_in)
    cell.margin_bottom = Inches(tb_in)


def style_run(run, size_pt: float, color: RGBColor = TEXT_DARK, bold: bool = False, italic: bool = False) -> None:
    run.font.name = FONT_FAMILY
    run.font.size = Pt(size_pt)
    run.font.color.rgb = color
    run.font.bold = bold
    run.font.italic = italic


def add_rect(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    fill: RGBColor | None = None,
    border: RGBColor | None = None,
    border_pt: float = 1.0,
    rounded: bool = False,
):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shp = slide.shapes.add_shape(shape_type, Inches(left), Inches(top), Inches(width), Inches(height))
    if rounded and len(shp.adjustments) > 0:
        shp.adjustments[0] = 0.06
    if fill is not None:
        shp.fill.solid()
        shp.fill.fore_color.rgb = fill
    else:
        shp.fill.background()
    if border is not None:
        shp.line.color.rgb = border
        shp.line.width = Pt(border_pt)
    else:
        shp.line.fill.background()
    return shp


def add_textbox(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    text: str,
    size_pt: float,
    color: RGBColor = TEXT_DARK,
    bold: bool = False,
    italic: bool = False,
    align=PP_ALIGN.LEFT,
    valign=MSO_ANCHOR.TOP,
    line_spacing: float = 1.15,
):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = valign
    tf.margin_left = Inches(0.06)
    tf.margin_right = Inches(0.06)
    tf.margin_top = Inches(0.04)
    tf.margin_bottom = Inches(0.04)
    lines = text.split("\n")
    for idx, line in enumerate(lines):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        r = p.add_run()
        r.text = line
        style_run(r, size_pt, color=color, bold=bold, italic=italic)
    return tb


def add_chrome(slide, s: dict) -> float:
    """Add consistent academic header, optional backup badge, takeaway banner, and footer.
    Returns y-coordinate (inches) where main body content should begin."""
    # Top navy accent strip
    add_rect(slide, 0.0, 0.0, 13.333, 0.08, fill=NAVY)

    badge = s.get("badge")
    title_left = 0.65
    title_w = 12.0
    if badge:
        # Subtle backup pill on top-right
        pill = add_rect(slide, 11.15, 0.24, 1.55, 0.36, fill=NAVY, rounded=True)
        tf = pill.text_frame
        tf.word_wrap = False
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = badge
        style_run(r, 11.0, color=WHITE, bold=True)
        title_w = 10.35

    title_text = s["title"]
    title_sz = 26.0 if len(title_text) <= 44 else (23.0 if len(title_text) <= 58 else 20.5)
    add_textbox(
        slide,
        title_left,
        0.22,
        title_w,
        0.58,
        title_text,
        size_pt=title_sz,
        color=NAVY,
        bold=True,
        valign=MSO_ANCHOR.MIDDLE,
    )

    # Subtle divider line below header
    add_rect(slide, 0.65, 0.84, 12.03, 0.018, fill=CARD_BORDER)

    body_top = 1.00
    takeaway = s.get("takeaway")
    if takeaway:
        add_rect(slide, 0.65, 0.96, 12.03, 0.56, fill=NAVY_TINT, rounded=False)
        add_rect(slide, 0.65, 0.96, 0.08, 0.56, fill=NAVY, rounded=False)
        tk_sz = 15.5 if len(takeaway) <= 88 else 14.0
        add_textbox(
            slide,
            0.84,
            0.98,
            11.75,
            0.52,
            takeaway,
            size_pt=tk_sz,
            color=TEXT_DARK,
            bold=True,
            valign=MSO_ANCHOR.MIDDLE,
        )
        body_top = 1.66

    # Clean bottom footer
    add_rect(slide, 0.65, 7.04, 12.03, 0.014, fill=CARD_BORDER)
    add_textbox(
        slide,
        0.65,
        7.08,
        7.5,
        0.32,
        "CloakTrace-AI  ·  İlk Ziyarette Adli Kanıt Yakalama ve Ön Kayıtlı Denetim",
        size_pt=10.5,
        color=TEXT_MUTED,
        valign=MSO_ANCHOR.MIDDLE,
    )
    num = s["num"]
    page_str = f"{num} / 18" if num <= 18 else f"Yedek {num - 18} / 7  (Slayt {num})"
    add_textbox(
        slide,
        9.4,
        7.08,
        3.28,
        0.32,
        page_str,
        size_pt=10.5,
        color=TEXT_MUTED,
        bold=True,
        align=PP_ALIGN.RIGHT,
        valign=MSO_ANCHOR.MIDDLE,
    )
    return body_top


def place_image_contain(slide, img_path: Path, box_l: float, box_t: float, box_w: float, box_h: float) -> None:
    with Image.open(img_path) as im:
        w_px, h_px = im.size
    aspect = w_px / float(h_px)
    box_aspect = box_w / float(box_h)
    if aspect >= box_aspect:
        draw_w = box_w
        draw_h = box_w / aspect
    else:
        draw_h = box_h
        draw_w = box_h * aspect
    draw_l = box_l + (box_w - draw_w) / 2.0
    draw_t = box_t + (box_h - draw_h) / 2.0
    slide.shapes.add_picture(str(img_path), Inches(draw_l), Inches(draw_t), width=Inches(draw_w), height=Inches(draw_h))


def render_title(slide, s: dict) -> None:
    # Elegant left navy architectural bar + crisp academic white canvas
    add_rect(slide, 0.0, 0.0, 0.55, 7.5, fill=NAVY)
    add_rect(slide, 0.55, 0.0, 0.08, 7.5, fill=NAVY_TINT)

    # Academic label
    add_textbox(
        slide,
        1.25,
        1.15,
        10.5,
        0.45,
        "ÜNİVERSİTE AKADEMİK SAVUNMA SUNUMU",
        size_pt=13.5,
        color=NAVY,
        bold=True,
    )

    # Main Title
    add_textbox(
        slide,
        1.25,
        1.65,
        10.8,
        1.10,
        s["title"],
        size_pt=50.0,
        color=NAVY_DARK,
        bold=True,
    )

    # Accent rule
    add_rect(slide, 1.25, 2.82, 2.2, 0.07, fill=NAVY)

    # Subtitle
    add_textbox(
        slide,
        1.25,
        3.08,
        10.8,
        1.25,
        s["subtitle"],
        size_pt=24.0,
        color=TEXT_DARK,
        bold=False,
        line_spacing=1.25,
    )

    # Metadata placeholder card
    add_rect(slide, 1.25, 4.90, 10.8, 1.55, fill=CARD_BG, border=CARD_BORDER, border_pt=1.0, rounded=True)
    meta_text = "\n".join(s["meta"])
    add_textbox(
        slide,
        1.55,
        5.08,
        10.2,
        1.20,
        meta_text,
        size_pt=16.5,
        color=TEXT_DARK,
        valign=MSO_ANCHOR.MIDDLE,
        line_spacing=1.45,
    )


def render_closing(slide, s: dict) -> None:
    add_rect(slide, 0.0, 0.0, 13.333, 7.5, fill=NAVY_DARK)
    add_rect(slide, 0.0, 0.0, 13.333, 0.14, fill=NAVY_TINT)
    add_rect(slide, 0.0, 7.36, 13.333, 0.14, fill=NAVY_TINT)

    add_textbox(
        slide,
        1.1,
        1.75,
        11.1,
        1.1,
        s["title"],
        size_pt=46.0,
        color=WHITE,
        bold=True,
        align=PP_ALIGN.CENTER,
        valign=MSO_ANCHOR.MIDDLE,
    )
    add_rect(slide, 5.55, 3.00, 2.2, 0.06, fill=NAVY_TINT)
    add_textbox(
        slide,
        1.1,
        3.28,
        11.1,
        0.75,
        s["subtitle"],
        size_pt=21.0,
        color=NAVY_TINT,
        align=PP_ALIGN.CENTER,
        valign=MSO_ANCHOR.MIDDLE,
    )

    # Summary badge strip
    add_rect(slide, 1.55, 4.55, 10.2, 1.45, fill=NAVY, border=NAVY_TINT, border_pt=0.75, rounded=True)
    add_textbox(
        slide,
        1.8,
        4.72,
        9.7,
        1.12,
        "\n".join(s["meta"]),
        size_pt=16.0,
        color=WHITE,
        align=PP_ALIGN.CENTER,
        valign=MSO_ANCHOR.MIDDLE,
        line_spacing=1.45,
    )


def render_figure_slide(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    bullets = s.get("bullets", [])
    img_path = REPO_ROOT / s["image"]

    if bullets:
        img_h = 4.45
        place_image_contain(slide, img_path, 0.65, top + 0.02, 12.03, img_h)
        # Clean bottom caption band
        cap_top = top + img_h + 0.16
        add_rect(slide, 0.65, cap_top, 12.03, 0.60, fill=CARD_BG, border=CARD_BORDER, border_pt=0.8, rounded=True)
        bullet_str = "   ·   ".join(f"▪  {b}" for b in bullets)
        add_textbox(
            slide,
            0.85,
            cap_top + 0.04,
            11.63,
            0.52,
            bullet_str,
            size_pt=14.5,
            color=TEXT_DARK,
            bold=False,
            align=PP_ALIGN.CENTER,
            valign=MSO_ANCHOR.MIDDLE,
        )
    else:
        place_image_contain(slide, img_path, 0.65, top + 0.05, 12.03, 5.15)


def render_cards_3(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    cards = s["cards"]
    gap = 0.36
    card_w = (12.03 - 2 * gap) / 3.0
    card_h = 4.40
    card_top = top + 0.35

    for idx, (head, body) in enumerate(cards):
        left = 0.65 + idx * (card_w + gap)
        add_rect(slide, left, card_top, card_w, card_h, fill=CARD_BG, border=CARD_BORDER, border_pt=1.0, rounded=True)
        # Top navy header block inside card
        add_rect(slide, left, card_top, card_w, 0.92, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            left + 0.16,
            card_top + 0.08,
            card_w - 0.32,
            0.76,
            head,
            size_pt=19.5,
            color=WHITE,
            bold=True,
            align=PP_ALIGN.CENTER,
            valign=MSO_ANCHOR.MIDDLE,
        )
        add_textbox(
            slide,
            left + 0.28,
            card_top + 1.05,
            card_w - 0.56,
            3.15,
            body,
            size_pt=21.0,
            color=TEXT_DARK,
            align=PP_ALIGN.LEFT,
            valign=MSO_ANCHOR.MIDDLE,
            line_spacing=1.35,
        )


def render_numbered_rows(slide, s: dict, key: str = "items") -> None:
    top = add_chrome(slide, s)
    items: List[Tuple[str, str]] = s[key]
    n = len(items)
    avail_h = 5.05
    gap = 0.22 if n == 4 else 0.34
    row_h = (avail_h - (n - 1) * gap) / n
    start_top = top + 0.14
    badge_w = 2.75 if key == "rows" else 2.95

    for idx, (label, desc) in enumerate(items):
        y = start_top + idx * (row_h + gap)
        add_rect(slide, 0.65, y, 12.03, row_h, fill=CARD_BG, border=CARD_BORDER, border_pt=0.9, rounded=True)
        add_rect(slide, 0.65, y, badge_w, row_h, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            0.78,
            y + 0.06,
            badge_w - 0.26,
            row_h - 0.12,
            label,
            size_pt=18.0,
            color=WHITE,
            bold=True,
            align=PP_ALIGN.CENTER,
            valign=MSO_ANCHOR.MIDDLE,
        )
        add_textbox(
            slide,
            0.65 + badge_w + 0.32,
            y + 0.08,
            12.03 - badge_w - 0.54,
            row_h - 0.16,
            desc,
            size_pt=19.0 if n == 4 else 20.5,
            color=TEXT_DARK,
            valign=MSO_ANCHOR.MIDDLE,
            line_spacing=1.25,
        )


def render_two_col_highlight(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    is_backup = s["num"] > 18
    gap = 0.45
    col_w = (12.03 - gap) / 2.0
    col_h = 4.65
    col_top = top + 0.22

    cols = [
        (s["left_title"], s["left_bullets"]),
        (s["right_title"], s["right_bullets"]),
    ]
    for idx, (ctitle, bullets) in enumerate(cols):
        left = 0.65 + idx * (col_w + gap)
        add_rect(slide, left, col_top, col_w, col_h, fill=CARD_BG, border=CARD_BORDER, border_pt=1.0, rounded=True)
        add_rect(slide, left, col_top, col_w, 0.80, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            left + 0.22,
            col_top + 0.08,
            col_w - 0.44,
            0.64,
            ctitle,
            size_pt=18.5 if not is_backup else 16.5,
            color=WHITE,
            bold=True,
            valign=MSO_ANCHOR.MIDDLE,
        )
        tb = slide.shapes.add_textbox(
            Inches(left + 0.28),
            Inches(col_top + 1.05),
            Inches(col_w - 0.56),
            Inches(col_h - 1.25),
        )
        tf = tb.text_frame
        tf.word_wrap = True
        for b_idx, b in enumerate(bullets):
            p = tf.paragraphs[0] if b_idx == 0 else tf.add_paragraph()
            p.space_after = Pt(14 if not is_backup else 12)
            p.line_spacing = 1.25
            r1 = p.add_run()
            r1.text = "▪  "
            style_run(r1, 18.5 if not is_backup else 15.0, color=NAVY, bold=True)
            r2 = p.add_run()
            r2.text = b
            style_run(r2, 18.5 if not is_backup else 15.0, color=TEXT_DARK, bold=False)


def render_cards_4_grid(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    cards = s["cards"]
    gap_x = 0.40
    gap_y = 0.34
    card_w = (12.03 - gap_x) / 2.0
    card_h = (4.80 - gap_y) / 2.0
    start_top = top + 0.20

    for idx, (head, body) in enumerate(cards):
        col = idx % 2
        row = idx // 2
        left = 0.65 + col * (card_w + gap_x)
        y = start_top + row * (card_h + gap_y)
        add_rect(slide, left, y, card_w, card_h, fill=CARD_BG, border=CARD_BORDER, border_pt=1.0, rounded=True)
        add_rect(slide, left, y, 0.14, card_h, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            left + 0.34,
            y + 0.24,
            card_w - 0.54,
            0.54,
            head,
            size_pt=20.0,
            color=NAVY,
            bold=True,
            valign=MSO_ANCHOR.MIDDLE,
        )
        add_textbox(
            slide,
            left + 0.34,
            y + 0.88,
            card_w - 0.54,
            card_h - 1.06,
            body,
            size_pt=19.0,
            color=TEXT_DARK,
            valign=MSO_ANCHOR.TOP,
            line_spacing=1.25,
        )


def render_bullets_clean(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    bullets = s["bullets"]
    n = len(bullets)
    avail_h = 4.90
    gap = 0.24
    row_h = (avail_h - (n - 1) * gap) / n
    start_top = top + 0.18

    for idx, b in enumerate(bullets):
        y = start_top + idx * (row_h + gap)
        add_rect(slide, 0.65, y, 12.03, row_h, fill=CARD_BG, border=CARD_BORDER, border_pt=0.9, rounded=True)
        add_rect(slide, 0.65, y, 0.14, row_h, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            1.02,
            y + 0.08,
            11.45,
            row_h - 0.16,
            b,
            size_pt=20.5,
            color=TEXT_DARK,
            bold=False,
            valign=MSO_ANCHOR.MIDDLE,
            line_spacing=1.2,
        )


def render_table_slide(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    headers = s["headers"]
    rows = s["rows"]
    n_rows = len(rows) + 1
    n_cols = len(headers)

    tbl_top = top + 0.08
    tbl_h = min(5.70, 0.56 + len(rows) * (0.50 if len(rows) >= 9 else 0.78))
    tbl_shape = slide.shapes.add_table(n_rows, n_cols, Inches(0.65), Inches(tbl_top), Inches(12.03), Inches(tbl_h))
    table = tbl_shape.table

    # Custom column widths tuned per backup slide
    num = s["num"]
    if num == 19:  # 3 cols glossary
        widths = [2.65, 3.05, 6.33]
        hdr_sz, body_sz = 12.5, 11.2
    elif num == 20:  # 6 cols E2 table
        widths = [2.45, 2.05, 2.05, 1.95, 1.15, 2.38]
        hdr_sz, body_sz = 11.5, 11.2
    elif num == 22:  # 4 cols repro table
        widths = [1.85, 1.75, 2.55, 5.88]
        hdr_sz, body_sz = 12.5, 11.5
    elif num == 23:  # 3 cols journey table
        widths = [3.15, 4.30, 4.58]
        hdr_sz, body_sz = 12.5, 11.5
    else:
        widths = [12.03 / n_cols] * n_cols
        hdr_sz, body_sz = 12.0, 11.0

    for c_idx, w in enumerate(widths):
        table.columns[c_idx].width = Inches(w)

    # Header row
    for c_idx, h_text in enumerate(headers):
        cell = table.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        set_cell_margins(cell, lr_in=0.09, tb_in=0.05)
        set_cell_border(cell, "1B4F72", 0.6)
        tf = cell.text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT
        r = p.add_run()
        r.text = h_text
        style_run(r, hdr_sz, color=WHITE, bold=True)

    # Body rows
    for r_idx, row_vals in enumerate(rows):
        bg = WHITE if r_idx % 2 == 0 else ROW_ALT
        for c_idx, val in enumerate(row_vals):
            cell = table.cell(r_idx + 1, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            set_cell_margins(cell, lr_in=0.09, tb_in=0.04)
            set_cell_border(cell, "D0DCE5", 0.5)
            tf = cell.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            p.alignment = PP_ALIGN.LEFT
            p.line_spacing = 1.12
            r = p.add_run()
            r.text = val
            style_run(r, body_sz, color=NAVY_DARK if c_idx == 0 else TEXT_DARK, bold=(c_idx == 0))


def render_paper_figs(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    imgs = s["images"]  # 3 tuples (rel_path, caption)

    # Top row: 2 figures side-by-side
    box_w = 5.85
    box_h = 2.48
    cap_h = 0.34
    for idx in range(2):
        rel, cap = imgs[idx]
        left = 0.65 + idx * (box_w + 0.33)
        add_rect(slide, left, top + 0.02, box_w, box_h + cap_h + 0.08, fill=CARD_BG, border=CARD_BORDER, border_pt=0.8, rounded=True)
        place_image_contain(slide, REPO_ROOT / rel, left + 0.08, top + 0.08, box_w - 0.16, box_h - 0.04)
        add_textbox(
            slide,
            left + 0.10,
            top + box_h + 0.08,
            box_w - 0.20,
            cap_h,
            cap,
            size_pt=11.0,
            color=NAVY,
            bold=True,
            align=PP_ALIGN.CENTER,
            valign=MSO_ANCHOR.MIDDLE,
        )

    # Bottom row: centered wide Figure 4
    rel, cap = imgs[2]
    bot_top = top + box_h + cap_h + 0.22
    bot_w = 10.6
    bot_left = (13.333 - bot_w) / 2.0
    bot_h = 2.46
    add_rect(slide, bot_left, bot_top, bot_w, bot_h + cap_h + 0.08, fill=CARD_BG, border=CARD_BORDER, border_pt=0.8, rounded=True)
    place_image_contain(slide, REPO_ROOT / rel, bot_left + 0.10, bot_top + 0.06, bot_w - 0.20, bot_h - 0.04)
    add_textbox(
        slide,
        bot_left + 0.12,
        bot_top + bot_h + 0.06,
        bot_w - 0.24,
        cap_h,
        cap,
        size_pt=11.0,
        color=NAVY,
        bold=True,
        align=PP_ALIGN.CENTER,
        valign=MSO_ANCHOR.MIDDLE,
    )


def render_qa_summary(slide, s: dict) -> None:
    top = add_chrome(slide, s)
    bullets = s["bullets"]
    n = len(bullets)
    row_h = 0.68
    gap = 0.12
    start_top = top + 0.08

    for idx, b in enumerate(bullets):
        y = start_top + idx * (row_h + gap)
        add_rect(slide, 0.65, y, 12.03, row_h, fill=CARD_BG, border=CARD_BORDER, border_pt=0.8, rounded=True)
        add_rect(slide, 0.65, y, 0.12, row_h, fill=NAVY, rounded=False)
        add_textbox(
            slide,
            0.94,
            y + 0.04,
            11.58,
            row_h - 0.08,
            b,
            size_pt=14.0,
            color=TEXT_DARK,
            valign=MSO_ANCHOR.MIDDLE,
            line_spacing=1.12,
        )

    # Prominent callout box pointing to full 25 Q&As in Speaker Notes
    callout_y = start_top + n * (row_h + gap) + 0.16
    add_rect(slide, 0.65, callout_y, 12.03, 0.66, fill=NAVY, rounded=True)
    add_textbox(
        slide,
        0.85,
        callout_y + 0.05,
        11.63,
        0.56,
        "25 sorunun tamamı ve dürüst Türkçe yanıtları bu slaydın Konuşmacı Notları (Speaker Notes) bölümündedir.",
        size_pt=14.0,
        color=WHITE,
        bold=True,
        align=PP_ALIGN.CENTER,
        valign=MSO_ANCHOR.MIDDLE,
    )


def build_deck() -> None:
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H
    blank_layout = prs.slide_layouts[6]

    slides = sd.get_slides_tr()
    for s in slides:
        slide = prs.slides.add_slide(blank_layout)
        kind = s["kind"]
        if kind == "title":
            render_title(slide, s)
        elif kind == "closing":
            render_closing(slide, s)
        elif kind == "figure_slide":
            render_figure_slide(slide, s)
        elif kind == "cards_3":
            render_cards_3(slide, s)
        elif kind == "numbered_4":
            render_numbered_rows(slide, s, key="items")
        elif kind == "numbered_3":
            render_numbered_rows(slide, s, key="items")
        elif kind == "tech_rows":
            render_numbered_rows(slide, s, key="rows")
        elif kind == "two_col_highlight":
            render_two_col_highlight(slide, s)
        elif kind == "cards_4_grid":
            render_cards_4_grid(slide, s)
        elif kind == "bullets_clean":
            render_bullets_clean(slide, s)
        elif kind == "table_slide":
            render_table_slide(slide, s)
        elif kind == "paper_figs":
            render_paper_figs(slide, s)
        elif kind == "qa_summary":
            render_qa_summary(slide, s)
        else:
            raise ValueError(f"Unknown slide kind: {kind}")

        # Attach Turkish speaker notes
        notes_slide = slide.notes_slide
        notes_tf = notes_slide.notes_text_frame
        notes_tf.text = s["notes"]

    OUT_PPTX.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT_PPTX))
    print(f"Saved PowerPoint: {OUT_PPTX} ({OUT_PPTX.stat().st_size / 1024:.1f} KB, {len(slides)} slides)")

    # Export companion printable 25-Q&A markdown sheet
    md_lines = [
        "# CloakTrace-AI — Soru-Cevap Hazırlığı (25 Olası Öğretim Üyesi Sorusu)\n",
        "> Bu 25 soru ve kısa dürüst Türkçe yanıt, `CloakTrace_AI_Sunum_TR.pptx` dosyasının **25. slaydının (Yedek 7/7) Konuşmacı Notları** bölümüne birebir gömülüdür.\n",
        "---\n",
    ]
    for block in sd.QA_25_TURKISH.split("\n\n")[1:]:
        lines = block.strip().splitlines()
        if len(lines) >= 2:
            md_lines.append(f"### {lines[0]}\n\n{' '.join(lines[1:])}\n")
    OUT_QA_MD.write_text("\n".join(md_lines), encoding="utf-8")
    print(f"Saved Q&A sheet:  {OUT_QA_MD}")


if __name__ == "__main__":
    build_deck()
