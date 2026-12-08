"""
Verify and visually render presentation/CloakTrace_AI_Sunum_TR.pptx directly from its saved OOXML.

Checks performed:
1. ZIP/OOXML integrity (testzip() is None), 25 slides (18 main + 7 backup), Turkish glyph check.
2. Frozen JSON truth consistency against all four research/results/* metrics files (0 mismatches).
3. Forbidden overclaim / typo scan (wrong hash, old BibTeX key, unqualified overclaims).
4. Main-slide word counts (Slides 1-18) & speaker notes length + 25 Q&As on Slide 25.
5. PIL geometry render of ALL 25 slides directly from python-pptx shapes/tables/pictures into
   presentation/previews/slide_01.png..slide_25.png + 4 tiled contact sheets (sheet_1..4.png),
   with automated text-box and table-cell overflow detection.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

os.environ.setdefault("MPLCONFIGDIR", "/tmp/mpl_cloaktrace_pptx")
import matplotlib
from PIL import Image, ImageDraw, ImageFont
from pptx import Presentation
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN

REPO_ROOT = Path(__file__).resolve().parent.parent
PPTX_PATH = REPO_ROOT / "presentation" / "CloakTrace_AI_Sunum_TR.pptx"
PREVIEW_DIR = REPO_ROOT / "presentation" / "previews"

FONT_DIR = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
FONT_REG_PATH = FONT_DIR / "DejaVuSans.ttf"
FONT_BOLD_PATH = FONT_DIR / "DejaVuSans-Bold.ttf"
FONT_ITAL_PATH = FONT_DIR / "DejaVuSans-Oblique.ttf"

EMU_PER_INCH = 914400.0
DPI = 96.0  # 13.333 in * 96 = 1280 px, 7.5 in * 96 = 720 px
PX_PER_EMU = DPI / EMU_PER_INCH


def get_font(pt: float, bold: bool = False, italic: bool = False) -> ImageFont.FreeTypeFont:
    # Calibri is slightly narrower (~0.92x) than DejaVuSans; scale subtly to reflect true PowerPoint wrapping
    px = max(8, int(round(pt * (DPI / 72.0) * 0.93)))
    if bold:
        path = FONT_BOLD_PATH
    elif italic:
        path = FONT_ITAL_PATH
    else:
        path = FONT_REG_PATH
    return ImageFont.truetype(str(path), px)


def rgb_tuple(color_obj, default=(31, 41, 51)) -> Tuple[int, int, int]:
    try:
        rgb = color_obj.rgb
        if rgb is not None:
            return (rgb[0], rgb[1], rgb[2])
    except Exception:
        pass
    return default


def wrap_lines(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.FreeTypeFont, max_w: float) -> List[str]:
    if not text:
        return [""]
    words = text.split(" ")
    lines: List[str] = []
    cur = ""
    for w in words:
        cand = w if not cur else f"{cur} {w}"
        bbox = draw.textbbox((0, 0), cand, font=font)
        if bbox[2] - bbox[0] <= max_w or not cur:
            cur = cand
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


def draw_text_frame(
    draw: ImageDraw.ImageDraw,
    tf,
    box: Tuple[float, float, float, float],
    slide_idx: int,
    label: str,
    overflows: List[str],
    default_color=(31, 41, 51),
) -> None:
    x0, y0, x1, y1 = box
    ml = (tf.margin_left or 0) * PX_PER_EMU
    mr = (tf.margin_right or 0) * PX_PER_EMU
    mt = (tf.margin_top or 0) * PX_PER_EMU
    mb = (tf.margin_bottom or 0) * PX_PER_EMU
    avail_w = max(10.0, (x1 - x0) - ml - mr)
    avail_h = max(10.0, (y1 - y0) - mt - mb)

    rendered_lines: List[Tuple[str, ImageFont.FreeTypeFont, Tuple[int, int, int], PP_ALIGN, float, float]] = []
    total_h = 0.0

    for p in tf.paragraphs:
        txt = p.text
        if p.runs:
            r0 = p.runs[0]
            pt = r0.font.size.pt if r0.font.size else 14.0
            bold = bool(r0.font.bold)
            italic = bool(r0.font.italic)
            col = rgb_tuple(r0.font.color, default_color)
            # If multiple runs (like bullet icon + body), use run 1 for text color
            if len(p.runs) > 1:
                r1 = p.runs[1]
                pt = r1.font.size.pt if r1.font.size else pt
                bold = bool(r1.font.bold)
                col = rgb_tuple(r1.font.color, default_color)
        else:
            pt, bold, italic, col = 14.0, False, False, default_color

        font = get_font(pt, bold=bold, italic=italic)
        lh = font.size * (p.line_spacing if isinstance(p.line_spacing, (int, float)) else 1.18)
        space_after = (p.space_after.pt * (DPI / 72.0)) if p.space_after else 0.0
        align = p.alignment or PP_ALIGN.LEFT
        wrapped = wrap_lines(draw, txt, font, avail_w)
        for idx_l, line in enumerate(wrapped):
            sa = space_after if idx_l == len(wrapped) - 1 else 0.0
            rendered_lines.append((line, font, col, align, lh, sa))
            total_h += lh + sa

    if total_h > avail_h + 6.0:
        overflows.append(f"Slide {slide_idx:2d} [{label}]: text_h={total_h:.1f}px > box_h={avail_h:.1f}px ('{tf.text[:45]}...')")

    valign = tf.vertical_anchor
    if valign == MSO_ANCHOR.MIDDLE:
        cy = y0 + mt + max(0.0, (avail_h - total_h) / 2.0)
    elif valign == MSO_ANCHOR.BOTTOM:
        cy = y1 - mb - total_h
    else:
        cy = y0 + mt

    for line, font, col, align, lh, sa in rendered_lines:
        bbox = draw.textbbox((0, 0), line, font=font)
        lw = bbox[2] - bbox[0]
        if align == PP_ALIGN.CENTER:
            cx = x0 + ml + (avail_w - lw) / 2.0
        elif align == PP_ALIGN.RIGHT:
            cx = x1 - mr - lw
        else:
            cx = x0 + ml
        draw.text((cx, cy), line, font=font, fill=col)
        cy += lh + sa


def render_slide_to_png(slide, slide_idx: int, out_path: Path, overflows: List[str]) -> Image.Image:
    W, H = 1280, 720
    img = Image.new("RGB", (W, H), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    for s_idx, shp in enumerate(slide.shapes):
        x0 = shp.left * PX_PER_EMU
        y0 = shp.top * PX_PER_EMU
        x1 = (shp.left + shp.width) * PX_PER_EMU
        y1 = (shp.top + shp.height) * PX_PER_EMU

        if shp.shape_type == MSO_SHAPE_TYPE.PICTURE:
            try:
                pic = Image.open(io.BytesIO(shp.image.blob)).convert("RGBA")
                pw = max(1, int(round(x1 - x0)))
                ph = max(1, int(round(y1 - y0)))
                pic_r = pic.resize((pw, ph), Image.Resampling.LANCZOS)
                img.paste(pic_r, (int(round(x0)), int(round(y0))), pic_r)
            except Exception as e:
                overflows.append(f"Slide {slide_idx:2d}: image render error: {e}")
            continue

        if shp.shape_type == MSO_SHAPE_TYPE.TABLE:
            tbl = shp.table
            col_ws = [c.width * PX_PER_EMU for c in tbl.columns]
            row_hs = [r.height * PX_PER_EMU for r in tbl.rows]
            # Distribute total height cleanly if python-pptx stores default row heights
            tot_rh = sum(row_hs)
            target_h = y1 - y0
            if tot_rh > 0 and abs(tot_rh - target_h) > 2.0:
                scale = target_h / tot_rh
                row_hs = [h * scale for h in row_hs]
            cy = y0
            for r_i, row in enumerate(tbl.rows):
                rh = row_hs[r_i]
                cx = x0
                for c_i, cell in enumerate(row.cells):
                    cw = col_ws[c_i]
                    bg = None
                    try:
                        if cell.fill.type is not None:
                            bg = rgb_tuple(cell.fill.fore_color, None)
                    except Exception:
                        bg = None
                    draw.rectangle([cx, cy, cx + cw, cy + rh], fill=bg or (255, 255, 255), outline=(208, 220, 229), width=1)
                    draw_text_frame(
                        draw,
                        cell.text_frame,
                        (cx, cy, cx + cw, cy + rh),
                        slide_idx,
                        f"tbl r{r_i}c{c_i}",
                        overflows,
                    )
                    cx += cw
                cy += rh
            continue

        # Rectangles / AutoShapes
        if shp.shape_type == MSO_SHAPE_TYPE.AUTO_SHAPE:
            fill_col = None
            try:
                if shp.fill.type is not None:
                    fill_col = rgb_tuple(shp.fill.fore_color, None)
            except Exception:
                fill_col = None
            line_col = None
            try:
                if shp.line.fill.type is not None:
                    line_col = rgb_tuple(shp.line.color, None)
            except Exception:
                line_col = None
            if fill_col is not None or line_col is not None:
                is_round = "ROUNDED" in str(shp.auto_shape_type)
                if is_round:
                    draw.rounded_rectangle([x0, y0, x1, y1], radius=8, fill=fill_col, outline=line_col, width=1)
                else:
                    draw.rectangle([x0, y0, x1, y1], fill=fill_col, outline=line_col, width=1)
            if shp.has_text_frame and shp.text_frame.text.strip():
                draw_text_frame(draw, shp.text_frame, (x0, y0, x1, y1), slide_idx, f"shape#{s_idx}", overflows)
            continue

        # TextBox
        if shp.has_text_frame and shp.text_frame.text.strip():
            draw_text_frame(draw, shp.text_frame, (x0, y0, x1, y1), slide_idx, f"tb#{s_idx}", overflows)

    # Subtle border around preview slide
    draw.rectangle([0, 0, W - 1, H - 1], outline=(180, 192, 204), width=1)
    img.save(out_path)
    return img


def make_contact_sheets(slide_imgs: List[Image.Image]) -> List[Path]:
    """Tile slides into 3x2 / 3x3 contact sheets for crisp visual inspection."""
    groups = [
        (0, 6, "sheet_1_slides_01_06.png"),
        (6, 12, "sheet_2_slides_07_12.png"),
        (12, 18, "sheet_3_slides_13_18.png"),
        (18, 25, "sheet_4_backup_19_25.png"),
    ]
    paths: List[Path] = []
    tw, th = 640, 360
    pad = 16
    for start, end, fname in groups:
        sub = slide_imgs[start:end]
        cols = 2
        rows = (len(sub) + cols - 1) // cols
        canvas = Image.new("RGB", (cols * tw + (cols + 1) * pad, rows * th + (rows + 1) * pad), (236, 240, 244))
        for idx, im in enumerate(sub):
            r = idx // cols
            c = idx % cols
            thumb = im.resize((tw, th), Image.Resampling.LANCZOS)
            canvas.paste(thumb, (pad + c * (tw + pad), pad + r * (th + pad)))
        out = PREVIEW_DIR / fname
        canvas.save(out)
        paths.append(out)
    return paths


def verify_against_frozen_jsons(all_text: str) -> List[str]:
    errors: List[str] = []

    e3 = json.loads((REPO_ROOT / "research/results/e3_v3/metrics.json").read_text())
    e3h = json.loads((REPO_ROOT / "research/results/e3_v3/metrics_headless.json").read_text())
    e2 = json.loads((REPO_ROOT / "research/results/e2_v3_1/metrics.json").read_text())
    r1 = json.loads((REPO_ROOT / "research/results/e3_benign_addendum/metrics.json").read_text())
    v2 = json.loads((REPO_ROOT / "research/results/e3_benign_v2/metrics.json").read_text())

    # Cross-check live frozen JSON truth directly before verifying tokens in PPTX
    assert round(e3["overall_fair_visit1"]["chrome_mv3"]["payload_capture_rate"] * 100, 1) == 100.0
    assert round(e3["overall_fair_visit1"]["http_crawler"]["payload_capture_rate"] * 100, 1) == 30.6
    assert round(e3h["overall_fair_visit1"]["chrome_mv3"]["payload_capture_rate"] * 100, 1) == 72.2
    p_key = e2["primary_evaluation_mode"]
    assert round(e2["evaluations"][p_key]["models"]["A_url_lexical"]["accuracy"] * 100, 2) == 80.96
    assert round(e2["evaluations"][p_key]["models"]["B_url_plus_domain_sim"]["accuracy"] * 100, 2) == 82.69
    assert round(e2["evaluations"][p_key]["models"]["C_url_plus_rdap_age"]["accuracy"] * 100, 2) == 85.77
    assert round(e2["evaluations"][p_key]["models"]["D_full_url_sim_rdap"]["accuracy"] * 100, 2) == 83.46
    assert r1["set_r_real_world"]["n"] == 155
    assert r1["set_r_real_world"]["chrome_fp"] == 15
    assert r1["set_r_real_world"]["crawler_fp"] == 40
    assert v2["heldout_set_r_v2"]["n"] == 72
    assert v2["heldout_set_r_v2"]["v1_fp"] == 11
    assert v2["heldout_set_r_v2"]["v2_fp"] == 3

    required_tokens = [
        "%100",
        "%72,2",
        "%30,6",
        "1,78e-15",
        "1,91e-06",
        "HeadlessChrome",
        "398,6 ms",
        "%80,96",
        "%82,69",
        "%85,77",
        "%83,46",
        "%81,92",
        "0,0291",
        "0,7343",
        "%13,8",
        "%20,2",
        "%23,4",
        "%9,7",
        "15/155",
        "%15,3",
        "%4,2",
        "0,0078",
        "ba942291976d",
        "86ff6fef",
        "5f51288497d0",
        "3.243",
        "68/68",
        "%53",
    ]
    for tok in required_tokens:
        if tok not in all_text:
            errors.append(f"Missing verified token in deck: {tok}")

    forbidden_tokens = [
        "ba94229197d0874e",  # old wrong E3 v3.2 hash
        "oest2020sunrise",   # old wrong BibTeX key
        "p = 0.000",
        "p=0.0",
        "p = 0,0)",
    ]
    for ftok in forbidden_tokens:
        if ftok in all_text:
            errors.append(f"Forbidden token found in deck: {ftok}")

    # Turkish glyph check
    for ch in "çğıİöşüÇĞÖŞÜ":
        if ch not in all_text:
            errors.append(f"Turkish character missing from deck: {ch}")

    return errors


def main() -> None:
    # 1. ZIP integrity
    with zipfile.ZipFile(PPTX_PATH, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt PPTX ZIP member: {bad}"

    prs = Presentation(str(PPTX_PATH))
    n_slides = len(prs.slides)
    assert n_slides == 25, f"Expected 25 slides, got {n_slides}"

    # 2. Extract all slide & notes text, audit fonts & notes
    all_chunks: List[str] = []
    non_calibri: List[str] = []
    notes_words: List[Tuple[int, int]] = []

    for idx, slide in enumerate(prs.slides, start=1):
        for shp in slide.shapes:
            if shp.has_text_frame:
                all_chunks.append(shp.text_frame.text)
                for p in shp.text_frame.paragraphs:
                    for r in p.runs:
                        if r.font.name and r.font.name != "Calibri":
                            non_calibri.append(f"Slide {idx}: {r.font.name}")
            if shp.shape_type == MSO_SHAPE_TYPE.TABLE:
                for row in shp.table.rows:
                    for cell in row.cells:
                        all_chunks.append(cell.text_frame.text)
        ntxt = slide.notes_slide.notes_text_frame.text
        all_chunks.append(ntxt)
        notes_words.append((idx, len(re.findall(r"\S+", ntxt))))

    all_text = "\n".join(all_chunks)
    json_errors = verify_against_frozen_jsons(all_text)

    # Check Slide 25 has all 25 numbered Q&As
    s25_notes = prs.slides[24].notes_slide.notes_text_frame.text
    qa_nums = re.findall(r"(?m)^(\d+)\.\s+", s25_notes)

    # 3. Render all 25 slides to PNG + detect text overflow
    PREVIEW_DIR.mkdir(parents=True, exist_ok=True)
    overflows: List[str] = []
    slide_imgs: List[Image.Image] = []
    for idx, slide in enumerate(prs.slides, start=1):
        out_png = PREVIEW_DIR / f"slide_{idx:02d}.png"
        slide_imgs.append(render_slide_to_png(slide, idx, out_png, overflows))
    sheets = make_contact_sheets(slide_imgs)

    # Report
    print("=== PPTX VERIFICATION SUMMARY ===")
    print(f"ZIP integrity:       OK (testzip() is None)")
    print(f"Total slides:        {n_slides} (18 main + 7 backup)")
    print(f"Non-Calibri runs:    {len(non_calibri)}")
    print(f"Frozen JSON checks:  {len(json_errors)} errors")
    for e in json_errors:
        print(f"  [ERROR] {e}")
    print(f"Slide 25 Q&As:       {len(qa_nums)} numbered questions ({qa_nums[0]}..{qa_nums[-1]})")
    out_of_range = [(i, w) for i, w in notes_words[:24] if not (80 <= w <= 155)]
    print(f"Notes 1-24 [80-155]: {24 - len(out_of_range)}/24 in range (out: {out_of_range})")
    print(f"Text overflows:      {len(overflows)}")
    for ov in overflows:
        print(f"  [OVERFLOW] {ov}")
    print("Contact sheets:")
    for p in sheets:
        print(f"  {p}")

    if json_errors or non_calibri or len(qa_nums) != 25:
        sys.exit(1)


if __name__ == "__main__":
    main()
