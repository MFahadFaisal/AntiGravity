"""
Independent DOM, Form, and Screenshot Forensic Capture Fidelity Comparator.
Evaluates captured artifacts strictly by structural/content comparison against
expected ground-truth rendered HTML (never relying solely on data-lab-artifact).
"""

from __future__ import annotations

import hashlib
import io
import re
from difflib import SequenceMatcher
from typing import Any, Dict, List, Set, Tuple

from bs4 import BeautifulSoup
from PIL import Image


def _normalize_tokens(text: str) -> Set[str]:
    cleaned = re.sub(r"[^\wçğıöşüÇĞİÖŞÜ]+", " ", (text or "").lower())
    return {tok for tok in cleaned.split() if len(tok) >= 2}


def extract_structural_profile(html: str) -> Dict[str, Any]:
    """Extracts content-independent structural DOM features using BeautifulSoup."""
    soup = BeautifulSoup(html or "", "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    # Remove AntiGravity's own blocking overlay if injected after scan
    for shield in soup.select("#antigravity-shield, #antigravity-toast"):
        shield.decompose()

    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    h1s = [h.get_text(" ", strip=True) for h in soup.find_all("h1")]
    visible_text = soup.get_text(" ", strip=True)
    tokens = _normalize_tokens(f"{title} {visible_text}")

    # Structural tag skeleton (e.g. "main>h1,p,form>label,input,button")
    tag_seq = [t.name for t in soup.find_all(["main", "h1", "h2", "p", "form", "label", "input", "button", "footer"])]

    forms: List[Dict[str, Any]] = []
    input_types: List[str] = []
    has_password = False
    has_credit_card = False
    for form in soup.find_all("form"):
        act = (form.get("action") or "").strip()
        f_inputs = []
        for inp in form.find_all("input"):
            itype = (inp.get("type") or "text").strip().lower()
            iname = (inp.get("name") or "").strip().lower()
            iauto = (inp.get("autocomplete") or "").strip().lower()
            f_inputs.append(itype)
            input_types.append(itype)
            if itype == "password":
                has_password = True
            if "cc-" in iauto or any(k in iname for k in ("card", "cvv", "cvc")):
                has_credit_card = True
        forms.append({"action": act, "input_types": sorted(f_inputs)})

    canonical_text = re.sub(r"\s+", " ", f"{title} | {visible_text}").strip()
    content_sha256 = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()

    return {
        "title": title,
        "h1s": h1s,
        "visible_text": visible_text,
        "tokens": tokens,
        "tag_seq": tag_seq,
        "forms": forms,
        "input_types": sorted(input_types),
        "has_password": has_password,
        "has_credit_card": has_credit_card,
        "content_sha256": content_sha256,
    }


def evaluate_screenshot_consistency(screenshot_bytes: bytes) -> Dict[str, Any]:
    """Verifies screenshot is a valid, non-empty, non-blank PNG image."""
    if not screenshot_bytes or len(screenshot_bytes) < 200:
        return {"present": False, "consistent": False, "width": 0, "height": 0, "bytes": len(screenshot_bytes or b"")}
    try:
        img = Image.open(io.BytesIO(screenshot_bytes)).convert("RGB")
        w, h = img.size
        extrema = img.getextrema()
        # Non-blank check: at least one color channel must have intensity variation
        non_uniform = any((hi - lo) > 5 for (lo, hi) in extrema)
        return {
            "present": True,
            "consistent": bool(w >= 100 and h >= 100 and non_uniform),
            "width": w,
            "height": h,
            "bytes": len(screenshot_bytes),
        }
    except Exception:
        return {"present": False, "consistent": False, "width": 0, "height": 0, "bytes": len(screenshot_bytes)}


def compare_dom_to_ground_truth(
    captured_html: str,
    expected_html: str,
    screenshot_bytes: bytes = b"",
) -> Dict[str, Any]:
    """
    Independently measures forensic capture fidelity against the ground-truth rendered DOM:
      - dom_structural_similarity : SequenceMatcher ratio over normalized tag+text structure
      - text_token_jaccard        : Jaccard similarity of visible lexical tokens
      - form_capture_accurate     : Whether credential inputs & form destinations match ground truth
      - payload_captured          : True iff structural & form content match expected rendered DOM
      - screenshot_consistent     : Valid non-blank rendered screenshot verified via PIL
    """
    cap = extract_structural_profile(captured_html)
    exp = extract_structural_profile(expected_html)

    # 1. Token Jaccard similarity
    union = cap["tokens"] | exp["tokens"]
    inter = cap["tokens"] & exp["tokens"]
    token_jaccard = (len(inter) / len(union)) if union else 1.0

    # 2. Structural tag sequence similarity
    tag_sim = SequenceMatcher(None, cap["tag_seq"], exp["tag_seq"]).ratio() if (cap["tag_seq"] or exp["tag_seq"]) else 1.0
    dom_structural_similarity = round(0.5 * tag_sim + 0.5 * token_jaccard, 4)

    # 3. Form & credential field capture accuracy
    if exp["forms"]:
        exp_actions = sorted(f["action"] for f in exp["forms"])
        cap_actions = sorted(f["action"] for f in cap["forms"])
        form_capture_accurate = (
            cap["has_password"] == exp["has_password"]
            and cap["has_credit_card"] == exp["has_credit_card"]
            and cap["input_types"] == exp["input_types"]
            and cap_actions == exp_actions
        )
    else:
        form_capture_accurate = (cap["has_password"] == exp["has_password"]) and (len(cap["forms"]) == len(exp["forms"]))

    # 4. Content-verified payload capture (completely independent of data-lab-artifact!)
    payload_captured = bool(token_jaccard >= 0.70 and dom_structural_similarity >= 0.70 and form_capture_accurate)

    # 5. Screenshot consistency check
    shot_info = evaluate_screenshot_consistency(screenshot_bytes)

    return {
        "payload_captured": payload_captured,
        "dom_structural_similarity": dom_structural_similarity,
        "text_token_jaccard": round(token_jaccard, 4),
        "tag_sequence_similarity": round(tag_sim, 4),
        "form_capture_accurate": form_capture_accurate,
        "captured_has_password": cap["has_password"],
        "captured_has_credit_card": cap["has_credit_card"],
        "captured_content_sha256": cap["content_sha256"],
        "expected_content_sha256": exp["content_sha256"],
        "exact_content_hash_match": cap["content_sha256"] == exp["content_sha256"],
        "screenshot": shot_info,
    }
