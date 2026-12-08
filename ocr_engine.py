"""
Free local English OCR engine (RapidOCR · PaddleOCR PP-OCRv5 English ONNX)
- Runs 100% locally (nothing is uploaded, free, Apache 2.0)
- Extracts English text + bounding boxes from images (PNG/JPG/WebP) and scanned PDFs
- Uses the character offsets of detected PII spans to black out only those words on the image
"""

from __future__ import annotations

import base64
import io
import threading
import unicodedata
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image, ImageDraw


class LocalOCRHolder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._package_available: Optional[bool] = None
        self._loaded: bool = False
        self._loading: bool = False
        self._last_error: Optional[str] = None
        self._engine = None

    def check_package(self) -> bool:
        if self._package_available is None:
            try:
                import importlib.util
                self._package_available = importlib.util.find_spec("rapidocr") is not None
            except Exception:
                self._package_available = False
        return bool(self._package_available)

    def status(self) -> Dict[str, Any]:
        return {
            "engine_name": "RapidOCR (English ONNX)",
            "package_installed": self.check_package(),
            "loaded": self._loaded,
            "loading": self._loading,
            "error": self._last_error,
        }

    def ensure_loaded(self) -> bool:
        if self._loaded and self._engine is not None:
            return True
        if not self.check_package():
            self._last_error = "The rapidocr package is not installed."
            return False
        with self._lock:
            if self._loaded and self._engine is not None:
                return True
            self._loading = True
            self._last_error = None
            try:
                from rapidocr import LangRec, ModelType, OCRVersion, RapidOCR  # type: ignore

                self._engine = RapidOCR(
                    params={
                        "Rec.ocr_version": OCRVersion.PPOCRV5,
                        "Rec.model_type": ModelType.MOBILE,
                        "Rec.lang_type": LangRec.EN,
                    }
                )
                self._loaded = True
                return True
            except Exception as exc:
                self._last_error = str(exc)
                return False
            finally:
                self._loading = False

    def run_on_pil(self, img: Image.Image) -> List[Dict[str, Any]]:
        if not self.ensure_loaded() or self._engine is None:
            return []
        rgb = img.convert("RGB")
        arr = np.array(rgb)
        res = self._engine(arr)
        if not res or not getattr(res, "txts", None):
            return []

        boxes = res.boxes
        txts = res.txts
        scores = res.scores if getattr(res, "scores", None) is not None else [1.0] * len(txts)

        raw_items: List[Dict[str, Any]] = []
        for box, txt, score in zip(boxes, txts, scores):
            text = str(txt or "").strip()
            if not text:
                continue
            pts = np.array(box, dtype=float)
            x0 = float(np.min(pts[:, 0]))
            y0 = float(np.min(pts[:, 1]))
            x1 = float(np.max(pts[:, 0]))
            y1 = float(np.max(pts[:, 1]))
            raw_items.append(
                {
                    "text": text,
                    "bbox": [x0, y0, x1, y1],
                    "cy": (y0 + y1) / 2.0,
                    "h": max(8.0, y1 - y0),
                    "score": round(float(score), 4),
                }
            )

        # Natural reading order (top -> bottom, left -> right within a row)
        raw_items.sort(key=lambda it: (it["cy"], it["bbox"][0]))
        ordered: List[Dict[str, Any]] = []
        row_buf: List[Dict[str, Any]] = []
        for item in raw_items:
            if not row_buf:
                row_buf.append(item)
                continue
            avg_cy = sum(r["cy"] for r in row_buf) / len(row_buf)
            avg_h = sum(r["h"] for r in row_buf) / len(row_buf)
            if abs(item["cy"] - avg_cy) <= avg_h * 0.55:
                row_buf.append(item)
            else:
                row_buf.sort(key=lambda r: r["bbox"][0])
                ordered.extend(row_buf)
                row_buf = [item]
        if row_buf:
            row_buf.sort(key=lambda r: r["bbox"][0])
            ordered.extend(row_buf)

        return ordered


LOCAL_OCR = LocalOCRHolder()


def _char_visual_weight(ch: str) -> float:
    if ch.isspace():
        return 0.3
    ea = unicodedata.east_asian_width(ch)
    if ea in ("W", "F"):
        return 1.0
    # Latin proportional fonts: narrow glyphs vs. wide glyphs vs. average
    if ch in "il.,:;'|!1()[]fjtI":
        return 0.32
    if ch in "mwMW@%":
        return 0.85
    if ch.isupper() or ch.isdigit():
        return 0.62
    return 0.52


def _sub_bbox_for_slice(
    bbox: List[float],
    line_text: str,
    rel_start: int,
    rel_end: int,
) -> List[float]:
    """
    Estimate the sub-box for [rel_start:rel_end] inside one OCR line using per-character widths.
    e.g. 'Name: Robert Miller' -> returns only the box around 'Robert Miller'.
    """
    x0, y0, x1, y1 = bbox
    if not line_text or rel_start <= 0 and rel_end >= len(line_text):
        return [x0, y0, x1, y1]

    weights = [_char_visual_weight(ch) for ch in line_text]
    total = sum(weights) or 1.0
    s_idx = max(0, min(len(line_text), rel_start))
    e_idx = max(s_idx, min(len(line_text), rel_end))

    prefix = sum(weights[:s_idx])
    upto_end = sum(weights[:e_idx])
    width = x1 - x0
    return [
        x0 + width * (prefix / total),
        y0,
        x0 + width * (upto_end / total),
        y1,
    ]


def ocr_image_bytes(image_bytes: bytes) -> Dict[str, Any]:
    """
    Read image bytes with local RapidOCR and return the text plus offset-to-box mapping.
    """
    img = Image.open(io.BytesIO(image_bytes))
    width, height = img.size
    items = LOCAL_OCR.run_on_pil(img)

    lines: List[Dict[str, Any]] = []
    parts: List[str] = []
    cursor = 0
    for idx, item in enumerate(items):
        if idx > 0:
            parts.append("\n")
            cursor += 1
        t = item["text"]
        start = cursor
        end = cursor + len(t)
        parts.append(t)
        cursor = end
        lines.append(
            {
                "text": t,
                "start": start,
                "end": end,
                "bbox": item["bbox"],
                "score": item["score"],
            }
        )

    return {
        "text": "".join(parts),
        "lines": lines,
        "width": width,
        "height": height,
        "engine": "rapidocr_en",
    }


def compute_entity_boxes_on_lines(
    ocr_lines: List[Dict[str, Any]],
    entities: List[Dict[str, Any]],
) -> List[List[float]]:
    """
    Intersect active PII spans ([start, end]) with OCR line offsets to get the boxes to black out.
    """
    boxes: List[List[float]] = []
    for ent in entities:
        if not ent.get("active", True):
            continue
        es = int(ent.get("start", 0))
        ee = int(ent.get("end", 0))
        if ee <= es:
            continue
        for line in ocr_lines:
            ls = int(line["start"])
            le = int(line["end"])
            ov_s = max(es, ls)
            ov_e = min(ee, le)
            if ov_e > ov_s:
                boxes.append(
                    _sub_bbox_for_slice(
                        line["bbox"],
                        line["text"],
                        ov_s - ls,
                        ov_e - ls,
                    )
                )
    return boxes


def redact_image_bytes(
    image_bytes: bytes,
    ocr_lines: List[Dict[str, Any]],
    entities: List[Dict[str, Any]],
    output_ext: str = ".png",
    manual_boxes: Optional[List[Dict[str, Any]]] = None,
) -> bytes:
    """
    Burn permanent navy redaction boxes into the image (auto-detected OCR words + boxes drawn by hand).
    """
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    draw = ImageDraw.Draw(img)
    boxes = compute_entity_boxes_on_lines(ocr_lines, entities)
    fill_color = (18, 33, 68)  # Schift Navy (#122144)

    w, h = img.size
    for x0, y0, x1, y1 in boxes:
        pad_x = max(2.0, (y1 - y0) * 0.08)
        pad_y = max(2.0, (y1 - y0) * 0.08)
        rx0 = max(0, int(round(x0 - pad_x)))
        ry0 = max(0, int(round(y0 - pad_y)))
        rx1 = min(w, int(round(x1 + pad_x)))
        ry1 = min(h, int(round(y1 + pad_y)))
        draw.rectangle([rx0, ry0, rx1, ry1], fill=fill_color)

    # Boxes drawn by hand on the image (normalised 0.0-1.0 coordinates)
    for mb in manual_boxes or []:
        try:
            nx0 = max(0.0, min(1.0, float(mb["x0"])))
            ny0 = max(0.0, min(1.0, float(mb["y0"])))
            nx1 = max(0.0, min(1.0, float(mb["x1"])))
            ny1 = max(0.0, min(1.0, float(mb["y1"])))
        except (KeyError, TypeError, ValueError):
            continue
        if nx1 > nx0 and ny1 > ny0:
            draw.rectangle(
                [int(round(nx0 * w)), int(round(ny0 * h)), int(round(nx1 * w)), int(round(ny1 * h))],
                fill=fill_color,
            )

    out = io.BytesIO()
    ext = output_ext.lower()
    if ext in (".jpg", ".jpeg"):
        img.save(out, format="JPEG", quality=93)
    elif ext == ".webp":
        img.save(out, format="WEBP", quality=92)
    else:
        img.save(out, format="PNG")
    return out.getvalue()


def make_image_preview_pair(
    original_bytes: bytes,
    redacted_bytes: bytes,
) -> Dict[str, Any]:
    def to_png_b64(raw: bytes) -> str:
        im = Image.open(io.BytesIO(raw)).convert("RGB")
        # Cap preview width at 1200px
        if im.width > 1200:
            ratio = 1200 / im.width
            im = im.resize((1200, max(1, int(im.height * ratio))), Image.LANCZOS)
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")

    return {
        "page": 1,
        "original_png": to_png_b64(original_bytes),
        "redacted_png": to_png_b64(redacted_bytes),
    }
