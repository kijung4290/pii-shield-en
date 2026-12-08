"""
Multi-format PII extraction and masked-file writer
Supported formats:
- Text: .txt, .md, .json
- Tables / rosters: .csv, .xlsx (column headers such as "Name", "Address", "Account" boost detection)
- Documents: .docx, .hwpx, .pdf (text PDF + scanned PDF with automatic local English OCR + permanent redaction)
- Images: .png, .jpg, .jpeg, .webp (free local RapidOCR English + coordinate-based black-box redaction)
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple, Union
import xml.etree.ElementTree as ET

from ocr_engine import (
    LOCAL_OCR,
    compute_entity_boxes_on_lines,
    make_image_preview_pair,
    ocr_image_bytes,
    redact_image_bytes,
)
from pii_engine import (
    CATEGORY_META,
    DEFAULT_ENABLED_CATEGORIES,
    analyze_and_mask,
    format_replacement,
)

# Checked in order: more specific headers first ("Client Phone" -> phone, "Client ID" -> ID)
HEADER_CATEGORY_HINTS: List[Tuple[str, Tuple[str, ...]]] = [
    ("private_person", ("accountholder", "holdername", "payee")),
    ("ssn", ("ssn", "socialsecurity", "itin", "socialinsurance", "nationalinsurance", "nino")),
    ("birth_date", ("dob", "dateofbirth", "birthdate", "birthday")),
    ("private_email", ("email", "e-mail")),
    ("card_number", ("cardnumber", "creditcard", "debitcard", "cardno")),
    ("account_number", ("accountnumber", "account", "acct", "iban", "routing", "sortcode")),
    ("id_number", ("passport", "license", "licence", "mrn", "medicalrecord", "memberid", "caseid", "caseno",
                   "clientid", "patientid", "medicaid", "medicare", "policy", "studentid", "employeeid")),
    ("private_phone", ("phone", "mobile", "cell", "telephone", "contactnumber")),
    ("private_address", ("address", "street", "residence")),
    ("private_person", ("name", "client", "patient", "applicant", "guardian", "parent", "caregiver",
                        "emergencycontact", "contactperson", "beneficiary", "recipient", "spouse",
                        "resident", "tenant", "surname")),
]
# Headers that contain a hint word but are not personal ("Bank Name", "File Name", "Program")
HEADER_EXCLUDE = ("bank", "company", "organization", "organisation", "agency", "program", "file",
                  "user", "product", "school", "employer", "provider", "facility")

SUPPORTED_TEXT_EXTS = {".txt", ".md", ".json", ".csv"}
SUPPORTED_DOC_EXTS = {".xlsx", ".docx", ".hwpx", ".pdf"}
SUPPORTED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}
ALL_SUPPORTED_EXTS = SUPPORTED_TEXT_EXTS | SUPPORTED_DOC_EXTS | SUPPORTED_IMAGE_EXTS


def detect_header_category(header_text: str) -> Optional[str]:
    h = re.sub(r"[\s_]+", "", (header_text or "").strip().lower())
    if not h or any(x in h for x in HEADER_EXCLUDE):
        return None
    for cat, keywords in HEADER_CATEGORY_HINTS:
        for kw in keywords:
            if kw in h:
                return cat
    return None


def decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _apply_exact_replacements(text: str, replacements: Dict[str, str]) -> str:
    if not text or not replacements:
        return text
    out = text
    for orig in sorted(replacements.keys(), key=len, reverse=True):
        if orig and orig in out:
            out = out.replace(orig, replacements[orig])
    return out


def _collect_table_column_terms(headers: List[str], rows: List[List[str]], enabled: set[str]) -> Dict[str, str]:
    col_cats = [detect_header_category(h) for h in headers]
    value_cats: Dict[str, str] = {}
    skip_vals = {"", "-", "—", "none", "n/a", "na", "unknown", "null", "tbd", "not provided"}
    for row in rows:
        for ci, cell in enumerate(row):
            if ci >= len(col_cats):
                continue
            cat = col_cats[ci]
            if not cat or cat not in enabled:
                continue
            val = (cell or "").strip()
            if not val or val.lower() in skip_vals:
                continue
            if cat == "private_person" and not (2 <= len(val) <= 60):
                continue
            if len(val) >= 2:
                value_cats[val] = cat
    return value_cats


def _analyze_with_table_hints(
    preview_text: str,
    table_hints: Dict[str, str],
    engine: str,
    mode: str,
    style: str,
    enabled_categories: Optional[List[str]],
    custom_terms: Optional[List[str]],
    allow_terms: Optional[List[str]],
    disabled_span_ids: Optional[List[Union[int, str]]],
    manual_spans: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    merged_custom = list(custom_terms or [])
    for val in table_hints.keys():
        if val not in merged_custom:
            merged_custom.append(val)

    enabled = list(enabled_categories or DEFAULT_ENABLED_CATEGORIES)
    if table_hints and "custom" not in enabled:
        enabled_for_call = enabled + ["custom"]
    else:
        enabled_for_call = enabled

    result = analyze_and_mask(
        preview_text,
        engine=engine,
        mode=mode,
        style=style,
        enabled_categories=enabled_for_call,
        custom_terms=merged_custom,
        allow_terms=allow_terms,
        disabled_span_ids=disabled_span_ids,
        manual_spans=manual_spans,
    )

    if not table_hints:
        return result

    cat_counters: Dict[str, int] = {}
    val_to_rep: Dict[Tuple[str, str], str] = {}
    mapping: List[Dict[str, str]] = []
    seen_map: set[Tuple[str, str]] = set()
    by_cat: Dict[str, int] = {}

    for ent in result["entities"]:
        if ent.get("source") == "manual":
            continue
        if ent["category"] == "custom" and ent["text"] in table_hints:
            new_cat = table_hints[ent["text"]]
            meta = CATEGORY_META.get(new_cat, {"label": new_cat, "color": "custom"})
            ent["category"] = new_cat
            ent["label"] = meta["label"]
            ent["color"] = meta["color"]
            ent["source"] = "column_hint"
        key = (ent["category"], ent["text"])
        if key not in val_to_rep:
            cat_counters[ent["category"]] = cat_counters.get(ent["category"], 0) + 1
            val_to_rep[key] = format_replacement(ent["text"], ent["category"], style, cat_counters[ent["category"]])
        ent["replacement"] = val_to_rep[key]

    out_parts: List[str] = []
    cursor = 0
    for ent in result["entities"]:
        if ent["active"]:
            by_cat[ent["category"]] = by_cat.get(ent["category"], 0) + 1
            out_parts.append(preview_text[cursor : ent["start"]])
            out_parts.append(ent["replacement"])
            cursor = ent["end"]
            pair = (ent["replacement"], ent["text"])
            if pair not in seen_map:
                seen_map.add(pair)
                mapping.append(
                    {
                        "token": ent["replacement"],
                        "original": ent["text"],
                        "category": ent["category"],
                        "label": ent["label"],
                    }
                )
    out_parts.append(preview_text[cursor:])
    result["masked_text"] = "".join(out_parts)
    result["mapping"] = mapping
    result["summary"]["by_category"] = by_cat
    return result


def extract_document_preview(filename: str, raw_bytes: bytes) -> Dict[str, Any]:
    """
    Extract text, metadata, table column hints and the OCR coordinate cache from an upload.
    """
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALL_SUPPORTED_EXTS:
        raise ValueError(f"Unsupported file type: {ext}")

    meta: Dict[str, Any] = {
        "filename": filename,
        "ext": ext,
        "size_bytes": len(raw_bytes),
        "pages": 1,
        "can_export_native": True,
        "is_image": ext in SUPPORTED_IMAGE_EXTS,
        "local_ocr_used": False,
        "pdf_previews": [],
    }
    table_hints: Dict[str, str] = {}
    ocr_cache: Dict[str, Any] = {}

    if ext in (".txt", ".md"):
        return {"text": decode_bytes(raw_bytes), "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".json":
        text = decode_bytes(raw_bytes)
        try:
            parsed = json.loads(text)
            text = json.dumps(parsed, ensure_ascii=False, indent=2)
        except Exception:
            pass
        return {"text": text, "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".csv":
        decoded = decode_bytes(raw_bytes)
        reader = list(csv.reader(io.StringIO(decoded)))
        if reader:
            headers = reader[0]
            rows = reader[1:]
            table_hints = _collect_table_column_terms(headers, rows, set(DEFAULT_ENABLED_CATEGORIES))
            meta["rows"] = len(rows)
            meta["columns"] = len(headers)
        return {"text": decoded, "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".xlsx":
        import openpyxl  # type: ignore

        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=False)
        lines: List[str] = []
        total_rows = 0
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            lines.append(f"[Sheet: {sheet_name}]")
            sheet_rows: List[List[str]] = []
            for row in ws.iter_rows(values_only=True):
                str_row = ["" if v is None else str(v) for v in row]
                if any(c.strip() for c in str_row):
                    sheet_rows.append(str_row)
                    lines.append(" | ".join(str_row))
            if sheet_rows:
                total_rows += max(0, len(sheet_rows) - 1)
                hints = _collect_table_column_terms(
                    sheet_rows[0], sheet_rows[1:], set(DEFAULT_ENABLED_CATEGORIES)
                )
                table_hints.update(hints)
            lines.append("")
        meta["sheets"] = len(wb.sheetnames)
        meta["rows"] = total_rows
        return {"text": "\n".join(lines).strip(), "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".docx":
        import docx  # type: ignore

        doc = docx.Document(io.BytesIO(raw_bytes))
        parts: List[str] = []
        for p in doc.paragraphs:
            if p.text.strip():
                parts.append(p.text)
        for tbl in doc.tables:
            tbl_rows: List[List[str]] = []
            for row in tbl.rows:
                cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                tbl_rows.append(cells)
                parts.append(" | ".join(cells))
            if len(tbl_rows) >= 2:
                table_hints.update(
                    _collect_table_column_terms(tbl_rows[0], tbl_rows[1:], set(DEFAULT_ENABLED_CATEGORIES))
                )
        return {"text": "\n".join(parts), "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".hwpx":
        texts: List[str] = []
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            section_names = sorted(
                n for n in zf.namelist() if n.startswith("Contents/section") and n.endswith(".xml")
            )
            for sname in section_names:
                xml_bytes = zf.read(sname)
                root = ET.fromstring(xml_bytes)
                for elem in root.iter():
                    tag_local = elem.tag.split("}")[-1]
                    if tag_local == "p":
                        p_chunks = []
                        for sub in elem.iter():
                            if sub.tag.split("}")[-1] == "t" and sub.text:
                                p_chunks.append(sub.text)
                        line = "".join(p_chunks).strip()
                        if line:
                            texts.append(line)
        return {"text": "\n".join(texts), "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext == ".pdf":
        import fitz  # type: ignore

        doc = fitz.open(stream=raw_bytes, filetype="pdf")
        meta["pages"] = len(doc)
        parts: List[str] = []
        cursor = 0
        pdf_ocr_pages: List[Dict[str, Any]] = []
        scanned_count = 0
        ocr_scale = 2.0

        for idx, page in enumerate(doc):
            if idx > 0:
                parts.append("\n\n")
                cursor += 2
            header = f"--- [Page {idx + 1}] ---\n"
            parts.append(header)
            cursor += len(header)

            native_text = page.get_text("text").strip()
            if len(native_text) >= 12 or not LOCAL_OCR.check_package():
                parts.append(native_text)
                cursor += len(native_text)
            else:
                # Scanned (image-only) PDF page -> run local RapidOCR (English) automatically
                scanned_count += 1
                pix = page.get_pixmap(matrix=fitz.Matrix(ocr_scale, ocr_scale))
                ocr_res = ocr_image_bytes(pix.tobytes("png"))
                page_lines: List[Dict[str, Any]] = []
                for li in ocr_res["lines"]:
                    page_lines.append(
                        {
                            "text": li["text"],
                            "start": cursor + li["start"],
                            "end": cursor + li["end"],
                            "bbox": li["bbox"],
                            "score": li["score"],
                        }
                    )
                parts.append(ocr_res["text"])
                cursor += len(ocr_res["text"])
                pdf_ocr_pages.append(
                    {
                        "page_index": idx,
                        "scale": ocr_scale,
                        "lines": page_lines,
                    }
                )
        doc.close()

        meta["is_scanned_pdf"] = scanned_count > 0
        meta["local_ocr_used"] = scanned_count > 0
        meta["ocr_regions"] = _extract_pdf_normalized_regions(raw_bytes, pdf_ocr_pages)
        if pdf_ocr_pages:
            ocr_cache["pdf_ocr_pages"] = pdf_ocr_pages
        return {"text": "".join(parts), "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    if ext in SUPPORTED_IMAGE_EXTS:
        if LOCAL_OCR.check_package():
            ocr_res = ocr_image_bytes(raw_bytes)
            meta["local_ocr_used"] = True
            meta["ocr_engine"] = "RapidOCR (PP-OCRv5 English ONNX)"
            meta["image_size"] = [ocr_res["width"], ocr_res["height"]]
            w = float(ocr_res["width"] or 1)
            h = float(ocr_res["height"] or 1)
            meta["ocr_regions"] = [
                {
                    "page": 1,
                    "text": li["text"],
                    "x0": round(li["bbox"][0] / w, 4),
                    "y0": round(li["bbox"][1] / h, 4),
                    "x1": round(li["bbox"][2] / w, 4),
                    "y1": round(li["bbox"][3] / h, 4),
                }
                for li in ocr_res["lines"]
            ]
            ocr_cache["image_lines"] = ocr_res["lines"]
            return {"text": ocr_res["text"], "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}
        meta["local_ocr_used"] = False
        return {"text": "", "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}

    return {"text": "", "meta": meta, "table_hints": table_hints, "ocr_cache": ocr_cache}


def _extract_pdf_normalized_regions(
    raw_bytes: bytes,
    pdf_ocr_pages: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Extract each PDF page's text / OCR coordinates as 0.0-1.0 normalised regions so the UI can
    tell immediately which words fall inside a box the user drew by hand.
    """
    import fitz  # type: ignore

    regions: List[Dict[str, Any]] = []
    ocr_by_page = {p["page_index"]: p for p in (pdf_ocr_pages or [])}
    doc = fitz.open(stream=raw_bytes, filetype="pdf")
    for idx, page in enumerate(doc):
        pw = float(page.rect.width or 1.0)
        ph = float(page.rect.height or 1.0)
        ocr_page = ocr_by_page.get(idx)
        if ocr_page:
            scale = float(ocr_page.get("scale", 2.0)) or 2.0
            for li in ocr_page.get("lines") or []:
                bx0, by0, bx1, by1 = li["bbox"]
                regions.append(
                    {
                        "page": idx + 1,
                        "text": li["text"],
                        "x0": round((bx0 / scale) / pw, 4),
                        "y0": round((by0 / scale) / ph, 4),
                        "x1": round((bx1 / scale) / pw, 4),
                        "y1": round((by1 / scale) / ph, 4),
                    }
                )
        else:
            for w_item in page.get_text("words"):
                wx0, wy0, wx1, wy1, word = w_item[0], w_item[1], w_item[2], w_item[3], str(w_item[4]).strip()
                if word:
                    regions.append(
                        {
                            "page": idx + 1,
                            "text": word,
                            "x0": round(wx0 / pw, 4),
                            "y0": round(wy0 / ph, 4),
                            "x1": round(wx1 / pw, 4),
                            "y1": round(wy1 / ph, 4),
                        }
                    )
    doc.close()
    return regions


def analyze_document(
    filename: str,
    raw_bytes: bytes,
    engine: str = "fast",
    mode: str = "both",
    style: str = "tag",
    enabled_categories: Optional[List[str]] = None,
    custom_terms: Optional[List[str]] = None,
    allow_terms: Optional[List[str]] = None,
    disabled_span_ids: Optional[List[Union[int, str]]] = None,
    extracted_cache: Optional[Dict[str, Any]] = None,
    manual_spans: Optional[List[Dict[str, Any]]] = None,
    manual_boxes: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    extracted = extracted_cache if extracted_cache is not None else extract_document_preview(filename, raw_bytes)
    text = extracted["text"]
    meta = dict(extracted["meta"])
    table_hints = extracted["table_hints"]
    ocr_cache = extracted.get("ocr_cache") or {}

    if meta.get("is_image") and not text:
        notice = (
            "No readable text was found in this image. Use 'Draw boxes' below to cover any area by hand."
            if meta.get("local_ocr_used")
            else "The free local OCR engine (rapidocr) is not installed. Run: pip install rapidocr onnxruntime"
        )
        redacted_img = redact_image_bytes(
            raw_bytes,
            [],
            [],
            output_ext=".png",
            manual_boxes=manual_boxes,
        )
        meta["pdf_previews"] = [make_image_preview_pair(raw_bytes, redacted_img)]
        return {
            "engine_requested": engine,
            "engine_used": "rapidocr_en" if meta.get("local_ocr_used") else "none",
            "engine_notice": notice,
            "mode": mode,
            "style": style,
            "original_text": "",
            "masked_text": "",
            "entities": [],
            "mapping": [],
            "summary": {"total_detected": 0, "active_masked": 0, "excluded": 0, "by_category": {}},
            "file_meta": meta,
            "_extracted": extracted,
            "_manual_boxes": manual_boxes or [],
        }

    result = _analyze_with_table_hints(
        preview_text=text,
        table_hints=table_hints,
        engine=engine,
        mode=mode,
        style=style,
        enabled_categories=enabled_categories,
        custom_terms=custom_terms,
        allow_terms=allow_terms,
        disabled_span_ids=disabled_span_ids,
        manual_spans=manual_spans,
    )

    if meta.get("local_ocr_used") and not result.get("engine_notice"):
        result["engine_notice"] = (
            "Text was read with the free local English OCR (RapidOCR · PP-OCRv5 ONNX) and de-identified without leaving this PC."
        )

    if meta["ext"] == ".pdf":
        active_originals = list({e["text"] for e in result["entities"] if e["active"] and len(e["text"].strip()) >= 2})
        meta["pdf_previews"] = render_pdf_redaction_previews(
            raw_bytes,
            active_originals,
            entities=result["entities"],
            pdf_ocr_pages=ocr_cache.get("pdf_ocr_pages"),
            manual_boxes=None,  # Preview shows manual boxes as interactive overlays instead (instant delete/edit)
            max_pages=5,
        )
    elif meta["is_image"]:
        redacted_img = redact_image_bytes(
            raw_bytes,
            ocr_cache.get("image_lines") or [],
            result["entities"],
            output_ext=".png",
            manual_boxes=None,
        )
        meta["pdf_previews"] = [make_image_preview_pair(raw_bytes, redacted_img)]

    result["file_meta"] = meta
    result["_extracted"] = extracted
    result["_manual_boxes"] = manual_boxes or []
    return result


def _redact_pdf_bytes(
    raw_bytes: bytes,
    active_terms: List[str],
    entities: Optional[List[Dict[str, Any]]] = None,
    pdf_ocr_pages: Optional[List[Dict[str, Any]]] = None,
    manual_boxes: Optional[List[Dict[str, Any]]] = None,
) -> bytes:
    """
    Permanently redact text PDFs (text search), scanned PDFs (local OCR coordinates) and
    boxes drawn by hand, using PyMuPDF's real redaction API (the text layer is removed).
    """
    import fitz  # type: ignore

    doc = fitz.open(stream=raw_bytes, filetype="pdf")
    sorted_terms = sorted({t.strip() for t in active_terms if len(t.strip()) >= 2}, key=len, reverse=True)
    ocr_by_page = {p["page_index"]: p for p in (pdf_ocr_pages or [])}
    ent_list = entities or []
    manual_by_page: Dict[int, List[Dict[str, Any]]] = {}
    for mb in manual_boxes or []:
        pno = int(mb.get("page", 1)) - 1
        manual_by_page.setdefault(pno, []).append(mb)

    for page_idx, page in enumerate(doc):
        found_any = False
        # 1) Text-layer search redaction
        for term in sorted_terms:
            rects = page.search_for(term)
            for rect in rects:
                found_any = True
                expanded = fitz.Rect(rect.x0 - 1, rect.y0 - 0.5, rect.x1 + 1, rect.y1 + 0.5)
                page.add_redact_annot(expanded, fill=(0.07, 0.13, 0.27))

        # 2) Scanned pages: redaction from local OCR coordinates
        ocr_page = ocr_by_page.get(page_idx)
        if ocr_page and ent_list:
            scale = float(ocr_page.get("scale", 2.0)) or 2.0
            boxes = compute_entity_boxes_on_lines(ocr_page["lines"], ent_list)
            for x0, y0, x1, y1 in boxes:
                found_any = True
                rect = fitz.Rect(
                    max(0.0, x0 / scale - 1.5),
                    max(0.0, y0 / scale - 1.0),
                    x1 / scale + 1.5,
                    y1 / scale + 1.0,
                )
                page.add_redact_annot(rect, fill=(0.07, 0.13, 0.27))

        # 3) Boxes the user drew by hand (normalised 0.0-1.0 coordinates)
        pw, ph = page.rect.width, page.rect.height
        for mb in manual_by_page.get(page_idx, []):
            try:
                nx0 = max(0.0, min(1.0, float(mb["x0"])))
                ny0 = max(0.0, min(1.0, float(mb["y0"])))
                nx1 = max(0.0, min(1.0, float(mb["x1"])))
                ny1 = max(0.0, min(1.0, float(mb["y1"])))
            except (KeyError, TypeError, ValueError):
                continue
            if nx1 > nx0 and ny1 > ny0:
                found_any = True
                page.add_redact_annot(
                    fitz.Rect(nx0 * pw, ny0 * ph, nx1 * pw, ny1 * ph),
                    fill=(0.07, 0.13, 0.27),
                )

        if found_any:
            page.apply_redactions()

    out = doc.tobytes(garbage=4, deflate=True)
    doc.close()
    return out


def render_pdf_redaction_previews(
    raw_bytes: bytes,
    active_terms: List[str],
    entities: Optional[List[Dict[str, Any]]] = None,
    pdf_ocr_pages: Optional[List[Dict[str, Any]]] = None,
    manual_boxes: Optional[List[Dict[str, Any]]] = None,
    max_pages: int = 5,
) -> List[Dict[str, Any]]:
    import fitz  # type: ignore

    redacted_bytes = _redact_pdf_bytes(
        raw_bytes,
        active_terms,
        entities=entities,
        pdf_ocr_pages=pdf_ocr_pages,
        manual_boxes=manual_boxes,
    )
    doc_orig = fitz.open(stream=raw_bytes, filetype="pdf")
    doc_red = fitz.open(stream=redacted_bytes, filetype="pdf")
    previews: List[Dict[str, Any]] = []
    limit = min(len(doc_orig), max_pages)
    mat = fitz.Matrix(1.35, 1.35)
    for i in range(limit):
        p_orig = doc_orig[i].get_pixmap(matrix=mat).tobytes("png")
        p_red = doc_red[i].get_pixmap(matrix=mat).tobytes("png")
        previews.append(
            {
                "page": i + 1,
                "original_png": "data:image/png;base64," + base64.b64encode(p_orig).decode("ascii"),
                "redacted_png": "data:image/png;base64," + base64.b64encode(p_red).decode("ascii"),
            }
        )
    doc_orig.close()
    doc_red.close()
    return previews


def export_masked_file(
    filename: str,
    raw_bytes: bytes,
    analysis_result: Dict[str, Any],
) -> Tuple[bytes, str, str]:
    base, ext = os.path.splitext(filename)
    ext = ext.lower()
    out_name = f"{base}_masked{ext}"

    replacements: Dict[str, str] = {}
    active_terms: List[str] = []
    for ent in analysis_result.get("entities", []):
        if ent.get("active"):
            orig = ent.get("text", "")
            rep = ent.get("replacement", "")
            if orig and rep:
                replacements[orig] = rep
                active_terms.append(orig)

    extracted = analysis_result.get("_extracted") or {}
    ocr_cache = extracted.get("ocr_cache") or {}

    if ext in (".txt", ".md"):
        content = analysis_result.get("masked_text", "").encode("utf-8")
        return content, out_name, "text/plain; charset=utf-8"

    if ext == ".json":
        decoded = decode_bytes(raw_bytes)
        try:
            obj = json.loads(decoded)

            def walk(node: Any) -> Any:
                if isinstance(node, str):
                    return _apply_exact_replacements(node, replacements)
                if isinstance(node, list):
                    return [walk(x) for x in node]
                if isinstance(node, dict):
                    return {k: walk(v) for k, v in node.items()}
                return node

            masked_obj = walk(obj)
            out_bytes = json.dumps(masked_obj, ensure_ascii=False, indent=2).encode("utf-8")
        except Exception:
            out_bytes = analysis_result.get("masked_text", "").encode("utf-8")
        return out_bytes, out_name, "application/json; charset=utf-8"

    if ext == ".csv":
        decoded = decode_bytes(raw_bytes)
        buf = io.StringIO()
        writer = csv.writer(buf)
        for row in csv.reader(io.StringIO(decoded)):
            writer.writerow([_apply_exact_replacements(cell, replacements) for cell in row])
        return buf.getvalue().encode("utf-8-sig"), out_name, "text/csv; charset=utf-8"

    if ext == ".xlsx":
        import openpyxl  # type: ignore

        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes))
        for ws in wb.worksheets:
            for row in ws.iter_rows():
                for cell in row:
                    if isinstance(cell.value, str) and not cell.value.startswith("="):
                        cell.value = _apply_exact_replacements(cell.value, replacements)
        out = io.BytesIO()
        wb.save(out)
        return (
            out.getvalue(),
            out_name,
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    if ext == ".docx":
        import docx  # type: ignore

        doc = docx.Document(io.BytesIO(raw_bytes))
        for p in doc.paragraphs:
            if p.text:
                new_text = _apply_exact_replacements(p.text, replacements)
                if new_text != p.text:
                    p.text = new_text
        for tbl in doc.tables:
            for row in tbl.rows:
                for cell in row.cells:
                    for p in cell.paragraphs:
                        if p.text:
                            new_text = _apply_exact_replacements(p.text, replacements)
                            if new_text != p.text:
                                p.text = new_text
        out = io.BytesIO()
        doc.save(out)
        return (
            out.getvalue(),
            out_name,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )

    if ext == ".hwpx":
        out_buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin, zipfile.ZipFile(
            out_buf, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename.startswith("Contents/section") and item.filename.endswith(".xml"):
                    xml_str = data.decode("utf-8")

                    def _replace_t_node(m: re.Match[str]) -> str:
                        open_tag, inner, close_tag = m.group(1), m.group(2), m.group(3)
                        return open_tag + _apply_exact_replacements(inner, replacements) + close_tag

                    masked_xml = re.sub(
                        r"(<(?:[A-Za-z0-9_]+:)?t\b[^>]*>)([^<]*)(</(?:[A-Za-z0-9_]+:)?t>)",
                        _replace_t_node,
                        xml_str,
                    )
                    data = masked_xml.encode("utf-8")
                zout.writestr(item, data)
        return out_buf.getvalue(), out_name, "application/hwp+zip"

    if ext == ".pdf":
        redacted_bytes = _redact_pdf_bytes(
            raw_bytes,
            active_terms,
            entities=analysis_result.get("entities"),
            pdf_ocr_pages=ocr_cache.get("pdf_ocr_pages"),
            manual_boxes=analysis_result.get("_manual_boxes"),
        )
        return redacted_bytes, out_name, "application/pdf"

    if ext in SUPPORTED_IMAGE_EXTS:
        redacted_img = redact_image_bytes(
            raw_bytes,
            ocr_cache.get("image_lines") or [],
            analysis_result.get("entities") or [],
            output_ext=ext,
            manual_boxes=analysis_result.get("_manual_boxes"),
        )
        mime_map = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
        return redacted_img, out_name, mime_map.get(ext, "image/png")

    return (
        analysis_result.get("masked_text", "").encode("utf-8"),
        f"{base}_masked.txt",
        "text/plain; charset=utf-8",
    )
