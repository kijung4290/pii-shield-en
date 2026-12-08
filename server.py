"""
PII Shield EN · local web server (FastAPI)
- 100% local processing (bound to 127.0.0.1, no outbound calls, nothing written to disk)
- English rule + context PII engine with free local English OCR for images and scanned PDFs
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from typing import Any, Dict, List, Optional, Union

import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from file_processor import (
    ALL_SUPPORTED_EXTS,
    analyze_document,
    export_masked_file,
)
from ocr_engine import LOCAL_OCR
from pii_engine import (
    CATEGORY_META,
    DEFAULT_ENABLED_CATEGORIES,
    analyze_and_mask,
    restore_text,
)
from updates import UPDATER, VERSION

DEFAULT_PORT = 8791

# Locate the public folder both from source and inside a PyInstaller bundle
BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")

app = FastAPI(title="PII Shield EN · PII de-identification", version=VERSION)


@app.middleware("http")
async def _no_cache_middleware(request: Request, call_next):
    """Never let the browser serve stale JS/CSS right after an auto-update."""
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

# Uploads live only in memory sessions (max 10, expire after 30 minutes) — never on disk
SESSION_TTL_SEC = 1800
MAX_SESSIONS = 10
_SESSIONS: Dict[str, Dict[str, Any]] = {}
_SESSION_LOCK = threading.Lock()


def _cleanup_sessions() -> None:
    now = time.time()
    expired = [sid for sid, item in _SESSIONS.items() if now - item["created_at"] > SESSION_TTL_SEC]
    for sid in expired:
        _SESSIONS.pop(sid, None)
    if len(_SESSIONS) > MAX_SESSIONS:
        oldest = sorted(_SESSIONS.items(), key=lambda kv: kv[1]["created_at"])[: len(_SESSIONS) - MAX_SESSIONS]
        for sid, _ in oldest:
            _SESSIONS.pop(sid, None)


def _save_session(
    filename: str,
    raw_bytes: bytes,
    last_result: Dict[str, Any],
    extracted_cache: Optional[Dict[str, Any]] = None,
) -> str:
    with _SESSION_LOCK:
        _cleanup_sessions()
        sid = uuid.uuid4().hex[:16]
        _SESSIONS[sid] = {
            "filename": filename,
            "raw_bytes": raw_bytes,
            "last_result": last_result,
            "extracted_cache": extracted_cache,
            "created_at": time.time(),
        }
        return sid


def _public_result(result: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in result.items() if not k.startswith("_")}


def _get_session(sid: str) -> Optional[Dict[str, Any]]:
    with _SESSION_LOCK:
        _cleanup_sessions()
        return _SESSIONS.get(sid)


def _delete_session(sid: str) -> bool:
    with _SESSION_LOCK:
        return _SESSIONS.pop(sid, None) is not None


# ── Request models ────────────────────────────────────────────────────────────

class TextAnalyzeRequest(BaseModel):
    text: str = Field(default="")
    engine: str = Field(default="fast")
    mode: str = Field(default="both")
    style: str = Field(default="tag")
    enabled_categories: Optional[List[str]] = None
    custom_terms: Optional[List[str]] = None
    allow_terms: Optional[List[str]] = None
    disabled_span_ids: Optional[List[Union[int, str]]] = None
    manual_spans: Optional[List[Dict[str, Any]]] = None


class SessionReanalyzeRequest(BaseModel):
    engine: str = Field(default="fast")
    mode: str = Field(default="both")
    style: str = Field(default="tag")
    enabled_categories: Optional[List[str]] = None
    custom_terms: Optional[List[str]] = None
    allow_terms: Optional[List[str]] = None
    disabled_span_ids: Optional[List[Union[int, str]]] = None
    manual_spans: Optional[List[Dict[str, Any]]] = None
    manual_boxes: Optional[List[Dict[str, Any]]] = None


class RestoreRequest(BaseModel):
    masked_text: str
    mapping: List[Dict[str, str]]


# ── Samples (fictional data only — no real clients) ──────────────────────────

SAMPLES = [
    {
        "id": "intake",
        "title": "Case note",
        "subtitle": "Intake note mixing name, DOB, SSN, phone, address and bank details",
        "filename": "case_note_fictional.txt",
        "text": (
            "[Case Management Intake Note (fictional example)]\n"
            "Date of visit: 2026-11-30\n"
            "Client: Robert J. Miller (M, 74)\n"
            "DOB: 04/18/1952\n"
            "SSN: 123-45-6789\n"
            "Phone: (555) 010-2345 / Home: 555-010-9876\n"
            "Email: robert.miller@example.com\n"
            "Address: 742 Evergreen Terrace, Apt 5B, Springfield, IL 62704\n"
            "Emergency contact: Emily Miller (daughter, 555-010-4321)\n"
            "Benefit deposit: Account No. 000123456789, Routing 011000015\n"
            "Medicaid ID: 1EG4-TE5-MK73\n\n"
            "Notes:\n"
            "Mr. Miller is struggling with heating costs this winter and applied for emergency energy assistance.\n"
            "Spoke with his daughter Emily by phone about the missing paperwork. "
            "Home visit planned at 742 Evergreen Terrace, Apt 5B, Springfield, IL 62704 next week.\n"
            "Prepared by: Jordan Lee, Case Manager"
        ),
    },
    {
        "id": "roster_csv",
        "title": "Client roster CSV",
        "subtitle": "Column headers (Name, Phone, Address, Account) guide the masking",
        "filename": "client_roster_fictional.csv",
        "text": (
            "No,Full Name,Date of Birth,Phone,Address,Bank,Account Number,Notes\n"
            "1,Margaret Chen,1948-09-12,555-010-3344,18 Oak Street Apt 3,First Community Bank,4402198765,Lives alone\n"
            "2,David Okafor,1961-02-27,555-010-7788,45 Maple Avenue,Riverside Credit Union,7730045612,SNAP recipient\n"
            "3,Sofia Ramirez,1985-11-05,555-010-1212,9 Birch Lane,Union Savings,1002123456,Single-parent household\n"
        ),
    },
    {
        "id": "application_json",
        "title": "Application JSON",
        "subtitle": "Keeps the JSON structure and masks only the personal values",
        "filename": "application_fictional.json",
        "text": json.dumps(
            {
                "application_id": "APP-2026-0041",
                "applicant": {
                    "name": "Hannah Brooks",
                    "ssn": "987-65-4320",
                    "phone": "+1 555-010-5566",
                    "email": "hannah.brooks@example.org",
                    "address": "88 Harbor View Road, Portland, OR 97201",
                },
                "bank": {
                    "bank_name": "Harbor Bank",
                    "iban_backup": "GB82 WEST 1234 5698 7654 32",
                    "card_on_file": "4111 1111 1111 1111",
                },
                "memo": "Applicant Hannah Brooks confirmed documents. Driver's License No: D1234-56789",
            },
            indent=2,
        ),
    },
]


# ── API endpoints ─────────────────────────────────────────────────────────────

@app.get("/api/status")
def api_status() -> Dict[str, Any]:
    return {
        "ok": True,
        "version": VERSION,
        "local_only_default": True,
        "categories": CATEGORY_META,
        "supported_extensions": sorted(ALL_SUPPORTED_EXTS),
        "local_ocr": LOCAL_OCR.status(),
        "updater": UPDATER.snapshot(),
        "active_sessions": len(_SESSIONS),
    }


@app.get("/api/update/status")
def api_update_status() -> Dict[str, Any]:
    return UPDATER.snapshot()


@app.post("/api/update/check")
def api_update_check() -> Dict[str, Any]:
    return UPDATER.check_now(silent=False)


@app.post("/api/update/install")
def api_update_install() -> Dict[str, Any]:
    try:
        return UPDATER.start_install()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/samples")
def api_samples() -> Dict[str, Any]:
    return {"samples": SAMPLES}


@app.post("/api/analyze/text")
def api_analyze_text(req: TextAnalyzeRequest) -> Dict[str, Any]:
    return analyze_and_mask(
        text=req.text,
        engine=req.engine,
        mode=req.mode,
        style=req.style,
        enabled_categories=req.enabled_categories,
        custom_terms=req.custom_terms,
        allow_terms=req.allow_terms,
        disabled_span_ids=req.disabled_span_ids,
        manual_spans=req.manual_spans,
    )


@app.post("/api/analyze/file")
async def api_analyze_file(
    file: UploadFile = File(...),
    engine: str = Form("fast"),
    mode: str = Form("both"),
    style: str = Form("tag"),
    enabled_categories: str = Form(""),
    custom_terms: str = Form(""),
    allow_terms: str = Form(""),
) -> Dict[str, Any]:
    filename = file.filename or "uploaded.txt"
    raw_bytes = await file.read()
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Files up to 25 MB are supported.")

    cats = [c for c in enabled_categories.split(",") if c.strip()] if enabled_categories else DEFAULT_ENABLED_CATEGORIES
    customs = [t.strip() for t in custom_terms.replace("\n", ",").split(",") if t.strip()] if custom_terms else []
    allows = [t.strip() for t in allow_terms.replace("\n", ",").split(",") if t.strip()] if allow_terms else []

    try:
        result = analyze_document(
            filename=filename,
            raw_bytes=raw_bytes,
            engine=engine,
            mode=mode,
            style=style,
            enabled_categories=cats,
            custom_terms=customs,
            allow_terms=allows,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not analyze the file: {exc}") from exc

    extracted_cache = result.get("_extracted")
    sid = _save_session(filename, raw_bytes, result, extracted_cache=extracted_cache)
    public = _public_result(result)
    public["session_id"] = sid
    return public


@app.post("/api/session/{session_id}/reanalyze")
def api_reanalyze_session(session_id: str, req: SessionReanalyzeRequest) -> Dict[str, Any]:
    sess = _get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="This session has expired. Please upload the file again.")
    result = analyze_document(
        filename=sess["filename"],
        raw_bytes=sess["raw_bytes"],
        engine=req.engine,
        mode=req.mode,
        style=req.style,
        enabled_categories=req.enabled_categories,
        custom_terms=req.custom_terms,
        allow_terms=req.allow_terms,
        disabled_span_ids=req.disabled_span_ids,
        extracted_cache=sess.get("extracted_cache"),
        manual_spans=req.manual_spans,
        manual_boxes=req.manual_boxes,
    )
    sess["last_result"] = result
    public = _public_result(result)
    public["session_id"] = session_id
    return public


@app.post("/api/session/{session_id}/export")
def api_export_session(session_id: str, req: SessionReanalyzeRequest) -> Response:
    sess = _get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="This session has expired. Please upload the file again.")
    result = analyze_document(
        filename=sess["filename"],
        raw_bytes=sess["raw_bytes"],
        engine=req.engine,
        mode=req.mode,
        style=req.style,
        enabled_categories=req.enabled_categories,
        custom_terms=req.custom_terms,
        allow_terms=req.allow_terms,
        disabled_span_ids=req.disabled_span_ids,
        extracted_cache=sess.get("extracted_cache"),
        manual_spans=req.manual_spans,
        manual_boxes=req.manual_boxes,
    )
    sess["last_result"] = result
    file_bytes, out_name, media_type = export_masked_file(sess["filename"], sess["raw_bytes"], result)
    quoted = urllib.parse.quote(out_name)
    return Response(
        content=file_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"},
    )


@app.delete("/api/session/{session_id}")
def api_delete_session(session_id: str) -> Dict[str, Any]:
    removed = _delete_session(session_id)
    return {"ok": True, "removed": removed}


@app.post("/api/restore")
def api_restore(req: RestoreRequest) -> Dict[str, Any]:
    return {"restored_text": restore_text(req.masked_text, req.mapping)}


# Static files
app.mount("/static", StaticFiles(directory=PUBLIC_DIR), name="static")


@app.get("/")
def serve_index() -> HTMLResponse:
    with open(os.path.join(PUBLIC_DIR, "index.html"), "r", encoding="utf-8") as f:
        html = f.read()
    # Version query string busts the browser cache right after an update
    html = html.replace("/static/styles.css", f"/static/styles.css?v={VERSION}")
    html = html.replace("/static/app.js", f"/static/app.js?v={VERSION}")
    return HTMLResponse(
        content=html,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="PII Shield EN · local PII de-identification web app")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Port (default: {DEFAULT_PORT})")
    parser.add_argument("--open", action="store_true", help="Open the browser on start")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}"
    UPDATER.start_background_polling(interval_sec=600)
    if args.open:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    print(f"[PII Shield EN] Local server running at {url} (stop: Ctrl+C)")
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        loop="asyncio",
        http="h11",
        ws="none",
        log_level="warning",
    )


if __name__ == "__main__":
    main()
