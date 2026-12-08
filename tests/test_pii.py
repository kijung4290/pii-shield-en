"""
PII Shield EN automated tests
- Rule engine accuracy, four masking styles and lossless restore
- TXT, JSON, CSV, XLSX, DOCX, HWPX, PDF (true redaction) input/output
- Local English OCR on images and scanned PDFs
- FastAPI endpoint integration
"""

from __future__ import annotations

import io
import json
import os
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient  # type: ignore

from file_processor import analyze_document, export_masked_file
from pii_engine import analyze_and_mask, restore_text
from server import SAMPLES, app

ARIAL = r"C:\Windows\Fonts\arial.ttf"


class TestPiiEngine(unittest.TestCase):
    def test_case_note_detection_and_restore(self) -> None:
        sample = (
            "Client: Robert J. Miller (M, 74)\n"
            "DOB: 04/18/1952\n"
            "SSN: 123-45-6789\n"
            "Phone: (555) 010-2345\n"
            "Email: robert.miller@example.com\n"
            "Address: 742 Evergreen Terrace, Apt 5B, Springfield, IL 62704\n"
            "Account No. 000123456789, Routing 011000015\n"
            "Card on file: 4111 1111 1111 1111\n"
            "Spoke with his daughter Emily Miller. Mr. Miller agreed to a home visit."
        )
        res = analyze_and_mask(sample, engine="fast", mode="both", style="tag")
        masked = res["masked_text"]

        for secret in (
            "Robert J. Miller", "04/18/1952", "123-45-6789", "(555) 010-2345",
            "robert.miller@example.com", "742 Evergreen Terrace", "62704",
            "000123456789", "011000015", "4111 1111 1111 1111", "Emily", "Miller",
        ):
            self.assertNotIn(secret, masked, f"'{secret}' was not masked: {masked}")
        self.assertIn("[PERSON_1]", masked)
        self.assertIn("[SSN_1]", masked)

        restored = restore_text(masked, res["mapping"])
        self.assertEqual(restored, sample)

    def test_shipped_samples_mask_cleanly(self) -> None:
        note = next(s for s in SAMPLES if s["id"] == "intake")["text"]
        masked = analyze_and_mask(note)["masked_text"]
        for secret in ("Robert", "Miller", "Emily", "Jordan Lee", "1EG4-TE5-MK73", "555-010-9876"):
            self.assertNotIn(secret, masked)
        # Ordinary words and visit dates stay readable
        self.assertIn("heating costs", masked)
        self.assertIn("Date of visit: 2026-11-30", masked)

    def test_unmask_survives_a_later_manual_mask(self) -> None:
        # Regression: unmask state was keyed by list index, so adding a manual mask earlier in
        # the text moved the "unmask" onto a different detection (an address became visible).
        note = next(s for s in SAMPLES if s["id"] == "intake")["text"]
        first = analyze_and_mask(note)
        staff = next(e for e in first["entities"] if e["text"] == "Jordan Lee")
        start = note.index("heating costs")
        second = analyze_and_mask(
            note,
            disabled_span_ids=[staff["id"]],
            manual_spans=[{"start": start, "end": start + len("heating costs"), "category": "custom"}],
        )
        masked = second["masked_text"]
        self.assertIn("Prepared by: Jordan Lee", masked)
        self.assertNotIn("742 Evergreen Terrace", masked)
        self.assertEqual(second["summary"]["excluded"], 1)

    def test_form_label_on_previous_line(self) -> None:
        text = "Applicant name:\nRobert J. Miller\nPhone:\n(555) 010-2345\nName:\nPhone: none"
        masked = analyze_and_mask(text)["masked_text"]
        self.assertNotIn("Robert J. Miller", masked)
        self.assertIn("Name:\nPhone: none", masked)  # a following label is not a name

    def test_no_false_positives_on_plain_text(self) -> None:
        text = (
            "The Community Services Department meets on Monday, March 3. "
            "Program budget is 12,500 dollars for 2026 and 45 households were served."
        )
        res = analyze_and_mask(text)
        self.assertEqual(res["summary"]["total_detected"], 0, res["entities"])

    def test_styles_and_allow_custom_terms(self) -> None:
        text = "Name: Margaret Chen, phone 555-010-3344, agency: Riverside Hope Center"
        res_partial = analyze_and_mask(
            text,
            style="partial",
            custom_terms=["Riverside Hope Center"],
            allow_terms=["555-010-3344"],
        )
        self.assertIn("M******* C***", res_partial["masked_text"])
        self.assertIn("555-010-3344", res_partial["masked_text"])  # allow list kept
        self.assertNotIn("Riverside Hope Center", res_partial["masked_text"])  # custom term masked

        self.assertIn("███", analyze_and_mask(text, style="block")["masked_text"])
        self.assertIn("***-**-6789", analyze_and_mask("SSN: 123-45-6789", style="partial")["masked_text"])

    def test_csv_column_aware_and_export(self) -> None:
        csv_text = "No,Full Name,Phone,Address,Bank Name\n1,Sofia Ramirez,555-010-1212,9 Birch Lane,Union Savings\n"
        raw = csv_text.encode("utf-8")
        res = analyze_document("roster.csv", raw, style="tag")
        self.assertNotIn("Sofia Ramirez", res["masked_text"])
        self.assertNotIn("555-010-1212", res["masked_text"])
        self.assertIn("Union Savings", res["masked_text"])  # "Bank Name" column is not personal

        out_bytes, out_name, _ = export_masked_file("roster.csv", raw, res)
        self.assertEqual(out_name, "roster_masked.csv")
        decoded = out_bytes.decode("utf-8-sig")
        self.assertNotIn("Sofia Ramirez", decoded)
        self.assertIn("No,Full Name,Phone,Address,Bank Name", decoded)

    def test_json_preserves_valid_structure(self) -> None:
        obj = {"name": "Hannah Brooks", "phone": "555-010-5566", "memo": "Applicant Hannah Brooks confirmed"}
        raw = json.dumps(obj).encode("utf-8")
        res = analyze_document("data.json", raw, style="tag")
        out_bytes, _, _ = export_masked_file("data.json", raw, res)
        parsed = json.loads(out_bytes.decode("utf-8"))
        self.assertNotIn("555-010-5566", parsed["phone"])
        self.assertNotIn("Hannah", parsed["memo"])

    def test_xlsx_export(self) -> None:
        import openpyxl  # type: ignore

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Clients"
        ws.append(["Client Name", "Phone", "Notes"])
        ws.append(["David Okafor", "555-010-7788", "Visit done"])
        buf = io.BytesIO()
        wb.save(buf)
        raw = buf.getvalue()

        res = analyze_document("roster.xlsx", raw, style="tag")
        out_bytes, out_name, _ = export_masked_file("roster.xlsx", raw, res)
        self.assertEqual(out_name, "roster_masked.xlsx")

        ws2 = openpyxl.load_workbook(io.BytesIO(out_bytes))["Clients"]
        self.assertEqual(ws2["A1"].value, "Client Name")
        self.assertNotEqual(ws2["A2"].value, "David Okafor")
        self.assertNotEqual(ws2["B2"].value, "555-010-7788")
        self.assertEqual(ws2["C2"].value, "Visit done")

    def test_docx_export(self) -> None:
        import docx  # type: ignore

        d = docx.Document()
        d.add_paragraph("Name: John Carter / Phone: (555) 010-1234")
        buf = io.BytesIO()
        d.save(buf)
        raw = buf.getvalue()

        res = analyze_document("memo.docx", raw, style="block")
        out_bytes, out_name, _ = export_masked_file("memo.docx", raw, res)
        self.assertEqual(out_name, "memo_masked.docx")

        body = "\n".join(p.text for p in docx.Document(io.BytesIO(out_bytes)).paragraphs)
        self.assertNotIn("John Carter", body)
        self.assertNotIn("(555) 010-1234", body)

    def test_hwpx_export(self) -> None:
        xml_content = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
            'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
            "<hp:p><hp:run><hp:t>Name: Grace Park, Phone: 555-010-4455</hp:t></hp:run></hp:p>"
            "</hs:sec>"
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Contents/section0.xml", xml_content)
        raw = buf.getvalue()

        res = analyze_document("report.hwpx", raw, style="tag")
        out_bytes, out_name, _ = export_masked_file("report.hwpx", raw, res)
        self.assertEqual(out_name, "report_masked.hwpx")
        with zipfile.ZipFile(io.BytesIO(out_bytes), "r") as zf2:
            sec = zf2.read("Contents/section0.xml").decode("utf-8")
            self.assertNotIn("Grace Park", sec)
            self.assertNotIn("555-010-4455", sec)

    def test_pdf_true_redaction(self) -> None:
        import fitz  # type: ignore

        doc = fitz.open()
        page = doc.new_page()
        page.insert_text((72, 90), "Phone: 555-010-8899", fontsize=14)
        page.insert_text((72, 120), "Email: secret.user@example.com", fontsize=14)
        page.insert_text((72, 150), "SSN: 219-09-9999", fontsize=14)
        raw = doc.tobytes()
        doc.close()

        res = analyze_document("case.pdf", raw, style="tag")
        self.assertEqual(len(res["file_meta"]["pdf_previews"]), 1)

        out_bytes, out_name, media = export_masked_file("case.pdf", raw, res)
        self.assertEqual(out_name, "case_masked.pdf")
        self.assertEqual(media, "application/pdf")

        # The original PII must be gone from the text layer, not just covered
        redacted_doc = fitz.open(stream=out_bytes, filetype="pdf")
        extracted = redacted_doc[0].get_text("text")
        redacted_doc.close()
        self.assertNotIn("555-010-8899", extracted)
        self.assertNotIn("secret.user@example.com", extracted)
        self.assertNotIn("219-09-9999", extracted)

    def test_image_local_ocr_and_redaction(self) -> None:
        from PIL import Image, ImageDraw, ImageFont  # type: ignore
        from ocr_engine import ocr_image_bytes

        img = Image.new("RGB", (980, 360), "white")
        draw = ImageDraw.Draw(img)
        font = ImageFont.truetype(ARIAL, 28)
        for idx, ln in enumerate(
            [
                "Energy Assistance Application (fictional)",
                "Name: Robert Miller",
                "SSN: 123-45-6789",
                "Phone: 555-010-2345",
                "Address: 742 Evergreen Terrace, Springfield, IL 62704",
            ]
        ):
            draw.text((40, 30 + idx * 58), ln, fill="black", font=font)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        raw = buf.getvalue()

        res = analyze_document("application_scan.png", raw, style="tag")
        self.assertTrue(res["file_meta"]["local_ocr_used"])
        self.assertEqual(len(res["file_meta"]["pdf_previews"]), 1)
        self.assertNotIn("123-45-6789", res["masked_text"])
        self.assertNotIn("555-010-2345", res["masked_text"])
        self.assertNotIn("Robert Miller", res["masked_text"])

        out_bytes, out_name, media = export_masked_file("application_scan.png", raw, res)
        self.assertEqual(out_name, "application_scan_masked.png")
        self.assertEqual(media, "image/png")

        # Re-running OCR on the redacted image must not read the PII back
        re_ocr = ocr_image_bytes(out_bytes)["text"]
        self.assertNotIn("123-45-6789", re_ocr)
        self.assertNotIn("555-010-2345", re_ocr)
        self.assertNotIn("Robert Miller", re_ocr)

    def test_scanned_pdf_local_ocr_and_redaction(self) -> None:
        import fitz  # type: ignore
        from PIL import Image, ImageDraw, ImageFont  # type: ignore

        img = Image.new("RGB", (800, 260), "white")
        draw = ImageDraw.Draw(img)
        font = ImageFont.truetype(ARIAL, 26)
        draw.text((40, 40), "Name: Margaret Chen", fill="black", font=font)
        draw.text((40, 100), "Phone: 555-010-3344", fill="black", font=font)
        draw.text((40, 160), "SSN: 987-65-4320", fill="black", font=font)
        ibuf = io.BytesIO()
        img.save(ibuf, format="PNG")

        doc = fitz.open()
        page = doc.new_page(width=595, height=300)
        page.insert_image(fitz.Rect(20, 20, 575, 210), stream=ibuf.getvalue())
        raw_pdf = doc.tobytes()
        doc.close()

        res = analyze_document("scanned_form.pdf", raw_pdf, style="tag")
        self.assertTrue(res["file_meta"]["is_scanned_pdf"])
        self.assertTrue(res["file_meta"]["local_ocr_used"])
        self.assertNotIn("555-010-3344", res["masked_text"])
        self.assertNotIn("987-65-4320", res["masked_text"])

        out_bytes, out_name, media = export_masked_file("scanned_form.pdf", raw_pdf, res)
        self.assertEqual(out_name, "scanned_form_masked.pdf")
        self.assertEqual(media, "application/pdf")
        self.assertGreater(len(out_bytes), 500)

    def test_fastapi_endpoints(self) -> None:
        client = TestClient(app)

        r_status = client.get("/api/status")
        self.assertEqual(r_status.status_code, 200)
        self.assertTrue(r_status.json()["local_only_default"])

        r_text = client.post(
            "/api/analyze/text",
            json={"text": "Applicant: Hannah Brooks / 555-010-5566", "mode": "both", "style": "tag"},
        )
        self.assertEqual(r_text.status_code, 200)
        self.assertEqual(r_text.json()["summary"]["active_masked"], 2)

        # Upload -> export -> wipe session
        r_file = client.post(
            "/api/analyze/file",
            files={"file": ("sample.csv", "Name,Phone\nJohn Carter,555-010-1122\n".encode("utf-8"), "text/csv")},
            data={"engine": "fast", "mode": "both", "style": "tag"},
        )
        self.assertEqual(r_file.status_code, 200)
        sid = r_file.json()["session_id"]

        r_export = client.post(f"/api/session/{sid}/export", json={"style": "block"})
        self.assertEqual(r_export.status_code, 200)
        self.assertNotIn("John Carter", r_export.content.decode("utf-8-sig"))

        r_del = client.delete(f"/api/session/{sid}")
        self.assertEqual(r_del.status_code, 200)
        self.assertTrue(r_del.json()["removed"])

    def test_manual_spans_and_manual_boxes(self) -> None:
        from PIL import Image  # type: ignore
        from ocr_engine import redact_image_bytes

        text = "Visit note: called the director of Little Oaks Daycare"
        start = text.index("Little Oaks Daycare")
        end = start + len("Little Oaks Daycare")
        res = analyze_and_mask(
            text,
            style="tag",
            manual_spans=[{"start": start, "end": end, "category": "custom", "replacement": "[PRIVATE_ORG]"}],
        )
        self.assertNotIn("Little Oaks Daycare", res["masked_text"])
        self.assertIn("[PRIVATE_ORG]", res["masked_text"])
        self.assertEqual(res["entities"][0]["source"], "manual")

        white = Image.new("RGB", (200, 100), (255, 255, 255))
        buf = io.BytesIO()
        white.save(buf, format="PNG")
        out_png = redact_image_bytes(
            buf.getvalue(),
            [],
            [],
            output_ext=".png",
            manual_boxes=[{"page": 1, "x0": 0.2, "y0": 0.2, "x1": 0.6, "y1": 0.6}],
        )
        red = Image.open(io.BytesIO(out_png)).convert("RGB")
        # Inside the box (80, 40) is navy (#122144); outside (10, 10) stays white
        self.assertEqual(red.getpixel((80, 40)), (18, 33, 68))
        self.assertEqual(red.getpixel((10, 10)), (255, 255, 255))

    def test_updater_release_parsing(self) -> None:
        from updates import SITE_BASE, parse_release_payload

        sha = "a" * 64
        payload = {
            "tag_name": "v1.1.0",
            "draft": False,
            "prerelease": False,
            "html_url": f"{SITE_BASE}/releases/tag/v1.1.0",
            "body": "Better OCR",
            "assets": [
                {
                    "name": "PIIShieldEN-Setup-1.1.0-x64.exe",
                    "browser_download_url": f"{SITE_BASE}/releases/download/v1.1.0/PIIShieldEN-Setup-1.1.0-x64.exe",
                    "size": 1024 * 1024 * 50,
                    "digest": f"sha256:{sha}",
                }
            ],
        }
        rel = parse_release_payload(payload, current_version="1.0.0")
        self.assertIsNotNone(rel)
        self.assertEqual(rel.version, "1.1.0")
        self.assertEqual(rel.digest, sha)
        self.assertTrue(SITE_BASE.endswith("/pii-shield-en"))
        # Same / older version, or a draft -> no update
        self.assertIsNone(parse_release_payload(payload, current_version="1.1.0"))
        self.assertIsNone(parse_release_payload({**payload, "draft": True}, current_version="1.0.0"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
