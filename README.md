# PII Shield EN · Local-first PII de-identification studio

**PII Shield EN** finds and masks personal information in case notes, intake forms, client rosters, letters, scanned PDFs and photos — **entirely on your own PC**. Nothing is uploaded: the app runs a small server bound to `127.0.0.1`, keeps uploads in memory only, and reads images with a free local OCR model.

It was built for social-service and nonprofit teams who want to use AI tools or share documents without exposing the people they serve.

> Looking for the Korean edition? See [kijung4290/pii-shield](https://github.com/kijung4290/pii-shield).

![Case note with names, DOB, SSN, phones, address and bank details masked](docs/images/case-note.png)

| Scanned form: local OCR + hand-drawn signature box | Restore after an AI summary |
|---|---|
| ![Scanned form redaction](docs/images/scanned-form.png) | ![Restore tab](docs/images/restore.png) |

*All names, numbers and addresses in the screenshots are fictional.*

---

## ✨ Features

### 1. Three output modes
- **Redact** — the de-identified text, ready to share or paste into an AI tool
- **List only** — just the detections: type, original value, replacement
- **Both** — masked text plus the original ↔ replacement mapping table

### 2. Four masking styles
| Style | Example |
|---|---|
| Type tag | `[PERSON_1]`, `[SSN_1]`, `[ADDRESS_1]` |
| Redaction bar | `█████` |
| Asterisks | `*****` |
| Partial (last 4) | `R***** M*****`, `***-**-6789`, `(***) ***-2345` |

The same value always gets the same tag, so a masked document still reads coherently ("[PERSON_1] called [PERSON_2]…").

### 3. Human in the loop
- **Click** any highlight to unmask a false positive (and click again to re-mask)
- **Drag over text** the engine missed to mask it yourself, with your own type and replacement
- **Draw boxes** on images and PDF pages to black out signatures, stamps, photos or handwriting
- **Undo** with `Ctrl+Z`, plus "Mask all" / "Unmask all"

### 4. What it detects (12 categories)
| Category | Examples |
|---|---|
| Name | `Client: Robert J. Miller`, `Mr. Miller`, `Emily Miller (F, 42)`, `his daughter Emily Miller` — and every later mention of the same first or last name |
| SSN / National ID | US SSN & ITIN (`123-45-6789`), Canadian SIN and UK NI number with a label |
| Phone | `(555) 010-2345`, `555-010-2345`, `+1 555 010 2345`, `+44 20 7946 0018`, extensions |
| Address | `742 Evergreen Terrace, Apt 5B, Springfield, IL 62704`, PO Boxes, labelled addresses, UK postcodes |
| Email · URL / IP · API keys | `name@example.com`, `https://…`, `192.168.0.1`, `sk-…`, `ghp_…`, `AKIA…` |
| Bank account · Card | Account / routing numbers with a label, IBAN, Luhn-checked card numbers |
| Date of birth | `DOB: 04/18/1952`, `Born on April 18, 1952` (ordinary dates are left alone) |
| ID / License / Case No. | Passport, driver's license, MRN, Medicaid / Medicare (incl. MBI), case / member / policy numbers, EIN |
| Custom | Your own "always redact" list (and a "never redact" allow list) |

In spreadsheets and CSVs, **column headers** such as *Full Name*, *Phone*, *Address*, *Account Number* or *DOB* mark every value in that column — while headers like *Bank Name* or *Program* are ignored.

### 5. Keeps your file format
| Input | Output |
|---|---|
| `.txt`, `.md` | masked text |
| `.json` | same JSON structure, only the values masked |
| `.csv`, `.xlsx` | same rows, columns and formatting |
| `.docx`, `.hwpx` | same document, text replaced |
| `.pdf` (text or scanned) | **true redaction** with PyMuPDF — the text layer is removed, not just covered |
| `.png`, `.jpg`, `.webp` | navy boxes burned into the image |

Scanned PDFs and photos are read with **RapidOCR (PaddleOCR PP-OCRv5 English, ONNX)** running locally.

### 6. Restore after using AI
Mask a document, ask any AI tool to summarize or rewrite it, then paste the answer and your mapping JSON into the **Restore** tab. The real names and details come back on your PC only.

### 7. Windows installer & auto-update
`PIIShieldEN-Setup-x.y.z-x64.exe` installs per-user (no admin rights). The app checks this repository's GitHub Releases, verifies the installer's SHA-256 and updates itself in one click.

---

## 🚀 Run from source

```powershell
pip install -r requirements.txt
python server.py --open
```

The app opens at `http://127.0.0.1:8791` (the Korean edition uses 8790, so both can run side by side). Stop it with `Ctrl+C`. On Windows you can also double-click `Run.cmd`.

## 🔒 Privacy design

- The server binds to `127.0.0.1` only.
- Uploads are kept in memory, never written to disk, and expire after 30 minutes. The `✕` next to a file wipes it immediately.
- No document content is ever sent anywhere. The only network requests are the GitHub update check, the one-time OCR model download when running from source (the installer bundles the models), and the Pretendard web font (the UI falls back to system fonts offline).

## ⚠️ Limits

Rule-based detection is fast and predictable, but not perfect. Unusual name formats, names without any context, and handwriting can be missed. **Always review the result before sharing** — that is what the click-to-unmask and drag-to-mask tools are for. The *Redaction bar* and *Asterisks* styles produce identical tokens, so use *Type tag* when you need lossless restore.

## 🧪 Tests

```powershell
python -m unittest discover -s tests -v
```

## 🛠 Build the installer

```powershell
.\build.ps1
```

Requires PyInstaller (installed automatically) and [Inno Setup 6](https://jrsoftware.org/isinfo.php). Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds the installer on Windows and publishes it to GitHub Releases. Keep `VERSION` in `updates.py` equal to the tag.

## License

MIT
