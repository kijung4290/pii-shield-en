"""
English PII detection and de-identification engine (PII Shield EN)
- Local rule + context engine (no network calls, runs instantly)
- Built for English-language case notes, intake forms, rosters and letters
  (US-first formats plus common UK / international patterns)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union


# Standard category metadata (1:1 with UI badges, filters and tag names)
CATEGORY_META: Dict[str, Dict[str, str]] = {
    "private_person": {"label": "Name", "tag": "PERSON", "color": "person"},
    "private_phone": {"label": "Phone", "tag": "PHONE", "color": "phone"},
    "ssn": {"label": "SSN / National ID", "tag": "SSN", "color": "rrn"},
    "private_address": {"label": "Address", "tag": "ADDRESS", "color": "address"},
    "private_email": {"label": "Email", "tag": "EMAIL", "color": "email"},
    "account_number": {"label": "Bank account", "tag": "ACCOUNT", "color": "finance"},
    "card_number": {"label": "Card number", "tag": "CARD", "color": "finance"},
    "id_number": {"label": "ID / License / Case No.", "tag": "ID", "color": "rrn"},
    "birth_date": {"label": "Date of birth", "tag": "DOB", "color": "date"},
    "private_url": {"label": "URL / IP", "tag": "URL", "color": "url"},
    "secret": {"label": "API key / Token", "tag": "SECRET", "color": "secret"},
    "custom": {"label": "Custom term", "tag": "REDACTED", "color": "custom"},
}

DEFAULT_ENABLED_CATEGORIES = list(CATEGORY_META.keys())

# Capitalized words that look like names but are not (false-positive guard)
NAME_STOPWORDS = {
    "The", "This", "That", "These", "Those", "There", "Their", "They", "He", "She", "We", "You", "It",
    "And", "But", "Or", "For", "With", "From", "Into", "Per", "Via", "Re", "To", "At", "On", "In", "Of",
    "Mr", "Mrs", "Ms", "Miss", "Mx", "Dr", "Prof", "Sir", "Madam",
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "January", "February", "March", "April", "May", "June", "July", "August", "September",
    "October", "November", "December", "Jan", "Feb", "Mar", "Apr", "Jun", "Jul", "Aug",
    "Sep", "Sept", "Oct", "Nov", "Dec", "Today", "Tomorrow", "Yesterday",
    "Street", "Avenue", "Road", "Boulevard", "Drive", "Lane", "Court", "Place", "Terrace",
    "County", "City", "State", "Center", "Centre", "Hospital", "Clinic", "School", "University",
    "Department", "Dept", "Services", "Service", "Program", "Office", "Agency", "Bank", "Credit",
    "Union", "Fund", "Foundation", "Church", "Community", "Health", "Housing", "Family", "Social",
    "Welfare", "Medicaid", "Medicare", "Insurance", "Benefits", "Energy", "Assistance", "Emergency",
    "Case", "Client", "Patient", "Applicant", "Resident", "Guardian", "Parent", "Caregiver",
    "Contact", "Name", "Phone", "Email", "Address", "Note", "Notes", "Date", "Plan", "Visit",
    "Intake", "Record", "Report", "Summary", "Follow", "Up", "Home", "Work", "Mobile", "Cell",
    "Account", "Routing", "Card", "Number", "No", "ID", "SSN", "DOB", "Age", "Male", "Female",
    "Unknown", "None", "N/A", "Yes", "Not", "Daughter", "Son", "Wife", "Husband", "Mother",
    "Father", "Sister", "Brother", "Grandmother", "Grandfather", "Aunt", "Uncle", "Staff",
    "Manager", "Director", "Coordinator", "Worker", "Officer", "Team", "Group", "Inc", "LLC",
    "Ltd", "Corp", "Co", "USA", "US", "UK", "America", "American", "English", "Spanish",
}

TITLE_WORDS = r"(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof)"

# ── Structured patterns ───────────────────────────────────────────────────────

# 1) US SSN / ITIN (dashed or spaced, plus partially masked forms) and UK NI number
RE_SSN = re.compile(
    r"(?<![\dA-Za-z])("
    r"(?!000|666)\d{3}([- ])(?!00)\d{2}\2(?!0000)\d{4}"
    r"|(?:\*{3}|X{3}|x{3})[- ](?:\*{2}|X{2}|x{2})[- ]\d{4}"
    r")(?![\dA-Za-z])"
)
RE_SSN_CTX = re.compile(
    r"(?i:\b(?:SSN|SSN#|Social Security(?: No\.?| Number| #)?|ITIN|SIN|Social Insurance(?: No\.?| Number)?))"
    r"\s*[:#]?\s*((?!000|666)\d{9}|\d{3}[ -]\d{3}[ -]\d{3})(?!\d)"
)
RE_UK_NINO = re.compile(
    r"\b([A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D])\b"
)

# 2) Phone numbers (NANP with separators, international +CC, extensions)
RE_PHONE = re.compile(
    r"(?<![\w+])("
    r"(?:\+?1[ .-]?)?\(\d{3}\)[ .-]?\d{3}[ .-]\d{4}"
    r"|(?:\+?1[ .-])?\d{3}[.-]\d{3}[.-]\d{4}"
    r"|(?:\+?1 )?\d{3} \d{3} \d{4}"
    r"|\+(?:[2-9]\d{0,2})[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}"
    r")(?:\s?(?:x|ext\.?|extension)\s?\d{1,5})?(?![\w])"
)
RE_PHONE_CTX = re.compile(
    r"(?i:\b(?:phone|tel|telephone|mobile|cell|home|work|fax|contact(?: no\.?| number)?)(?: no\.?| number| #)?)"
    r"\s*[:#]\s*(\+?\d[\d ()\-.]{8,18}\d)"
)

# 3) Email
RE_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12})(?![A-Za-z0-9._%+-])"
)

# 4) Payment cards (4-4-4-4, Amex 4-6-5, contiguous 13–19 digits checked with Luhn)
RE_CARD = re.compile(
    r"(?<!\d)("
    r"(?:\d{4}|\*{4}|X{4})([- ])(?:\d{4}|\*{4}|X{4})\2(?:\d{4}|\*{4}|X{4})\2\d{4}"
    r"|3[47]\d{2}([- ])\d{6}\3\d{5}"
    r"|\d{13,19}"
    r")(?!\d)"
)

# 5) Bank accounts (context words) + IBAN
RE_ACCOUNT_CTX = re.compile(
    r"(?i:\b(?:bank\s+)?(?:account|acct\.?|routing|ABA|sort\s+code|checking|savings)"
    r"(?:\s+(?:no\.?|number|num\.?|#))?)"
    r"\s*[:#]?\s*((?:\d[ -]?){5,19}\d|\*{2,}\d{2,6})(?![\d])"
)
RE_IBAN = re.compile(
    r"\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b"
)

# 6) Government / institutional identifiers (context-based) + Medicare MBI + EIN
RE_ID_CTX = re.compile(
    r"(?i:\b(?:passport|driver'?s?\s+licen[cs]e|DL|licen[cs]e|state\s+ID|MRN|medical\s+record|"
    r"case|client|member|patient|policy|claim|medicaid|medicare|student|employee|badge|"
    r"green\s+card|A-?number|alien|visa|EIN|tax\s+ID|TIN|NHS)"
    r"(?:\s+(?:no\.?|number|num\.?|#|ID))?)"
    r"\s*[:#]\s*([A-Z0-9][A-Z0-9-]{3,19})(?![A-Za-z0-9])"
)
RE_MBI = re.compile(
    r"\b(\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2})\b"
)

# 7) Date of birth (context words only — ordinary dates stay visible)
MONTHS = r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
DATE_BODY = (
    r"(?:\d{1,2}[/.-]\d{1,2}[/.-](?:19|20)?\d{2}"
    r"|(?:19|20)\d{2}-\d{1,2}-\d{1,2}"
    rf"|{MONTHS}\.?[ \t]+\d{{1,2}}(?:st|nd|rd|th)?,?[ \t]+(?:19|20)\d{{2}}"
    rf"|\d{{1,2}}(?:st|nd|rd|th)?[ \t]+{MONTHS}\.?,?[ \t]+(?:19|20)\d{{2}})"
)
RE_BIRTH_CTX = re.compile(
    r"(?i:\b(?:DOB|D\.O\.B\.?|date\s+of\s+birth|birth\s*date|birthday|born(?:\s+on)?))"
    rf"[ \t]*[:\-]?[ \t]*({DATE_BODY})"
)

# 8) Street addresses (US style + PO Box) and labelled addresses
STREET_SUFFIX = (
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Place|Pl|Way|"
    r"Terrace|Ter|Circle|Cir|Parkway|Pkwy|Highway|Hwy|Square|Sq|Trail|Trl|Loop|Row|Close|Crescent|Cres)"
)
US_STATES = (
    r"(?:AL|AK|AZ|AR|CA|CO|CT|DE|DC|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|"
    r"NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|PR)"
)
RE_ADDRESS_FULL = re.compile(
    r"(?<![\w])("
    r"\d{1,6}[A-Za-z]?[ \t]+(?:(?:N|S|E|W|North|South|East|West)\.?[ \t]+)?"
    r"(?:[A-Z0-9][A-Za-z0-9'.-]*[ \t]+){0,4}"
    rf"{STREET_SUFFIX}(?![A-Za-z])\.?"
    r"(?:[ \t]+(?:N|S|E|W|NE|NW|SE|SW)(?![A-Za-z])\.?)?"
    r"(?:,?[ \t]*(?:Apt|Apartment|Unit|Suite|Ste|Fl|Floor|Room|Rm|#)\.?[ \t]*#?[A-Za-z0-9-]+)?"
    r"(?:,[ \t]*[A-Z][A-Za-z.'-]+(?:[ \t]+[A-Z][A-Za-z.'-]+){0,3})?"
    rf"(?:,?[ \t]+{US_STATES}(?![A-Za-z]))?"
    r"(?:[ \t]+\d{5}(?:-\d{4})?)?"
    r"|P\.?[ \t]?O\.?[ \t]+Box[ \t]+\d{1,6}(?:,[ \t]*[A-Z][A-Za-z.'-]+(?:[ \t]+[A-Z][A-Za-z.'-]+){0,3})?"
    rf"(?:,?[ \t]+{US_STATES}(?![A-Za-z]))?(?:[ \t]+\d{{5}}(?:-\d{{4}})?)?"
    r")"
)
RE_ADDRESS_CTX = re.compile(
    r"(?i:\b(?:address|home\s+address|mailing\s+address|residence|resides\s+at|lives\s+at|current\s+address))"
    r"\s*[:\-]?\s*([^\n\r|;]{6,100})"
)
RE_UK_POSTCODE = re.compile(r"\b([A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2})\b")

# 9) URL / IPv4 / secrets
RE_URL = re.compile(
    r"(https?://[^\s<>\"'\]\)]+|www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s<>\"'\]\)]*)"
)
RE_IPV4 = re.compile(
    r"(?<!\d)((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?!\d)"
)
RE_SECRET = re.compile(
    r"\b(sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|"
    r"github_pat_[0-9A-Za-z_]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,})\b"
)

# 10) Personal names (labels, titles, "(age/gender)" hints, role nouns)
NAME_TOKEN = r"[A-Z](?:[a-z]*[A-Z][a-z]+|['’][A-Z][a-z]+|[a-z]+)(?:-[A-Z][a-z]+)?"
NAME_CORE = rf"{NAME_TOKEN}(?:[ \t]+[A-Z]\.?)?(?:[ \t]+{NAME_TOKEN}){{0,2}}"
NAME_LABELS = (
    r"(?:Name|Full\s+Name|First\s+Name|Last\s+Name|Client(?:\s+Name)?|Patient(?:\s+Name)?|Applicant|Resident|"
    r"Guardian|Parent|Caregiver|Emergency\s+Contact|Contact(?:\s+Person)?|Beneficiary|Account\s+Holder|"
    r"Payee|Recipient|Spouse|Partner|Mother|Father|Son|Daughter|Prepared\s+by|Case\s*worker|Social\s+Worker|"
    r"Referred\s+by|Interviewer|Signed|Signature|Tenant|Landlord|Student|Participant)"
)
RE_NAME_LABEL = re.compile(
    # "Applicant name:" and forms that put the value on the next line ("Name:\nRobert Miller")
    rf"(?i:\b{NAME_LABELS}(?:[ \t]+name)?)[ \t]*[:：][ \t]*(?:\r?\n[ \t]*)?({NAME_CORE})(?![A-Za-z])"
)
RE_NAME_TITLE = re.compile(
    rf"\b{TITLE_WORDS}\.?[ \t]+({NAME_CORE})(?![A-Za-z])"
)
RE_NAME_PAREN = re.compile(
    rf"\b({NAME_TOKEN}(?:[ \t]+{NAME_TOKEN}){{1,2}})[ \t]*\([ \t]*"
    r"(?:M|F|male|female|age[ \t]*\d{1,3}|\d{1,3}[ \t]*(?:y/?o|yrs?|years?(?:[ \t]+old)?)|\d{1,3}[ \t]*,[ \t]*[MF])\b"
)
RE_NAME_SUBJECT = re.compile(
    r"(?i:\b(?:client|patient|applicant|resident|guardian|caregiver|participant|tenant|member|student|consumer|"
    r"daughter|son|wife|husband|mother|father|grandmother|grandfather|sister|brother))"
    rf"[ \t]+({NAME_TOKEN}(?:[ \t]+{NAME_TOKEN}){{1,2}})(?![A-Za-z])"
)


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(digits[::-1]):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _trim_name(candidate: str) -> str:
    """Drop trailing stop-words (e.g. 'Robert Miller Street' → 'Robert Miller')."""
    tokens = candidate.split()
    while tokens and tokens[-1].rstrip(".") in NAME_STOPWORDS:
        tokens.pop()
    return " ".join(tokens)


def _is_likely_name(candidate: str, allow_single: bool = False) -> bool:
    tokens = [t.rstrip(".") for t in candidate.split()]
    if not tokens:
        return False
    if not allow_single and len(tokens) < 2:
        return False
    if any(t in NAME_STOPWORDS for t in tokens):
        return False
    real = [t for t in tokens if len(t) > 1]
    return bool(real) and all(len(t) <= 20 for t in real)


@dataclass
class Span:
    start: int
    end: int
    text: str
    category: str
    source: str = "rule"
    confidence: float = 0.95
    custom_replacement: Optional[str] = None


# ── Rule + context detection ─────────────────────────────────────────────────

def detect_with_rules(
    text: str,
    enabled_categories: Optional[List[str]] = None,
    custom_terms: Optional[List[str]] = None,
) -> List[Span]:
    enabled = set(enabled_categories or DEFAULT_ENABLED_CATEGORIES)
    spans: List[Span] = []

    def add(start: int, end: int, cat: str, conf: float = 0.96, source: str = "rule") -> None:
        if cat not in enabled or end <= start:
            return
        snippet = text[start:end]
        if not snippet.strip():
            return
        spans.append(Span(start=start, end=end, text=snippet, category=cat, source=source, confidence=conf))

    # 1. SSN / ITIN / SIN / NI number
    if "ssn" in enabled:
        for m in RE_SSN.finditer(text):
            add(m.start(1), m.end(1), "ssn", 0.97)
        for m in RE_SSN_CTX.finditer(text):
            add(m.start(1), m.end(1), "ssn", 0.98)
        for m in RE_UK_NINO.finditer(text):
            add(m.start(1), m.end(1), "ssn", 0.9)

    # 2. API keys / tokens
    if "secret" in enabled:
        for m in RE_SECRET.finditer(text):
            add(m.start(1), m.end(1), "secret", 0.98)

    # 3. Email
    if "private_email" in enabled:
        for m in RE_EMAIL.finditer(text):
            add(m.start(1), m.end(1), "private_email", 0.99)

    # 4. Phone numbers
    if "private_phone" in enabled:
        for m in RE_PHONE.finditer(text):
            raw = m.group(0)
            if len(re.sub(r"\D", "", raw)) >= 10:
                add(m.start(), m.end(), "private_phone", 0.96)
        for m in RE_PHONE_CTX.finditer(text):
            digits = re.sub(r"\D", "", m.group(1))
            if 10 <= len(digits) <= 15:
                add(m.start(1), m.end(1), "private_phone", 0.95)

    # 5. Payment cards
    if "card_number" in enabled:
        for m in RE_CARD.finditer(text):
            raw = m.group(1)
            digits = re.sub(r"\D", "", raw)
            masked = "*" in raw or "X" in raw
            if masked or _luhn_valid(digits):
                add(m.start(1), m.end(1), "card_number", 0.95)

    # 6. Bank accounts
    if "account_number" in enabled:
        for m in RE_ACCOUNT_CTX.finditer(text):
            raw = m.group(1).rstrip(" -")
            add(m.start(1), m.start(1) + len(raw), "account_number", 0.95)
        for m in RE_IBAN.finditer(text):
            compact = m.group(1).replace(" ", "")
            if 15 <= len(compact) <= 34:
                add(m.start(1), m.end(1), "account_number", 0.93)

    # 7. IDs: passport, driver's licence, MRN, case no., Medicare MBI, EIN …
    if "id_number" in enabled:
        for m in RE_ID_CTX.finditer(text):
            val = m.group(1)
            if any(ch.isdigit() for ch in val):
                add(m.start(1), m.end(1), "id_number", 0.94)
        for m in RE_MBI.finditer(text):
            add(m.start(1), m.end(1), "id_number", 0.9)

    # 8. Date of birth
    if "birth_date" in enabled:
        for m in RE_BIRTH_CTX.finditer(text):
            add(m.start(1), m.end(1), "birth_date", 0.95)

    # 9. Addresses
    if "private_address" in enabled:
        for m in RE_ADDRESS_FULL.finditer(text):
            addr = m.group(1).rstrip(".,;)| ")
            add(m.start(1), m.start(1) + len(addr), "private_address", 0.93)
        for m in RE_ADDRESS_CTX.finditer(text):
            raw = m.group(1).strip()
            # Cut the tail where another labelled field starts on the same line
            cut = re.split(
                r"(?i)\s+(?:phone|tel|mobile|cell|email|e-mail|dob|ssn|name)\s*[:#]|\s+/\s+|\.\s",
                raw,
            )[0].strip().rstrip(".,;")
            if len(cut) >= 6 and re.search(r"\d", cut) and ("," in cut or re.search(STREET_SUFFIX, cut)):
                s = text.find(cut, m.start(1))
                if s != -1:
                    add(s, s + len(cut), "private_address", 0.9)
        for m in RE_UK_POSTCODE.finditer(text):
            add(m.start(1), m.end(1), "private_address", 0.82)

    # 10. URL / IPv4
    if "private_url" in enabled:
        for m in RE_URL.finditer(text):
            url = m.group(1).rstrip(".,;)")
            add(m.start(1), m.start(1) + len(url), "private_url", 0.95)
        for m in RE_IPV4.finditer(text):
            add(m.start(1), m.end(1), "private_url", 0.9)

    # 11. Names (labels, titles, context) + consistent re-detection of the same person
    if "private_person" in enabled:
        found_names: set[str] = set()
        for pattern, conf, allow_single in (
            (RE_NAME_LABEL, 0.95, True),
            (RE_NAME_TITLE, 0.94, True),
            (RE_NAME_PAREN, 0.92, False),
            (RE_NAME_SUBJECT, 0.9, False),
        ):
            for m in pattern.finditer(text):
                cand = _trim_name(m.group(1))
                if cand and _is_likely_name(cand, allow_single=allow_single):
                    add(m.start(1), m.start(1) + len(cand), "private_person", conf)
                    found_names.add(cand)
        # Same full name, plus each first/last name token, anywhere else in the document
        variants: set[str] = set()
        for name in found_names:
            variants.add(name)
            for tok in name.split():
                tok = tok.rstrip(".")
                if len(tok) >= 3 and tok not in NAME_STOPWORDS:
                    variants.add(tok)
        for variant in sorted(variants, key=len, reverse=True):
            for m in re.finditer(rf"(?<![A-Za-z]){re.escape(variant)}(?![A-Za-z])", text):
                add(m.start(), m.end(), "private_person", 0.9)

    # 12. Custom always-redact terms
    if "custom" in enabled and custom_terms:
        for term in custom_terms:
            t = term.strip()
            if len(t) < 2:
                continue
            for m in re.finditer(re.escape(t), text):
                add(m.start(), m.end(), "custom", 1.0, source="custom")

    return spans


# ── Overlap merging and allow-list filtering ─────────────────────────────────

CATEGORY_PRIORITY = {
    "manual": 110,
    "custom": 100,
    "ssn": 95,
    "secret": 92,
    "private_email": 90,
    "card_number": 88,
    "id_number": 86,
    "private_phone": 85,
    "account_number": 80,
    "private_address": 78,
    "birth_date": 74,
    "private_url": 70,
    "private_person": 65,
}


def merge_spans(
    spans: List[Span],
    allow_terms: Optional[List[str]] = None,
) -> List[Span]:
    allow_set = {t.strip() for t in (allow_terms or []) if t.strip()}
    filtered = [s for s in spans if s.source == "manual" or s.text.strip() not in allow_set]
    if not filtered:
        return []

    # Priority: manual first, then category priority, longer span, confidence, position
    ranked = sorted(
        filtered,
        key=lambda s: (
            -(1 if s.source == "manual" else 0),
            -CATEGORY_PRIORITY.get(s.category, 50),
            -(s.end - s.start),
            -s.confidence,
            s.start,
        ),
    )

    accepted: List[Span] = []
    for cand in ranked:
        overlaps = any(not (cand.end <= a.start or cand.start >= a.end) for a in accepted)
        if not overlaps:
            accepted.append(cand)

    accepted.sort(key=lambda s: s.start)
    return accepted


# ── Replacement strings (4 styles) ───────────────────────────────────────────

def _mask_word(word: str) -> str:
    if len(word) <= 1:
        return "*"
    return word[0] + "*" * (len(word) - 1)


def _partial_mask(text: str, category: str) -> str:
    s = text.strip()
    if category == "private_person":
        return " ".join(_mask_word(t) for t in s.split())
    if category in ("private_phone", "ssn", "account_number", "card_number", "id_number"):
        # Keep only the last 4 characters (the "last four" convention)
        digits_seen = 0
        out = []
        for ch in reversed(s):
            if ch.isalnum():
                digits_seen += 1
                out.append(ch if digits_seen <= 4 else "*")
            else:
                out.append(ch)
        return "".join(reversed(out))
    if category == "private_email" and "@" in s:
        user, domain = s.split("@", 1)
        return user[:1] + "*" * max(3, len(user) - 1) + "@" + domain
    if category == "private_address":
        if "," in s:
            street, rest = s.split(",", 1)
            return "*" * min(12, max(4, len(street))) + "," + re.sub(r"\d", "*", rest)
        return "*" * min(16, max(4, len(s)))
    if category == "birth_date":
        return re.sub(r"\d", "*", s)
    if len(s) <= 3:
        return "*" * len(s)
    return s[:2] + "*" * max(2, len(s) - 3) + s[-1:]


def format_replacement(
    original: str,
    category: str,
    style: str,
    index_for_cat: int,
) -> str:
    meta = CATEGORY_META.get(category, {"tag": "REDACTED"})
    tag = meta["tag"]
    if style == "tag":
        return f"[{tag}_{index_for_cat}]"
    if style == "block":
        length = max(3, min(10, len(original.strip())))
        return "█" * length
    if style == "asterisk":
        length = max(3, min(10, len(original.strip())))
        return "*" * length
    if style == "partial":
        return _partial_mask(original, category)
    return f"[{tag}_{index_for_cat}]"


# ── Unified analyse + mask entry point ───────────────────────────────────────

def analyze_and_mask(
    text: str,
    engine: str = "fast",
    mode: str = "both",
    style: str = "tag",
    enabled_categories: Optional[List[str]] = None,
    custom_terms: Optional[List[str]] = None,
    allow_terms: Optional[List[str]] = None,
    disabled_span_ids: Optional[List[Union[int, str]]] = None,
    manual_spans: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Detect PII in text and return it in one of three output modes (redact / show / both).
    Spans the user selected by hand (manual_spans) always win.
    """
    enabled = set(enabled_categories or DEFAULT_ENABLED_CATEGORIES)
    spans = detect_with_rules(text, enabled_categories=list(enabled), custom_terms=custom_terms)

    # Spans the user dragged over in the review pane
    for ms in manual_spans or []:
        try:
            ms_start = int(ms.get("start", -1))
            ms_end = int(ms.get("end", -1))
        except (TypeError, ValueError):
            continue
        if 0 <= ms_start < ms_end <= len(text):
            snippet = text[ms_start:ms_end]
            if snippet.strip():
                cat = str(ms.get("category") or "custom")
                if cat not in CATEGORY_META:
                    cat = "custom"
                custom_rep = str(ms.get("replacement") or "").strip() or None
                spans.append(
                    Span(
                        start=ms_start,
                        end=ms_end,
                        text=snippet,
                        category=cat,
                        source="manual",
                        confidence=1.0,
                        custom_replacement=custom_rep,
                    )
                )

    merged = merge_spans(spans, allow_terms=allow_terms)
    # Span IDs are their text position ("start-end"), not their list index: adding a manual
    # mask earlier in the text must never shift an "unmask" onto a different detection.
    disabled_set = {str(x) for x in (disabled_span_ids or [])}

    # Same (category, value) → same token, so the masked text stays coherent
    cat_counters: Dict[str, int] = {}
    value_to_replacement: Dict[Tuple[str, str], str] = {}
    entities: List[Dict[str, Any]] = []

    for sp in merged:
        span_id = f"{sp.start}-{sp.end}"
        if sp.custom_replacement:
            replacement = sp.custom_replacement
        else:
            key = (sp.category, sp.text)
            if key not in value_to_replacement:
                cat_counters[sp.category] = cat_counters.get(sp.category, 0) + 1
                value_to_replacement[key] = format_replacement(
                    sp.text, sp.category, style, cat_counters[sp.category]
                )
            replacement = value_to_replacement[key]
        meta = CATEGORY_META.get(sp.category, {"label": sp.category, "tag": "REDACTED", "color": "custom"})
        entities.append(
            {
                "id": span_id,
                "start": sp.start,
                "end": sp.end,
                "text": sp.text,
                "category": sp.category,
                "label": meta["label"],
                "color": meta["color"],
                "replacement": replacement,
                "source": sp.source,
                "confidence": sp.confidence,
                "active": span_id not in disabled_set,
            }
        )

    out_parts: List[str] = []
    cursor = 0
    mapping: List[Dict[str, str]] = []
    seen_map: set[Tuple[str, str]] = set()
    category_counts: Dict[str, int] = {}

    for ent in entities:
        if ent["active"]:
            category_counts[ent["category"]] = category_counts.get(ent["category"], 0) + 1
            out_parts.append(text[cursor : ent["start"]])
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
    out_parts.append(text[cursor:])

    return {
        "engine_requested": engine,
        "engine_used": "fast",
        "engine_notice": None,
        "mode": mode,
        "style": style,
        "original_text": text,
        "masked_text": "".join(out_parts),
        "entities": entities,
        "mapping": mapping,
        "summary": {
            "total_detected": len(entities),
            "active_masked": sum(1 for e in entities if e["active"]),
            "excluded": sum(1 for e in entities if not e["active"]),
            "by_category": category_counts,
        },
    }


def restore_text(masked_text: str, mapping: List[Dict[str, str]]) -> str:
    """Reverse the masking locally using the mapping table."""
    result = masked_text
    # Longest tokens first so [PERSON_1] never eats part of [PERSON_10]
    ordered = sorted(mapping, key=lambda m: -len(m.get("token", "")))
    for item in ordered:
        token = item.get("token", "")
        original = item.get("original", "")
        if token and original:
            result = result.replace(token, original)
    return result
