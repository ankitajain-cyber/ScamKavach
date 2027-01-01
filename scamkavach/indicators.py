"""Extract the details that can connect one scam to another.

Patterns accept the ways scammers hide numbers: spaces between digits
("9 8 7 6 ...") and Devanagari digits (९८७६...). Extracted numbers use plain digits.
"""
import re

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co)/[^\s<>\"']+",
    re.I,
)
EMAIL_RE = re.compile(r"[\w.\-]+@[\w\-]+\.[\w.\-]+")
UPI_RE = re.compile(r"\b[\w.\-]{2,}@[a-z]{2,}(?!\w|\.[a-z])", re.I)

# Indian mobile numbers: 9876543210, 98765 43210, 987-654-3210, 9876 543 210 or 9 8 7 6 5 4 3 2 1 0.
# In Python, \d also matches Devanagari digits.
_M = "[6-9६-९]"
PHONE_RE = re.compile(
    rf"(?<!\d)(?:\+?(?:91|९१)[\s-]?|[0०])?"
    rf"(?:{_M}\d{{4}}[\s-]?\d{{5}}|{_M}\d\d[ -]\d{{3}}[ -]\d{{4}}|{_M}\d{{3}}[ -]\d{{3}}[ -]\d{{3}}|{_M}(?:[ .-]\d){{9}})(?!\d)")

# Bank accounts have no fixed format, so a number only counts next to words that say what it is.
_ACCOUNT_NO = r"\d(?:[ -]?\d){8,17}(?![ -]?\d)"
ACCOUNT_RE = re.compile(
    r"(?:\b(?:a/?c|acct|account|khata)\b|खाता|खाते|अकाउंट)"
    r"(?:[ \t]*(?:\b(?:no|number|num|sankhya|is|hai)\b|नंबर|संख्या|है|[.:#=-]))*[ \t]*"
    rf"(?P<before>{_ACCOUNT_NO})"
    rf"|(?<!\d)(?P<ifsc>{_ACCOUNT_NO})[ \t,;.(]*(?:\bwith\b[ \t]*)?\bifsc\b", re.I)

# UTR: 12 digits for UPI and IMPS, 16 characters for NEFT, 22 for RTGS. Needs a word such as "UTR" before it.
UTR_RE = re.compile(
    r"\b(?:utr|rrn|upi[ \t]*ref(?:erence)?|(?:transaction|txn|payment|imps|neft|rtgs)[ \t]*(?:ref(?:erence)?|id|no|number)|ref(?:erence)?[ \t]*(?:no|number))\b"
    r"(?:[ \t]*(?:\b(?:no|number|id|is|hai)\b|[.:#=-]))*[ \t]*"
    r"(?P<utr>[A-Z]{4}[A-Z0-9]{18}|[A-Z]{4}[A-Z0-9]{12}|\d{12})(?![A-Z0-9])", re.I)


def plain_digits(text: str) -> str:
    """Turn Devanagari digits into 0-9; everything else is unchanged."""
    return (text or "").translate({0x0966 + i: str(i) for i in range(10)})


def _unique(items):
    seen = []
    for item in items:
        item = item.strip().rstrip(".,;:)")
        if item and item not in seen:
            seen.append(item)
    return seen


def extract_indicators(text):
    text = text or ""
    emails = _unique(EMAIL_RE.findall(text))
    upi = [u for u in _unique(UPI_RE.findall(text)) if not any(u in e for e in emails)]
    links = _unique(URL_RE.findall(text))

    utrs, accounts, rest = [], [], text
    for m in UTR_RE.finditer(text):
        if any(c.isdigit() for c in m["utr"]):
            utrs.append(plain_digits(m["utr"]).upper())
            rest = rest[:m.start()] + " " * (m.end() - m.start()) + rest[m.end():]
    numbers = rest
    for m in ACCOUNT_RE.finditer(rest):
        accounts.append(re.sub(r"\D", "", plain_digits(m["before"] or m["ifsc"])))
        numbers = numbers[:m.start()] + " " * (m.end() - m.start()) + numbers[m.end():]
    # search for phones only in what is left, so an account number is not also read as a phone
    return {
        "Links": links,
        "Phone numbers": _unique(plain_digits(p) for p in PHONE_RE.findall(numbers)),
        "UPI IDs": upi,
        "Emails": emails,
        "Bank accounts": _unique(accounts),
        "UTRs": _unique(utrs),
    }
