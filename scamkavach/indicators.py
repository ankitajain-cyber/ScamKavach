"""Extract the details that can connect one scam to another.

Patterns accept the ways scammers hide numbers: spaces between digits
("9 8 7 6 ..."), Devanagari digits (९८७६...), letters for digits ("98765O43l0"),
"name(at)bank" and links without http://. Extracted numbers use plain digits.

Anyone can paste 200,000 characters, so every pattern must take time in proportion to the length:
start at the beginning of a word, and put a limit on repeats inside repeats.
"""
import re
import unicodedata

MAX_PER_TYPE = 100      # keeps one huge paste from flooding the page and the database

_INVISIBLE = re.compile("[\u00ad\u200b\u2060\ufeff]+")
# these are needed in some Indian scripts and right-to-left text, so they are removed only between digits
_INVISIBLE_IN_NUMBER = re.compile("(?<=\\d)[\u200c-\u200f\u202a-\u202e\u2066-\u2069]+(?=\\d)")
_OTHER_DIGIT = re.compile(r"[^\D0-9]")


def clean(text: str) -> str:
    """Remove invisible characters and turn digits of any script into 0-9."""
    text = _INVISIBLE_IN_NUMBER.sub("", _INVISIBLE.sub("", text or ""))
    return _OTHER_DIGIT.sub(lambda m: str(unicodedata.decimal(m[0])), text)


URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co)/[^\s<>\"']+",
    re.I,
)
# Links without http://. Endings that are also words ("paid.in cash") need a path, hyphen or digit as well.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_START = r"(?<![\w@./:-])"
_BARE = rf"(?:{_LABEL}\.){{1,10}}"
_PATH = r"(?:/[^\s<>\"']*)?(?![\w@-])"
BARE_URL_RE = re.compile(
    rf"{_START}{_BARE}(?:com|net|org|xyz|icu|buzz|example){_PATH}"
    rf"|{_START}(?=[a-z0-9.-]{{0,253}}[-/0-9])(?=[a-z0-9.-]{{0,253}}[a-z]{{3}}){_BARE}(?:in|info|top|online|site|shop|club|live|app|link|click|vip|co|io|me){_PATH}", re.I)
_BRACKET_AT = re.compile(r"\s?[(\[{]\s?at\s?[)\]}]\s?", re.I)
_BRACKET_DOT = re.compile(r"\s?[(\[{]\s?(?:dot|\.)\s?[)\]}]\s?", re.I)
# "UPI name at bank": only after the word UPI, and only when the name or the bank part looks like a real UPI ID
_SPOKEN_UPI = re.compile(r"\bupi\b(?:\s*(?:id|is|hai|[:=-]))*\s*(?P<name>[\w.-]{2,})\s+at\s+(?P<bank>[a-z]{2,})\b(?!\.[a-z])", re.I)
_UPI_BANKS = set("okaxis oksbi okicici okhdfcbank ybl ibl axl paytm ptsbi ptyes ptaxis pthdfc apl yapl upi sbi "
                 "hdfcbank icici axisbank kotak barodampay pnb cnrb fbl airtel freecharge".split())
EMAIL_RE = re.compile(r"(?<![\w.\-])[\w.\-]+@[\w\-]+\.[\w.\-]+")
UPI_RE = re.compile(r"(?<![\w.\-])[.\-]*(?P<upi>\b[\w.\-]{2,}@[a-z]{2,})(?!\w|\.[a-z])", re.I)

# Indian mobile numbers: 9876543210, 98765 43210, (98765) 43210, 987.654.3210, 9876 543 210 or 9 8 7 6 5 4 3 2 1 0.
# In Python, \d also matches Devanagari digits.
_M = "[6-9६-९]"
_GAP = r"\)?[\s.*_-]{0,3}"
_SEP = r"[ .*_-]"
PHONE_RE = re.compile(
    rf"(?<!\d)(?:(?:\+|00)?(?:91|९१)[\s-]?|[0०])?"
    rf"(?:{_M}\d{{4}}{_GAP}\d{{5}}|{_M}\d\d{_SEP}\d{{3}}{_SEP}\d{{4}}|{_M}\d{{3}}{_SEP}\d{{3}}{_SEP}\d{{3}}|{_M}(?:[ .-]\d){{9}})(?!\d)"
    r"|(?<!\w)(?:\+?91[\s-]?|0)?[6-9][\dOoIl]{4}[\s-]?[\dOoIl]{5}(?!\w)")      # O for 0, l or I for 1

# Bank accounts have no fixed format, so a number only counts next to words that say what it is.
# After just a bank name or "transfer to" it needs 11+ digits and must not look like a phone or helpline.
_ACCOUNT_NO = r"\d(?:[ -]?\d){8,17}(?![ -]?\d)"
ACCOUNT_RE = re.compile(
    r"(?:\b(?:a/?c|acct|account|khata)\b|खाता|खाते|अकाउंट)"
    r"(?:[ \t]*(?:\b(?:no|number|num|sankhya|is|hai)\b|नंबर|संख्या|है|[.:#=-]))*[ \t]*"
    rf"(?P<before>{_ACCOUNT_NO})"
    rf"|(?<!\d)(?P<ifsc>{_ACCOUNT_NO})[ \t,;.(]*(?:\bwith\b[ \t]*)?\bifsc\b"
    r"|\b(?:(?:sbi|hdfc|icici|axis|pnb|kotak|canara|bob|boi|idfc|idbi|indusind|union|yes)(?:[ \t]+bank)?|(?:transfer|send|deposit)(?:[ \t]+(?:money|it|rs\.?[ \t]*[\d,]+))?[ \t]+(?:to|in|into))"
    r"[ \t:.-]*(?P<loose>(?!1800|1860|91[ -]?[6-9]|0[6-9]\d{9}(?!\d))\d(?:[ -]?\d){10,17}(?![ -]?\d))", re.I)

# UTR: 12 digits for UPI and IMPS, 16 characters for NEFT, 22 for RTGS. Needs a word such as "UTR" before it.
UTR_RE = re.compile(
    r"\b(?:utr|rrn|upi[ \t]*ref(?:erence)?|(?:transaction|txn|payment|imps|neft|rtgs)[ \t]*(?:ref(?:erence)?|id|no|number)|ref(?:erence)?[ \t]*(?:no|number))\b"
    r"(?:[ \t]*(?:\b(?:no|number|id|is|hai)\b|[.:#=-]))*[ \t]*"
    r"(?P<utr>[A-Z]{4}[A-Z0-9]{18}|[A-Z]{4}[A-Z0-9]{12}|\d{12})(?![A-Z0-9])", re.I)


def plain_digits(text: str) -> str:
    """Turn Devanagari digits into 0-9; everything else is unchanged."""
    return (text or "").translate({0x0966 + i: str(i) for i in range(10)})


def _phone(found: str) -> str:
    return plain_digits(found).replace(")", "").translate(str.maketrans("OoIl", "0011"))


def _unique(items):
    seen = {}
    for item in items:
        item = item.strip().rstrip(".,;:)")
        if item:
            seen.setdefault(item)
            if len(seen) == MAX_PER_TYPE:
                break
    return list(seen)


def extract_indicators(text):
    text = clean(text)
    clear = re.sub(r"(?i)\bhxxp", "http", _BRACKET_DOT.sub(".", _BRACKET_AT.sub("@", text)))
    found = list(EMAIL_RE.finditer(clear))
    emails = _unique(m[0] for m in found)
    email_at = {m.start() + m[0].index("@") for m in found}
    upi = [m["upi"] for m in UPI_RE.finditer(clear) if m.start("upi") + m["upi"].index("@") not in email_at]
    upi = _unique(upi + [f"{m['name']}@{m['bank']}" for m in _SPOKEN_UPI.finditer(clear)
                         if re.search(r"[\d.]", m["name"]) or m["bank"].lower() in _UPI_BANKS])
    links = URL_RE.findall(clear)
    links = _unique(links + BARE_URL_RE.findall(URL_RE.sub(" ", clear)))

    utrs, accounts = [], []

    def take_utr(m):
        if not any(c.isdigit() for c in m["utr"]):
            return m[0]
        utrs.append(plain_digits(m["utr"]).upper())
        return " " * len(m[0])

    def take_account(m):
        accounts.append(re.sub(r"\D", "", plain_digits(m[m.lastgroup])))
        return " " * len(m[0])

    numbers = ACCOUNT_RE.sub(take_account, UTR_RE.sub(take_utr, text))
    # search for phones only in what is left, so an account number is not also read as a phone
    return {
        "Links": links,
        "Phone numbers": _unique(_phone(p) for p in PHONE_RE.findall(numbers) if sum(c.isdigit() for c in p) >= 3),
        "UPI IDs": upi,
        "Emails": emails,
        "Bank accounts": _unique(accounts),
        "UTRs": _unique(utrs),
    }


_ANY_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+"
                      r"|(?<![\w.-])[\w.-]+\.(?:com|in|xyz|net|org|info|top|link|ly|co|io|app|online|site)\b[^\s<>\"']*")


def defang(text: str) -> str:
    """Make links unclickable the way analysts do: hxxps://bad[.]example"""
    return _ANY_URL.sub(lambda m: re.sub(r"(?i)^http", "hxxp", m[0]).replace(".", "[.]"), text or "")
