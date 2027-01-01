"""Hide sensitive numbers before text leaves the app (e.g. to the AI model).

Masking is pattern-based. It reduces exposure but cannot catch everything,
so the UI still tells users not to paste personal data.
"""
import hashlib
import re

from .indicators import ACCOUNT_RE, PHONE_RE, UTR_RE, clean

_EN = r"\b(?:otp|one[\s-]*time[\s-]*password|passcode|verification\s+code|code|pin)\b"
_HI = r"(?:ओटीपी|पिन|कोड)"  # Devanagari: \b does not work around vowel signs
_KEYWORDS = rf"(?:{_EN}|{_HI})"

# OTP/PIN: a 4-8 digit number with a keyword before OR after it, in English or Hindi.
_OTP_AFTER = re.compile(rf"(?i)({_KEYWORDS}[^\d]{{0,30}})(\d{{4,8}}|\d(?:[ -]\d){{3,7}}|\d{{2,3}}(?:[ -]\d{{2,3}}){{1,2}})(?!\d)")
_OTP_BEFORE = re.compile(rf"(?i)(?<!\d)(\d{{4,8}})(?!\d)(?=[^\d]{{0,30}}{_KEYWORDS})")
_CVV = re.compile(r"(?i)(\bcvv\b[^\d\n]{0,15})(\d{3,4})(?!\d)")
_PASSWORD = re.compile(r"(?i)(\b(?:password|passwd|pwd|पासवर्ड)\b\s{0,5}[:=\-]?\s{0,5})(\S+)")
_CARD = re.compile(r"(?<!\d)(?:\d[ .-]?){12,18}\d(?!\d)")
_AADHAAR = re.compile(r"(?<!\d)\d{4}[ .-]?\d{4}[ .-]?\d{4}(?!\d)")
_ACCOUNT = re.compile(r"(?i)(\b(?:a/?c|acct|account)(?:\s{0,5}(?:no|number))?\.?\s{0,5}[:#-]?\s{0,5})(\d{9,18})(?!\d)")
_PAN = re.compile(r"\b(?:[A-Za-z]{5}\d{4}[A-Za-z]|[A-Z]{5}[ -]\d{4}[ -]?[A-Z])\b")


def text_key(text):
    """Cache key: SHA-256 of the stripped text."""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def _mask_account(m):
    part = m.lastgroup
    return m[0][:m.start(part) - m.start()] + "[ACCOUNT_NUMBER]" + m[0][m.end(part) - m.start():]


def mask_sensitive(text):
    """Return (masked_text, counts) with OTPs, card/Aadhaar/account numbers,
    phone numbers, PAN, CVV and passwords replaced by placeholders."""
    counts = {}
    out = clean(text)

    def sub(pattern, repl, name):
        nonlocal out
        out, n = pattern.subn(repl, out)
        if n:
            counts[name] = counts.get(name, 0) + n

    sub(_PASSWORD, lambda m: m.group(1) + "[PASSWORD]", "Passwords")
    sub(_CVV, lambda m: m.group(1) + "[CVV]", "CVV codes")
    sub(_OTP_AFTER, lambda m: m.group(1) + "[OTP]", "OTP / PIN codes")
    sub(_OTP_BEFORE, "[OTP]", "OTP / PIN codes")
    sub(UTR_RE, lambda m: m.group(0)[:m.start("utr") - m.start()] + "[UTR]", "Transaction references")
    sub(ACCOUNT_RE, _mask_account, "Account numbers")
    sub(_ACCOUNT, lambda m: m.group(1) + "[ACCOUNT_NUMBER]", "Account numbers")
    sub(_CARD, "[CARD_NUMBER]", "Card-like numbers")
    sub(_AADHAAR, "[AADHAAR]", "Aadhaar-like numbers")
    sub(PHONE_RE, "[PHONE]", "Phone numbers")
    sub(_PAN, "[PAN]", "PAN numbers")
    return out, counts
