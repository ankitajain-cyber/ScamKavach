"""Transparent rule-based checks for common Indian scam patterns (English, Hindi, Hinglish).

Each rule: (name, points, patterns, exclusions). A rule fires once if any pattern
matches the lowercased text and no exclusion matches in the same sentence, so a
harmless sentence added at the end cannot switch a rule off. Scores add up to 100 max.
"""
import re

RULES = [
    ("Contains a link", 15,
     [r"https?://", r"www\.", r"\b(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co)/",
      r"(?<![\w-])[\w-]+\.(?:xyz|top|link|click|online|site|info|shop|live|app)\b"], []),
    ("Asks for OTP / PIN / CVV", 25,
     [r"\b(?:send|share|tell|give|forward|bata\w*|bhej\w*|de\s?do)\b[^.\n]{0,40}\b(?:otp|pin|cvv|code)\b",
      r"\b(?:otp|pin|cvv)\b[^.\n]{0,40}\b(?:send|share|tell|bata\w*|bhej\w*|de\s?do|reply)\b",
      r"(?:ओटीपी|पिन|\botp\b)[^।\n]{0,30}(?:भेज|बता|शेयर)", r"\bcvv\b"],
     [r"(?:do not|don'?t|never)\s+share", r"किसी के साथ साझा न", r"किसी को न बताएं[^।]*ओटीपी"]),
    ("Urgency", 15,
     [r"\burgent", r"\bimmediately\b", r"\bright now\b", r"\bwithin (?:\d+|24|30) (?:hours|minutes|mins)\b",
      r"\btonight\b", r"\btoday itself\b", r"\blast (?:chance|warning)\b", r"\babhi\b", r"\bturant\b",
      r"\bjaldi\b", "तुरंत", "अभी", "आज ही", "फौरन", "आखिरी चेतावनी", "आज रात"], []),
    ("Fake authority", 20,
     [r"\bcbi\b", r"\bpolice\b", r"\brbi\b", r"\bcustoms\b", r"\bnarcotics\b", r"\btrai\b", r"\bsebi\b",
      r"\bincome tax\b", r"\bcyber ?(?:crime|cell)\b", r"\bsupreme court\b", r"\bed officer\b", r"\bfedex\b",
      "सीबीआई", "पुलिस", "आरबीआई", "कस्टम", "नारकोटिक्स", "अधिकारी बोल"], []),
    ("Threat / fear", 20,
     [r"\barrest", r"\bblock(?:ed)?\b", r"\bsuspend", r"\blegal action\b", r"\bwarrant\b", r"\bfreez",
      r"\bdisconnect", r"\bpenalty\b", r"band ho", r"\bcut (?:off|ho)", "गिरफ्तार", "ब्लॉक", "बंद हो", "जेल",
      "वारंट", "कट जाएगा", "फ्रीज"], []),
    ("Payment demand", 20,
     [r"\bfee\b", r"\btransfer\b", r"\bsend money\b", r"\brupay", r"\bpaise\b", r"\badvance\b",
      r"\bsecurity deposit\b", r"\bprocessing (?:fee|charge)\b", r"\bpay (?:rs|₹|inr)?\s?\d",
      "पैसे", "ट्रांसफर", "शुल्क", "जमा करें", "भुगतान करें"],
     [r"\bpay (?:on|via|through) the official", r"(?:bhai|yaar|didi|mummy|papa)\b"]),
    ("Secrecy / isolation", 15,
     [r"don'?t tell", r"do not tell", r"keep (?:this )?(?:secret|confidential)", r"kisi ko (?:na|mat) bata",
      r"\bdo not disconnect\b", r"\bstay on (?:the )?(?:video )?call\b",
      "किसी को न बताएं", "किसी को मत बताना", "गोपनीय"], []),
    ("Prize / lottery / refund bait", 20,
     [r"\blottery\b", r"\bprize\b", r"\bcongratulations\b", r"\bjeeta\b", r"\blucky draw\b", r"\bkbc\b",
      r"\brefund\b", r"\bcashback\b", r"\breward points?\b", "लॉटरी", "इनाम", "जीता", "रिफंड"],
     [r"\brefund (?:of rs\.? ?[\d,]+ )?(?:has been|was) (?:credited|processed) to your (?:original|source)"]),
    ("Asks for sensitive ID / KYC", 20,
     [r"\baadhaa?r\b", r"\bpan card\b", r"\bpan (?:is|not) linked\b", r"\bkyc\b", r"\bcard details\b",
      r"\bbank details\b", r"\bdebit card\b", "आधार", "केवाईसी", "बैंक डिटेल"],
     [r"successfully (?:updated|completed)", "सफलतापूर्वक"]),
    ("Digital arrest / courier scare", 25,
     [r"\bdigital arrest\b", r"\bparcel\b[^.\n]{0,60}\b(?:drugs?|illegal|seized|customs)", r"\bmoney laundering\b",
      r"\b(?:drugs?|ड्रग्स)\b", "डिजिटल अरेस्ट", "पार्सल"], []),
    ("Remote-access app or APK", 25,
     [r"\banydesk\b", r"\bteamviewer\b", r"\bquick ?support\b", r"\brustdesk\b", r"\.apk\b",
      r"\binstall (?:this|the) app\b", r"\bdownload (?:this|the) app\b"], []),
    ("Job / task scam", 20,
     [r"\bwork from home\b", r"\bpart[- ]time\b", r"\bearn (?:rs\.? ?|₹)?[\d,]+ (?:daily|per day|a day)\b",
      r"\bdaily earn", r"\b(?:like|subscribe to) (?:youtube )?videos\b", r"\bprepaid task\b", r"\btelegram\b",
      r"\bregistration fee\b", "घर बैठे"], []),
    ("Investment bait", 30,
     [r"\bguaranteed returns?\b", r"\bdouble (?:your )?money\b", r"\b\d{2,4}% (?:returns?|profit)\b",
      r"\bvip (?:group|ipo|tier)\b", r"\bcrypto\b", r"\btrading tips\b", r"\bget [\d,]+ in \d+ days\b",
      "पैसा डबल"], []),
    ("Fake buyer / seller (army, OLX)", 20,
     [r"\b(?:army|crpf|bsf|cisf|defen[cs]e)\b[^.\n]{0,60}\b(?:sell|selling|posted|transfer)", r"\bolx\b"], []),
    ("Utility disconnection threat", 20,
     [r"\belectricity\b[^.\n]{0,60}\bdisconnect", r"\bpower (?:cut|disconnection)\b", r"\bbijli\b[^.\n]{0,40}\b(?:kat|cut|band)",
      r"बिजली[^।\n]{0,40}(?:कट|काट|बंद)", "कनेक्शन कट"],
     [r"\bmaintenance\b"]),
]

_COMPILED = [(n, p, [re.compile(x) for x in pats], [re.compile(x) for x in excl]) for n, p, pats, excl in RULES]


# A full stop after "Rs" does not end a sentence.
_SENTENCE_END = re.compile(r"(?<!\brs)[.!?।]+(?=\s|$)|\n+")


def _sentences(text):
    """(start, end) of every sentence."""
    spans, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        spans.append((start, m.end()))
        start = m.end()
    return spans + [(start, len(text))]


def suspicious_part(text):
    """Only the sentences where a rule fires, or "" when none does."""
    parts = [text[a:b] for a, b in _sentences(text or "")]
    return " ".join(p.strip() for p in parts if check_rules(p)["hits"])


def _blank_excluded(text, spans, excludes):
    """Blank out the sentences that contain an exclusion, keeping every position the same."""
    kept = [" " * (b - a) if any(e.search(text, a, b) for e in excludes) else text[a:b] for a, b in spans]
    return "".join(kept)


def check_rules(text):
    lowered = (text or "").lower()
    spans = _sentences(lowered)
    hits, score = [], 0
    for name, points, patterns, excludes in _COMPILED:
        searched = lowered
        if any(e.search(lowered) for e in excludes):
            searched = _blank_excluded(lowered, spans, excludes)
        for pattern in patterns:
            match = pattern.search(searched)
            if match:
                hits.append((name, match.group(0)))
                score += points
                break
    return {"score": min(score, 100), "hits": hits}
