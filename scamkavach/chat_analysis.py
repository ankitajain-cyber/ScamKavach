"""Conversation analysis: find how a scam unfolds across a WhatsApp/Telegram/SMS chat.

Pure functions, no Streamlit, so they can be tested on their own.

1. parse_chat() turns an export or pasted text into messages (time, sender, text).
2. analyze_chat() tags each message with scam stages, scores it with the rules and
   the offline model, works out who the likely scammer is, spots when the victim has
   already paid or shared an OTP, and builds a timeline of the kill chain.
"""
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from .indicators import extract_indicators
from .rules import check_rules

try:
    from . import offline_model
except Exception:  # model file missing: the analysis still works on rules
    offline_model = None

MAX_MESSAGES = 2000

# ---------------------------------------------------------------- parsing
_SYSTEM = re.compile(r"(?i)messages and calls are end-to-end encrypted|<media omitted>|this message was deleted|"
                     r"missed (?:voice|video) call|created group|added you|changed the subject|joined using")
_PATTERNS = [
    # WhatsApp iOS / Telegram desktop copy: [10/11/2026, 10:12:05] Name: text
    re.compile(r"^\[(?P<date>\d{1,4}[./-]\d{1,2}[./-]\d{1,4}),?\s+(?P<time>\d{1,2}:\d{2}(?::\d{2})?\s*(?:[ap]\.?m\.?)?)\]\s*(?P<sender>[^:]{1,60}?):\s?(?P<text>.*)$", re.I),
    # WhatsApp Android export: 10/11/26, 10:12 am - Name: text
    re.compile(r"^(?P<date>\d{1,4}[./-]\d{1,2}[./-]\d{1,4}),?\s+(?P<time>\d{1,2}:\d{2}(?::\d{2})?\s*(?:[ap]\.?m\.?)?)\s*[-–]\s*(?P<sender>[^:]{1,60}?):\s?(?P<text>.*)$", re.I),
    # Telegram export text: Name, [10.11.2026 10:12]: text
    re.compile(r"^(?P<sender>[^,\[\]:]{1,60}),\s*\[(?P<date>\d{1,4}[./-]\d{1,2}[./-]\d{1,4})\s+(?P<time>\d{1,2}:\d{2}(?::\d{2})?)\]:\s?(?P<text>.*)$", re.I),
    # Plain: Name: text   (a short sender label at the start of a line)
    re.compile(r"^(?P<sender>[A-Za-zऀ-ॿ][\w .'\-+()ऀ-ॿ]{0,30}?):\s+(?P<text>.+)$"),
]
_DATE_FORMATS = ["%d/%m/%Y", "%d/%m/%y", "%m/%d/%Y", "%m/%d/%y", "%Y-%m-%d", "%d.%m.%Y", "%d.%m.%y", "%d-%m-%Y", "%d-%m-%y"]


@dataclass
class Message:
    index: int
    sender: str
    text: str
    when: Optional[datetime] = None
    stages: List[int] = field(default_factory=list)
    stage_evidence: Dict[int, str] = field(default_factory=dict)
    rule_hits: List[tuple] = field(default_factory=list)
    model_prob: float = 0.0
    risk: int = 0
    compliance: List[str] = field(default_factory=list)


def _parse_time(date, time):
    if not date:
        return None
    t = re.sub(r"\s+", "", (time or "00:00")).lower().replace(".", "")
    tfmt = ("%I:%M:%S%p" if t.count(":") == 2 else "%I:%M%p") if t.endswith(("am", "pm")) else \
           ("%H:%M:%S" if t.count(":") == 2 else "%H:%M")
    for dfmt in _DATE_FORMATS:
        try:
            return datetime.strptime(f"{date} {t}", f"{dfmt} {tfmt}")
        except ValueError:
            continue
    return None


def parse_chat(raw: str) -> List[Message]:
    """Split a chat into messages. Lines that don't start a new message continue the previous one."""
    msgs: List[Message] = []
    for line in (raw or "").replace("‎", "").replace(" ", " ").splitlines():
        line = line.strip()
        if not line:
            continue
        m = None
        for pat in _PATTERNS:
            m = pat.match(line)
            if m:
                break
        if m:
            text = m.group("text").strip()
            if _SYSTEM.search(text) and len(text) < 80:
                continue
            gd = m.groupdict()
            msgs.append(Message(len(msgs), m.group("sender").strip(), text, _parse_time(gd.get("date"), gd.get("time"))))
        elif _SYSTEM.search(line):
            continue
        elif msgs:
            msgs[-1].text += "\n" + line
        else:
            msgs.append(Message(0, "Unknown", line))
        if len(msgs) >= MAX_MESSAGES:
            break
    return msgs


# ---------------------------------------------------------------- stages
STAGES = {
    1: ("Hook", "First contact that sets up a pretext: a greeting, a problem with an account, a parcel, an offer or a prize."),
    2: ("Fake authority", "Claims to be police, CBI, customs, a bank, TRAI, a court or a company official."),
    3: ("Fear and urgency", "Threats of arrest, blocking or penalties, and deadlines that leave no time to think."),
    4: ("Isolation and secrecy", "Tells the victim to stay on a call, keep it secret, or not tell family or the bank."),
    5: ("The ask", "Demands money, an OTP, card or bank details, ID documents, or installing an app."),
}
_STAGE_RULES = {
    "Fake authority": 2, "Threat / fear": 3, "Urgency": 3, "Utility disconnection threat": 3,
    "Digital arrest / courier scare": 3, "Secrecy / isolation": 4,
    "Payment demand": 5, "Asks for OTP / PIN / CVV": 5, "Asks for sensitive ID / KYC": 5, "Remote-access app or APK": 5,
    "Prize / lottery / refund bait": 1, "Job / task scam": 1, "Investment bait": 1, "Fake buyer / seller (army, OLX)": 1,
}
_STAGE_WORDS = {
    1: [r"\bdear (?:customer|citizen|user|sir|madam)\b", r"\bhello sir\b", r"\bthis is .{0,30}\bfrom\b", r"\byour (?:parcel|courier|package)\b",
        r"\byour (?:sim|number|account|card)\b", r"\bkyc\b", r"\bselected\b", r"\bcongratulations\b", r"\boffer\b", "आपका पार्सल", "आपका नंबर"],
    2: [r"\bofficer\b", r"\binspector\b", r"\bdepartment\b", r"\bfir\b", r"\bcase (?:no|number)\b", r"\bbank (?:manager|official)\b",
        r"\bcustomer care\b", r"\bheadquarters?\b", "अधिकारी", "इंस्पेक्टर", "विभाग"],
    3: [r"\bwill be (?:blocked|suspended|arrested|disconnected|closed)\b", r"\bwithin \d+ (?:minutes|hours)\b", r"\blast warning\b",
        r"\bnon[- ]?bailable\b", r"\bjail\b", "गिरफ्तार", "जेल", "तुरंत"],
    4: [r"\bvideo call\b", r"\bskype\b", r"\bdo not disconnect\b", r"\bdon'?t (?:tell|inform)\b", r"\bkeep (?:it|this) (?:secret|confidential)\b",
        r"\bstay in (?:the )?room\b", r"\balone\b", r"\bkisi ko mat\b", "किसी को न", "वीडियो कॉल"],
    5: [r"\b(?:pay|transfer|send|deposit)\b.{0,30}\b(?:rs|₹|inr|amount|money|fee|deposit)\b", r"\bupi\b", r"\bqr code\b", r"\brtgs\b|\bneft\b|\bimps\b",
        r"\b(?:share|send|tell)\b.{0,20}\b(?:otp|pin|cvv)\b", r"\b(?:install|download)\b.{0,20}\bapp\b", r"\bsafe custody\b",
        r"\baccount number\b", "भेजें", "ट्रांसफर", "जमा करें"],
}
# Signs the person being targeted has already complied: drives the "act now" advice.
_COMPLIANCE = [
    ("Money sent", r"(?i)\b(?:i(?:'ve| have)? (?:paid|sent|transferred)|payment (?:done|made|sent)|transferred|paid|bhej diya|kar diya|transfer kar|send kar diya)\b|भेज दिया|ट्रांसफर कर दिया|पेमेंट कर"),
    ("OTP or PIN shared", r"(?i)\b(?:otp|pin|code)\s*(?:is|hai|:)?\s*\d{4,8}\b|\b\d{4,8}\s*(?:is the|hai)\s*(?:otp|code)\b|ओटीपी\s*\d{4,8}"),
    ("App installed", r"(?i)\b(?:installed|downloaded|anydesk (?:code|id)|teamviewer id)\b"),
    ("Details shared", r"(?i)\b(?:my (?:aadhaar|pan|account number|card number)|aadhaar (?:no|number)\s*[:\-]?\s*\d)"),
]


def _tag(msg: Message):
    lowered = msg.text.lower()
    rules = check_rules(msg.text)
    msg.rule_hits = rules["hits"]
    for name, matched in rules["hits"]:
        st = _STAGE_RULES.get(name)
        if st:
            msg.stage_evidence.setdefault(st, matched)
    for st, pats in _STAGE_WORDS.items():
        if st in msg.stage_evidence:
            continue
        for p in pats:
            m = re.search(p, lowered)
            if m:
                msg.stage_evidence[st] = m.group(0)
                break
    msg.stages = sorted(msg.stage_evidence)
    msg.model_prob = offline_model.scam_probability(msg.text) if offline_model and offline_model.available() else 0.0
    msg.risk = max(round(0.6 * msg.model_prob * 100 + 0.4 * rules["score"]), rules["score"] if rules["score"] >= 60 else 0)
    msg.compliance = [name for name, p in _COMPLIANCE if re.search(p, msg.text)]
    # a single weak cue in an otherwise harmless message ("abhi", "offer") is not a scam stage
    if len(msg.stages) == 1 and msg.risk < 20:
        msg.stages, msg.stage_evidence = [], {}


def analyze_chat(raw: str, other_party: Optional[str] = None) -> dict:
    msgs = parse_chat(raw)
    for m in msgs:
        _tag(m)
    senders = Counter(m.sender for m in msgs)
    # likely scammer: the sender whose messages carry the most scam signal (unless the user picked one)
    signal = defaultdict(float)
    for m in msgs:
        signal[m.sender] += m.risk + 15 * len(m.stages)
    suspect = other_party if other_party in senders else (max(signal, key=signal.get) if signal else None)
    single_voice = len(senders) <= 1

    suspect_msgs = [m for m in msgs if m.sender == suspect or single_voice]
    victim_msgs = [m for m in msgs if not single_voice and m.sender != suspect]

    first_seen = {}
    for m in suspect_msgs:
        for st in m.stages:
            first_seen.setdefault(st, m)
    reached = sorted(first_seen)
    furthest = max(reached) if reached else 0

    compliance = []
    for m in victim_msgs:
        for c in m.compliance:
            compliance.append((c, m))
    # a victim's reply that contains digits after an OTP request also counts
    escalation_minutes = None
    times = [first_seen[s].when for s in reached if first_seen[s].when]
    if len(times) >= 2:
        escalation_minutes = round((max(times) - min(times)).total_seconds() / 60)

    joined = "\n".join(m.text for m in suspect_msgs)
    iocs = extract_indicators(joined)
    # The victim is usually the one who writes the payment reference ("paid, UTR ...").
    for utr in extract_indicators("\n".join(m.text for m in victim_msgs))["UTRs"]:
        if utr not in iocs["UTRs"]:
            iocs["UTRs"].append(utr)
    # A saved contact shows a name, an unsaved one shows the number: that number is the strongest link.
    if suspect and not single_voice:
        for num in extract_indicators(suspect)["Phone numbers"]:
            if num not in iocs["Phone numbers"]:
                iocs["Phone numbers"].append(num)
    whole_rules = check_rules(joined)
    model_prob = offline_model.scam_probability(joined) if offline_model and offline_model.available() and joined else 0.0
    stage_score = {0: 0, 1: 15, 2: 35, 3: 55, 4: 70, 5: 85}[furthest] + 5 * max(0, len(reached) - 2)
    risk = min(100, max(round(0.4 * model_prob * 100 + 0.3 * whole_rules["score"] + 0.3 * stage_score), stage_score if len(reached) >= 3 else 0))
    if compliance:
        risk = max(risk, 85)

    return {
        "messages": msgs,
        "senders": dict(senders),
        "suspect": suspect,
        "single_voice": single_voice,
        "stages_reached": reached,
        "first_seen": {s: first_seen[s] for s in reached},
        "furthest_stage": furthest,
        "escalation_minutes": escalation_minutes,
        "compliance": compliance,
        "iocs": iocs,
        "risk": risk,
        "rule_names": [n for n, _ in whole_rules["hits"]],
        "model_prob": model_prob,
    }
