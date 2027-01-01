import hashlib
import html
import io
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.request
from collections import OrderedDict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import streamlit as st
from defusedxml import ElementTree as SafeET

from scamkavach import DATA_DIR, db, offline_model
from scamkavach.ai_pause import AiPause
from scamkavach.analyzer import analyze_message, is_configured
from scamkavach.case_linker import (compute_sha256, count_cases, find_linked_cases, ignore_detail, key_problem, load_activity,
                                    load_evidence, load_ignored, load_shared, load_tables, log_activity, match_rows, record_case,
                                    restore_detail)
from scamkavach.chat_analysis import STAGES, analyze_chat
from scamkavach.examples import EXAMPLES
from scamkavach.indicators import defang, extract_indicators
from scamkavach.login_guard import LoginGuard
from scamkavach.masking import mask_sensitive, text_key
from scamkavach.network import find_networks, network_dot, part_to_draw, possible_repeats
from scamkavach.ocr import extract_text_from_image_bytes
from scamkavach.report import build_chat_report_html, build_report_html
from scamkavach.rules import check_rules
from scamkavach.theme import CSS, PALETTE, masthead_html, verdict_html

try:
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    HAS_PDF = True
except ImportError:
    HAS_PDF = False

logger = logging.getLogger("scamkavach")
APP_NAME = "ScamKavach"
MAX_LIVE_SCANS = 10                                          # per browser session
DAILY_AI_LIMIT = int(os.getenv("DAILY_AI_LIMIT", "300"))     # across all visitors
CACHE_MAX = 500
MAX_CHARS = 10_000

st.set_page_config(page_title=f"{APP_NAME} | Scam check and evidence", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="collapsed")
st.markdown(CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------- helpers
def secret(name, default=None):
    val = os.getenv(name)
    if val:
        return val
    try:
        return st.secrets.get(name, default)
    except Exception:
        return default


_MD = re.compile(r"([\\`*_{}\[\]()#+!|<>~$])")


def md(text) -> str:
    """Escape untrusted text for st.markdown/st.write so it cannot render links, images or formatting."""
    return _MD.sub(r"\\\1", defang(str(text or "")))


def note(text):
    """A plain paragraph for AI explanations. Text is HTML-escaped and links defanged."""
    st.markdown(f'<div class="note">{html.escape(defang(str(text or "")))}</div>', unsafe_allow_html=True)


def generate_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_iocs(text):
    found = extract_indicators(text or "")
    ips = re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b", text or "")
    return {"urls": found["Links"], "phones": found["Phone numbers"], "upis": found["UPI IDs"],
            "emails": found["Emails"], "accounts": found["Bank accounts"], "utrs": found["UTRs"], "ips": list(dict.fromkeys(ips))}


def parse_and_analyze_chat(transcript):
    """Keyword-based (not AI) detection of scam stages in a chat log."""
    lines = [ln.strip() for ln in transcript.split("\n") if ln.strip()]
    stages = [
        (1, "Building fake trust", ["dear customer", "dear citizen", "hello sir", "updates", "verification", "kyc", "linked", "blocked", "sim card"]),
        (2, "Creating panic", ["urgent", "police", "trai", "supreme court", "cyber cell", "rbi", "sebi", "suspend", "arrest warrant", "investigation"]),
        (3, "Forcing isolation", ["strictly prohibited", "do not disconnect", "keep this confidential", "don't tell anyone", "video call", "whatsapp call", "private"]),
        (4, "Demanding money", ["transfer", "security deposit", "safe custody", "upi", "qr code", "rtgs", "rs.", "amount", "verify account", "deposit"]),
    ]
    lowered = transcript.lower()
    breakdown, max_stage = [], 0
    for num, name, kws in stages:
        matched = [k for k in kws if k in lowered]
        if matched:
            max_stage = max(max_stage, num)
        breakdown.append({"stage_name": f"Stage {num}: {name}", "status": "TRIGGERED" if matched else "INACTIVE", "indicators": matched})
    return {"total_turns": len(lines), "max_stage_reached": max_stage, "kill_chain_breakdown": breakdown}


def pdf_safe(text):
    return str(text).encode("cp1252", "replace").decode("cp1252")


def generate_pdf_dossier(analyzed_str, generated_str, result, final_risk, msg_hash, raw_message, rules, iocs):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    esc = lambda v: html.escape(pdf_safe(v))
    joined = lambda items: esc(", ".join(defang(i) for i in items)) if items else "None"
    story = [
        Paragraph(f"<b>{APP_NAME} | Scam Analysis Report</b>", styles["Heading1"]),
        Paragraph(f"<b>Message analyzed at:</b> {esc(analyzed_str)} UTC", styles["Normal"]),
        Paragraph(f"<b>Report generated at:</b> {esc(generated_str)} UTC", styles["Normal"]),
        Paragraph(f"<b>Source:</b> {esc(result.get('_source', 'live AI'))} | <b>Model:</b> {esc(result.get('_model', ''))}", styles["Normal"]),
        Paragraph(f"<b>Classification:</b> {esc(str(result.get('label', 'Unknown')).upper())} | <b>Risk score:</b> {final_risk}/100", styles["Normal"]),
        Paragraph(f"<b>SHA-256 of submitted text:</b> <font name='Courier'>{msg_hash}</font>", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>Message analyzed</b>", styles["Heading2"]),
        Paragraph(esc(raw_message).replace("\n", "<br/>"), styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>Explanation (English)</b>", styles["Heading2"]),
        Paragraph(esc(result.get("explanation_en", "")), styles["Normal"]),
        Spacer(1, 6),
        Paragraph(f"<b>Advice:</b> {esc(result.get('advice_en', ''))}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>Red flags</b>", styles["Heading2"]),
        Paragraph("<br/>".join(f"• {esc(defang(f))}" for f in result.get("red_flags", [])) or "None detected", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>Rule-based checks that fired</b>", styles["Heading2"]),
        Paragraph("<br/>".join(f"• {esc(n)} (found: {esc(m)})" for n, m in rules["hits"]) or "None", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("<b>Extracted indicators (links defanged)</b>", styles["Heading2"]),
        Paragraph(f"<b>Links:</b> {joined(iocs['urls'])}<br/><b>Phones:</b> {joined(iocs['phones'])}<br/>"
                  f"<b>UPI IDs:</b> {joined(iocs['upis'])}<br/><b>Emails:</b> {joined(iocs['emails'])}<br/>"
                  f"<b>Bank accounts:</b> {joined(iocs['accounts'])}<br/><b>UTRs:</b> {joined(iocs['utrs'])}<br/>"
                  f"<b>IP addresses:</b> {joined(iocs['ips'])}", styles["Normal"]),
        Spacer(1, 16),
        Paragraph("<i>This PDF cannot display Hindi (shown as '?'); use the HTML report for English + Hindi. "
                  "Times are from the app's server clock (UTC). The SHA-256 hash covers the exact text entered into "
                  "the tool; anyone can recompute it, so it shows the text matches, not that the report is untampered "
                  "or that the original message is authentic. Automated preliminary assessment. Not legal advice.</i>", styles["Italic"]),
    ]
    doc.build(story)
    return buffer.getvalue()


# ---------------------------------------------------------------- news feed
NEWS_QUERIES = ["cyber+scam+OR+phishing+OR+%22digital+arrest%22+India+when:7d", "cyber+scam+OR+phishing+OR+digital+arrest+India"]
BLOCKED_SOURCES = ("facebook", "youtube", "instagram", "twitter", "reddit", "quora", "x.com")
SAFETY_TIPS = [
    "Police, CBI or courts never ask for money over a call or video call to 'close a case'.",
    "Never share an OTP, PIN or CVV with anyone, even someone claiming to be your bank.",
    "Lost money to fraud? Call 1930 immediately and report at cybercrime.gov.in.",
]


@st.cache_data(ttl=240, show_spinner=False)
def get_live_news():
    items = []
    for query in NEWS_QUERIES:
        url = f"https://news.google.com/rss/search?q={query}&hl=en-IN&gl=IN&ceid=IN:en"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=4) as response:  # fixed https URL  # nosec B310
                root = SafeET.fromstring(response.read(2_000_000))
            seen = set()
            for item in root.findall(".//item"):
                link = item.findtext("link") or ""
                if not link.startswith("https://") or link in seen:
                    continue
                seen.add(link)
                source = item.findtext("source") or "Google News"
                if any(b in source.lower() for b in BLOCKED_SOURCES):
                    continue
                try:
                    dt = parsedate_to_datetime(item.findtext("pubDate") or "").astimezone(timezone.utc)
                except Exception:
                    dt = None
                headline = (item.findtext("title") or "News").removesuffix(f" - {source}")   # the source has its own line
                items.append({"headline": headline, "source": source, "dt": dt, "url": link})
        except Exception as exc:
            logger.info("News feed unavailable: %s", exc)
            continue
        if items:
            break
    items.sort(key=lambda x: x["dt"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return {"items": items[:20], "fetched_at": datetime.now(timezone.utc), "live": bool(items)}


@st.fragment(run_every=300)
def news_panel():
    with st.container(key="news"):
        st.markdown("#### Scam news from India")
        data = get_live_news()
        if data["live"]:
            st.caption(f"Updated {data['fetched_at'].strftime('%H:%M')} UTC · refreshes every 5 minutes")
        else:
            st.caption("The news feed is unavailable right now. Here are the three rules that stop most scams.")
        needle = st.text_input("Search headlines", placeholder="e.g. digital arrest", key="feed_srch").lower().strip()
        with st.container(height=560 if data["live"] else "content", border=False):
            if data["live"]:
                shown = [i for i in data["items"] if needle in i["headline"].lower()] if needle else data["items"]
                for item in shown:
                    when = item["dt"].strftime("%d %b, %H:%M UTC") if item["dt"] else "date unknown"
                    st.markdown(f'<div class="news"><a href="{html.escape(item["url"], quote=True)}" target="_blank" '
                                f'rel="noopener noreferrer">{html.escape(item["headline"])}</a>'
                                f'<span>{html.escape(item["source"])} · {when}</span></div>', unsafe_allow_html=True)
            else:
                for tip in SAFETY_TIPS:
                    st.markdown(f"- {tip}")
        if st.button("Refresh news", key="refresh_news"):
            get_live_news.clear()


# ---------------------------------------------------------------- analysis pipeline
@st.cache_resource
def saved_examples():
    try:
        with open(DATA_DIR / "examples_cache.json", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


@st.cache_resource
def shared_state():
    """One object shared by every visitor: bounded result cache + daily AI budget."""
    return {"lock": threading.Lock(), "cache": OrderedDict(), "day": "", "ai_calls": 0}


@st.cache_resource
def ai_pause():
    """Shared by every visitor, so one failed call spares everyone else the wait."""
    return AiPause()


def cache_get(key):
    s = shared_state()
    with s["lock"]:
        if key in s["cache"]:
            s["cache"].move_to_end(key)
            return dict(s["cache"][key])
    return None


def cache_put(key, value):
    s = shared_state()
    with s["lock"]:
        s["cache"][key] = dict(value)
        s["cache"].move_to_end(key)
        while len(s["cache"]) > CACHE_MAX:
            s["cache"].popitem(last=False)


def take_ai_budget():
    """Reserve one AI call from today's server-wide budget. Returns False when it is used up."""
    s = shared_state()
    today = time.strftime("%Y-%m-%d", time.gmtime())
    with s["lock"]:
        if s["day"] != today:
            s["day"], s["ai_calls"] = today, 0
        if s["ai_calls"] >= DAILY_AI_LIMIT:
            return False
        s["ai_calls"] += 1
        return True


RULE_NAMES_HI = {
    "Contains a link": "लिंक", "Asks for OTP / PIN / CVV": "OTP/पिन माँगना", "Urgency": "जल्दबाज़ी का दबाव",
    "Fake authority": "नकली अधिकारी", "Threat / fear": "धमकी या डर", "Payment demand": "पैसे की माँग",
    "Secrecy / isolation": "किसी को न बताने का दबाव", "Prize / lottery / refund bait": "इनाम/लॉटरी/रिफंड का लालच",
    "Asks for sensitive ID / KYC": "आधार/KYC/बैंक जानकारी माँगना", "Digital arrest / courier scare": "डिजिटल अरेस्ट/पार्सल का डर",
    "Remote-access app or APK": "रिमोट ऐप या APK", "Job / task scam": "नौकरी/टास्क स्कैम", "Investment bait": "निवेश का लालच",
    "Fake buyer / seller (army, OLX)": "नकली खरीदार/विक्रेता", "Utility disconnection threat": "बिजली/कनेक्शन काटने की धमकी",
}
ADVICE_EN = "Do not click links, call back or share OTPs, PINs or card details. Check through the official app, website or helpline."
ADVICE_HI = "लिंक पर क्लिक न करें, कॉल बैक न करें, OTP/पिन/कार्ड की जानकारी साझा न करें। आधिकारिक ऐप, वेबसाइट या हेल्पलाइन से जाँचें।"


def local_result(text, reason):
    """No-API result: built-in offline model plus rules. Used whenever Gemini is not used."""
    rules = check_rules(text)
    names = [n for n, _ in rules["hits"]]
    if offline_model.available():
        prob, drivers = offline_model.assess(text)
        engine, model_name = "offline", "built-in offline model + rules"
    else:
        prob, drivers = rules["score"] / 100, []
        engine, model_name = "rules", "rules only"
    risk = max(round(0.6 * prob * 100 + 0.4 * rules["score"]), rules["score"] if rules["score"] >= 60 else 0)
    if risk >= 70:
        label, en, hi = "Likely scam", "Strong scam signs were found.", "स्कैम के मज़बूत संकेत मिले हैं।"
    elif risk >= 40:
        label, en, hi = "Suspicious", "Some scam signs were found.", "स्कैम के कुछ संकेत मिले हैं।"
    else:
        label, en, hi = "No strong scam signs", "Few or no scam signs were found, which does not prove the message is safe.", \
                        "ज़्यादा संकेत नहीं मिले, पर इससे संदेश के सुरक्षित होने की गारंटी नहीं है।"
    why_en = (" Patterns found: " + ", ".join(n.lower() for n in names) + ".") if names else ""
    why_hi = (" मिले संकेत: " + ", ".join(RULE_NAMES_HI.get(n, n) for n in names) + "।") if names else ""
    return {
        "label": label, "confidence": round(prob * 100), "_model_prob": prob, "_drivers": drivers,
        "red_flags": [m for _, m in rules["hits"]],
        "explanation_en": f"{reason} {en}{why_en}",
        "explanation_hi": f"यह जाँच ऐप के अपने ऑफ़लाइन मॉडल और नियमों से हुई है। {hi}{why_hi}",
        "advice_en": ADVICE_EN, "advice_hi": ADVICE_HI,
        "_model": model_name, "_seconds": 0.0, "_source": model_name, "_engine": engine,
    }


def run_analysis(text):
    """Gemini when available; otherwise the built-in offline model + rules. Never depends on one service."""
    text = text.strip()
    if len(text) > MAX_CHARS:
        return {"error": f"The message is too long. Keep it under {MAX_CHARS:,} characters."}
    key = text_key(text)
    saved = saved_examples().get(key)
    if saved:
        return {**saved, "_seconds": 0.0, "_source": "saved example"}
    cached = cache_get(key)
    if cached:
        return {**cached, "_seconds": 0.0, "_source": "cache"}
    if not is_configured():
        return local_result(text, "Checked with ScamKavach's built-in offline model.")
    if st.session_state["live_scans"] >= MAX_LIVE_SCANS:
        return local_result(text, f"You have used all {MAX_LIVE_SCANS} AI checks for this session, so the built-in offline model was used.")
    pause = ai_pause()
    if not pause.may_call():
        return local_result(text, "The AI service is not responding right now, so the built-in offline model was used.")
    if not take_ai_budget():
        return local_result(text, "Today's AI checks are used up, so the built-in offline model was used.")
    st.session_state["live_scans"] += 1
    started = pause.now()
    output = analyze_message(text)          # masking happens inside analyze_message
    if output.get("_reason") in ("rate_limited", "unavailable"):
        pause.failed(started)
    else:
        pause.worked()
    if "error" in output:
        return local_result(text, output["error"] + " The built-in offline model was used instead.")
    output["_source"] = "live AI"
    cache_put(key, output)
    return output


def score(result, payload):
    rules = check_rules(payload)
    rule_score = max(0, min(100, rules.get("score", 0)))
    if result.get("_engine") in ("offline", "rules"):
        model_risk = round(100 * float(result.get("_model_prob", 0)))
        final = max(round(0.6 * model_risk + 0.4 * rule_score), rule_score if rule_score >= 60 else 0)
        return rules, 0, model_risk, max(0, min(100, final))
    confidence = max(0, min(100, int(result.get("confidence", 0))))
    ai_risk = confidence if result.get("label") != "Safe" else 100 - confidence
    final = round(0.6 * ai_risk + 0.4 * rule_score)
    if rule_score >= 60:                      # strong rule evidence cannot be talked down by the AI
        final = max(final, rule_score)
    return rules, confidence, ai_risk, max(0, min(100, final))


CHAT_MAX_CHARS = 200_000
COMPLIANCE_ADVICE = {
    "Money sent": "Call 1930 right now and tell your bank to freeze the transaction. The first hour (\"golden hour\") gives the best chance of getting money back.",
    "OTP or PIN shared": "Call your bank now to block the card or account and change your banking passwords. Report at cybercrime.gov.in.",
    "App installed": "Turn off mobile data and Wi-Fi, uninstall the app, and have a trusted person check the phone. Tell your bank.",
    "Details shared": "Tell your bank, watch your accounts closely, and report at cybercrime.gov.in. Lock your Aadhaar biometrics on the UIDAI site.",
}


def _stage_strip(result):
    cells = []
    for num, (name, desc) in STAGES.items():
        if num in result["first_seen"]:
            m = result["first_seen"][num]
            when = m.when.strftime("%H:%M") if m.when else f"msg {m.index + 1}"
            cells.append(f'<div class="stage on"><b>{num}. {html.escape(name)}</b><span>first at {html.escape(when)}</span></div>')
        else:
            cells.append(f'<div class="stage"><b>{num}. {html.escape(name)}</b><span>not seen</span></div>')
    return '<div class="stages">' + "".join(cells) + "</div>"


def _bubble(m, suspect, single_voice):
    side = "them" if (single_voice or m.sender == suspect) else "me"
    when = m.when.strftime("%d %b %H:%M") if m.when else ""
    chips = "".join(f'<span class="chip s{st}">{html.escape(STAGES[st][0])}</span>' for st in m.stages)
    chips += "".join(f'<span class="chip warn">{html.escape(c)}</span>' for c in m.compliance)
    level = "hi" if m.risk >= 70 else "mid" if m.risk >= 40 else "lo"
    return (f'<div class="bubble {side} {level}"><div class="meta">{html.escape(m.sender)}'
            f'{" · " + html.escape(when) if when else ""}</div>'
            f'<div class="txt">{html.escape(defang(m.text))}</div>{("<div class=chips>" + chips + "</div>") if chips else ""}</div>')


def _load_chat_file():
    up = st.session_state.get("chat_file")
    if up is not None:
        st.session_state["chat_in"] = up.getvalue()[:CHAT_MAX_CHARS * 4].decode("utf-8", errors="replace")[:CHAT_MAX_CHARS]


def _clear_chat():
    st.session_state.update(chat_in="", chat_raw="", chat_other=None, chat_case=None, chat_linked=[])


def chat_mode():
    st.caption("Paste a WhatsApp, Telegram or SMS conversation, or upload a WhatsApp chat export (.txt). "
               "ScamKavach finds each stage of the scam, who is running it, and whether money or an OTP has already gone. "
               "The chat is analyzed on this server only and its text is never stored.")
    up = st.file_uploader("Upload a chat export (.txt)", type=["txt"], key="chat_file")
    if up is not None:
        st.button("Use this file", key="chat_use_file", on_click=_load_chat_file)
    raw = st.text_area("Chat", key="chat_in", height=220, label_visibility="collapsed",
                       placeholder="12/11/26, 10:02 am - +91 98765 43210: Hello sir, this is Inspector Rathore from Cyber Cell…\n"
                                   "12/11/26, 10:04 am - Me: What happened?")
    c1, c2, _ = st.columns([2, 1, 2])
    if c1.button("Analyze chat", type="primary", width="stretch", key="chat_go"):
        if not raw.strip():
            st.toast("Paste or upload a chat first.")
        else:
            st.session_state.update(chat_raw=raw[:CHAT_MAX_CHARS], chat_other=None, chat_case=None, chat_new=True)
    c2.button("Clear chat", width="stretch", key="chat_clear", on_click=_clear_chat)

    raw_done = st.session_state.get("chat_raw")
    if not raw_done:
        return
    res = analyze_chat(raw_done, st.session_state.get("chat_other"))
    if not res["messages"]:
        st.warning("No messages were found. Paste the chat with one message per line, like 'Name: message'.")
        return

    if len(res["senders"]) > 1:
        names = list(res["senders"])
        pick = st.selectbox("Who is the other person (the possible scammer)?", names,
                            index=names.index(res["suspect"]) if res["suspect"] in names else 0, key="chat_pick")
        if pick != res["suspect"]:
            st.session_state.update(chat_other=pick, chat_case=None, chat_new=True)
            st.rerun()

    risk = res["risk"]
    if res["compliance"]:
        color, head, sub = PALETTE["oxide"], "Scam in progress: act now", "The chat shows money, an OTP or details may already have been given."
    elif risk >= 70:
        color, head, sub = PALETTE["oxide"], "High risk: this conversation follows a scam pattern", "Stop replying. Do not pay, share OTPs or install anything."
    elif risk >= 40:
        color, head, sub = PALETTE["amber"], "Medium risk: some scam stages appear", "Verify the person through an official number before doing anything they ask."
    else:
        color, head, sub = PALETTE["patina"], "Low risk: no clear scam pattern", "This is not a guarantee. Stay careful with links, payments and OTPs."
    st.markdown(verdict_html(risk, color, head, sub), unsafe_allow_html=True)

    for name, m in res["compliance"]:
        when = m.when.strftime("%d %b, %H:%M") if m.when else f"message {m.index + 1}"
        st.markdown(f'<div class="alarm"><b>{html.escape(name)}</b> ({html.escape(when)}). '
                    f'{html.escape(COMPLIANCE_ADVICE.get(name, ""))}</div>', unsafe_allow_html=True)

    st.markdown("##### How the scam unfolded")
    st.markdown(_stage_strip(res), unsafe_allow_html=True)
    facts = [f"{len(res['messages'])} messages from {len(res['senders'])} people"]
    if res["suspect"] and not res["single_voice"]:
        facts.append(f"likely scammer: {md(res['suspect'])}")
    if res["escalation_minutes"] is not None and len(res["stages_reached"]) >= 2:
        facts.append(f"first to last scam stage in {res['escalation_minutes']} minutes")
    st.caption(" · ".join(facts))

    suspect_text = "\n".join(m.text for m in res["messages"] if res["single_voice"] or m.sender == res["suspect"])
    stages = [STAGES[s][0] for s in res["stages_reached"]]
    if st.session_state.pop("chat_new", False):
        st.session_state["chat_linked"] = search_cases(res["iocs"], stages, suspect_text, [generate_hash(raw_done)])
    save_panel("chat_case", st.session_state["chat_linked"], dict(
        raw_text=suspect_text, indicators=res["iocs"], scam_type=f"Chat, stage {res['furthest_stage']} of 5",
        risk_level="High" if risk >= 70 else "Medium" if risk >= 40 else "Low",
        text_sha256=generate_hash(raw_done), source_type="chat", rules=res["rule_names"], stages=stages))

    tl, ev, rp = st.tabs(["Timeline", "Evidence and links", "Report"])
    with tl:
        only = st.toggle("Show only messages with scam signs", value=len(res["messages"]) > 40, key="chat_only")
        shown = [m for m in res["messages"] if (m.stages or m.compliance)] if only else res["messages"]
        st.markdown('<div class="chat">' + "".join(_bubble(m, res["suspect"], res["single_voice"]) for m in shown[:400]) + "</div>",
                    unsafe_allow_html=True)
        if len(shown) > 400:
            st.caption(f"Showing the first 400 of {len(shown)} messages.")
    with ev:
        i = res["iocs"]
        rows = [("Link", defang(u)) for u in i["Links"]] + [("Phone", p) for p in i["Phone numbers"]] + \
               [("UPI ID", u) for u in i["UPI IDs"]] + [("Email", e) for e in i["Emails"]] + \
               [("Account", a) for a in i["Bank accounts"]] + [("UTR", u) for u in i["UTRs"]]
        st.markdown("##### Indicators found (from the other person, plus payment references)")
        st.code("\n".join(f"{k:<9}{v}" for k, v in rows) if rows else "None found", language="text", wrap_lines=True)
        st.markdown("##### Stage evidence")
        for num in res["stages_reached"]:
            m = res["first_seen"][num]
            st.markdown(f"- **{STAGES[num][0]}**: “{md(m.stage_evidence.get(num, ''))}” — {md(STAGES[num][1])}")
        st.markdown("##### Linked earlier cases")
        linked = st.session_state["chat_linked"]
        for item in (linked or [])[:10]:
            bits = (["shares " + ", ".join(item["matched_indicators"])] if item["matched_indicators"] else []) + \
                   (["same message template"] if item["matched_script"] else []) + \
                   (["same scam stages"] if item["shared_stages"] else [])
            st.markdown(f"- **{md(item['case_id'])}** ({md(item['risk_level'])} risk, {md(item['source_type'])}): {md('; '.join(bits))}")
        if not linked:
            st.caption(NO_LINKS if linked == [] else search_failed_note())
        st.code(f"SHA-256 of the chat text: {generate_hash(raw_done)}", language="text", wrap_lines=True)
    with rp:
        st.download_button("Download chat report (HTML)", data=build_chat_report_html(raw_done, res, STAGES),
                           file_name=f"{APP_NAME}_Chat_Report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.html",
                           mime="text/html", width="stretch")
        st.caption("The report contains the full chat, the stage timeline, the indicators and the SHA-256 hash. "
                   "Attach it, with your screenshots, to your complaint at cybercrime.gov.in. For money lost, call 1930.")


# ---------------------------------------------------------------- sign-in and case saving
@st.cache_resource
def login_guard():
    """One wrong-password counter shared by every visitor."""
    return LoginGuard()


def note_activity(action):
    """Log a sign-in event. Signing in must still work when the database is down, so a failure only goes to the server log."""
    try:
        log_activity(action)
    except Exception as exc:
        logger.error("Activity not logged (%s): %s", action, exc)


NO_LINKS = "No saved case shares these links, numbers, accounts, UPI IDs or message template."


def search_failed_note():
    if key_problem():
        return ("Case saving and linking are switched off because this server has no private case key. "
                "The check itself is not affected.")
    return "The case database could not be reached, so earlier cases were not searched."


def search_cases(indicators, stages, text, evidence):
    """Earlier saved cases that match, or None when the search could not run. Saves nothing."""
    try:
        return find_linked_cases(indicators, stages=stages, raw_text=text, evidence=evidence)
    except Exception as exc:
        logger.error("Case search failed: %s", exc)
        return None


def save_panel(slot, linked, details):
    """Cases are saved only when someone presses the button, so casual checks never create links."""
    case = st.session_state.get(slot)
    if case is None and not key_problem():
        if linked:
            st.info(f"This matches {len(linked)} saved case(s). See the linked cases below.")
            repeats = [c for c in linked if c["repeat"]]
            if repeats:
                more = f" and {len(repeats) - 3} more" if len(repeats) > 3 else ""
                st.warning("This may already be saved: " + "; ".join(
                    f"{md(c['case_id'])} ({' and '.join(c['repeat'])})" for c in repeats[:3]) + more +
                    ". Check that it is a different complainant before saving. Scammers also send one message to many people.")
        if st.button("Save as case", key=f"save_{slot}", help="Saves fingerprints of the phone numbers, accounts, UPI IDs, "
                                                             "links, emails and UTRs so later cases can link to this one."):
            try:
                st.session_state[slot] = record_case(**details)
            except Exception as exc:
                logger.error("Case not saved: %s", exc)
                st.error("The case could not be saved. The case database may be unavailable.")
            else:
                st.rerun()          # redraw without the button
    if case:
        st.success(f"Saved as case {case['case_id']}. Only fingerprints and short previews are stored, never the text.")
    elif key_problem():
        st.caption(search_failed_note())
    else:
        st.caption("Not saved. Save it only if this is a real complaint you want later cases to link to.")


def rupees(amount):
    """Indian digit grouping: 2085000 -> ₹20,85,000."""
    head, tail = str(amount)[:-3], str(amount)[-3:]
    return "₹" + (re.sub(r"(?<=\d)(?=(?:\d\d)+$)", ",", head) + "," if head else "") + tail


def show_network(net, labels=None):
    part = part_to_draw(net)
    st.graphviz_chart(network_dot(part, labels), width="stretch")
    if len(part["cases"]) < len(net["cases"]):
        st.caption(f"The picture shows {len(part['cases'])} of {len(net['cases'])} cases, the best connected ones first. The table covers all of them.")
    st.dataframe([{"Shared detail": s["type"], "Value": s["preview"], "Cases": len(s["cases"]), "Case IDs": ", ".join(s["cases"])}
                  for s in net["shared"]], width="stretch", hide_index=True)
    st.caption("A shared detail is a lead to verify, not proof that the same people are behind every case.")


def repeats_panel(net):
    """Warn when several cases may be one complaint, so cases are not mistaken for victims."""
    groups, count = possible_repeats(net, load_evidence(net["cases"]))
    if not groups:
        st.caption("No sign of repeat complaints here. The app does not store who complained, so one person's "
                   "complaints in different words would not be noticed.")
        return
    st.warning(f"Some of these {len(net['cases'])} cases may be the same complaint saved more than once. "
               f"Counting each of those once leaves {count}. Check the complainants before quoting a number of victims.")
    st.dataframe([{"Why": g["why"], "Cases": len(g["cases"]), "Case IDs": ", ".join(g["cases"])} for g in groups],
                 width="stretch", hide_index=True)


def ignore_panel(net):
    """Investigators can stop an innocent shared detail from joining unrelated cases."""
    with st.expander("Mark a detail as not suspicious"):
        st.caption("Use this for details that belong to a genuine business, such as a courier or bank number. "
                   "It stops joining cases, for every unit. You can undo it below.")
        # New boxes whenever the list changes, so an old choice can never point at a different detail.
        version = hashlib.sha256(repr([(s["type"], s["key"]) for s in net["shared"]]).encode()).hexdigest()[:12]
        n = st.selectbox("Detail", range(len(net["shared"])), key=f"ignore_pick_{version}", format_func=lambda i:
                         f"{net['shared'][i]['type']}: {net['shared'][i]['preview']} ({len(net['shared'][i]['cases'])} cases)")
        reason = st.text_input("Reason", key=f"ignore_reason_{version}", max_chars=200,
                               placeholder="e.g. courier company helpline, verified")
        if st.button("Mark as not suspicious", key="ignore_go"):
            if not reason.strip():
                st.error("Write a reason first.")
            else:
                s = net["shared"][n]
                ignore_detail(s["type"], s["key"], s["preview"], reason)
                st.rerun()


def ignored_list(ignored):
    if not ignored:
        return
    with st.expander(f"Details marked as not suspicious ({len(ignored)})"):
        for i in ignored:
            left, right = st.columns([4, 1])
            left.markdown(f"**{md(i['indicator_type'])}: {md(i['indicator_preview'])}** · {md(i['reason'])} · {i['created_at'][:10]}")
            if right.button("Undo", key=f"undo_{i['indicator_type']}_{i['indicator_value']}"):
                restore_detail(i["indicator_type"], i["indicator_value"])
                st.rerun()


@st.cache_resource
def demo_data():
    with open(DATA_DIR / "demo_complaints.json", encoding="utf-8") as f:
        return json.load(f)["complaints"]


def demo_mode():
    """30 invented complaints run through the same extraction and linking as real ones. Nothing is saved."""
    cases = demo_data()
    st.markdown("#### 30 complaints, 6 stations. Which ones are connected?")
    st.caption("Every complaint here is invented. They are kept apart from the case database.")
    st.dataframe([{"ID": c["id"], "Date": c["date"], "Station": c["station"], "Type": c["type"], "Lost (₹)": c["amount"],
                   "Complaint": c["text"]} for c in cases], width="stretch", hide_index=True, height=320)
    if st.button("Find connections", type="primary", key="demo_go"):
        st.session_state["demo_found"] = True
    if not st.session_state.get("demo_found"):
        return
    key = secrets.token_bytes(32)           # a throwaway key: the demo needs no setup
    networks = find_networks(row for c in cases for row in match_rows(c["id"], c["text"], key))
    by_id = {c["id"]: c for c in cases}
    for n, net in enumerate(networks, 1):
        members = [by_id[i] for i in net["cases"]]
        st.markdown(f"##### Network {n}: {len(members)} connected complaints")
        a, b, c = st.columns(3)
        a.metric("Money lost", rupees(sum(m["amount"] for m in members)))
        b.metric("Stations", len({m["station"] for m in members}))
        c.metric("Types of scam", len({m["type"] for m in members}))
        show_network(net, {m["id"]: f"{m['id']}\n{m['type']}" for m in members})
    alone = len(cases) - sum(len(x["cases"]) for x in networks)
    st.caption(f"{alone} complaints share no detail with any other. Some use almost the same wording as a network case, "
               "but wording alone is not counted, because scammers copy each other's scripts.")


# ---------------------------------------------------------------- session
defaults = {"message": "", "result": None, "audit_log": [], "analyzed_payload": "", "analyzed_at": None,
            "live_scans": 0, "example_choice": "Choose an example", "ocr_text": "", "ocr_image_sha256": "",
            "case": None, "linked": [], "is_admin": False,
            "chat_in": "", "chat_raw": "", "chat_other": None, "chat_case": None, "chat_linked": []}
for k, v in defaults.items():
    st.session_state.setdefault(k, v)


def clear_text():
    for k in ("message", "analyzed_payload", "ocr_text", "ocr_image_sha256"):
        st.session_state[k] = ""
    for k in ("result", "analyzed_at", "case"):
        st.session_state[k] = None
    st.session_state["linked"] = []


def load_example():
    name = st.session_state.get("example_choice")
    if name in EXAMPLES:
        st.session_state["message"] = EXAMPLES[name]
        st.session_state["ocr_text"] = st.session_state["ocr_image_sha256"] = ""


# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown(f"### How {APP_NAME} works")
    st.markdown(
        "**Two checks.** An AI model reads the message in context, and separate rules look for known scam patterns. "
        "The scores are combined, and strong rule evidence always counts.\n\n"
        "**Works without the AI.** If Gemini is not set up, busy or out of quota, a built-in offline model "
        "(trained on public SMS-spam data and Indian scam examples) and the rules check the message instead. "
        "No key or internet is needed for that.\n\n"
        "**Privacy.** Phone, Aadhaar, card, account and PAN numbers, OTPs and passwords are masked before the text goes "
        "to Google's Gemini API. Masking can miss things, so avoid pasting personal data. Your message text is not "
        "stored. Nothing is saved unless you press Save as case. Then only keyed fingerprints and short previews "
        "of links, phone numbers, accounts, UPI IDs, emails and UTRs are kept, never the full values or the message.\n\n"
        "**Limits.** Results can be wrong, especially for short or unusual messages and untested languages. "
        "This is not legal advice."
    )
    st.caption(f"AI checks used this session: {st.session_state['live_scans']} of {MAX_LIVE_SCANS}")
    with st.expander("Recent checks (this session only)"):
        if st.session_state["audit_log"]:
            for e in st.session_state["audit_log"][:10]:
                st.markdown(f"{e['time']} UTC · {md(e['verdict'])} · {md(e['snippet'])}")
        else:
            st.caption("No checks yet.")
    with st.expander("Investigator sign-in"):
        admin_pw = secret("ADMIN_PASSWORD")
        if not admin_pw:
            st.caption("The case database view is switched off on this server.")
        elif st.session_state["is_admin"]:
            st.caption("Signed in.")
            if st.button("Sign out", key="signout"):
                st.session_state["is_admin"] = False
                note_activity("Signed out")
        else:
            # A form sends the typed password with the click. Outside one, pressing Tab first lost it.
            with st.form("signin_form", border=False):
                pw = st.text_input("Password", type="password", key="admin_pw")
                clicked = st.form_submit_button("Sign in", key="signin")
            if clicked and not pw:
                st.error("Type the password first.")        # not a guess, so it does not count towards the lock
            elif clicked:
                was_locked = login_guard().minutes_left() > 0
                ok = login_guard().try_password(pw, str(admin_pw))
                st.session_state["is_admin"] = ok
                if ok:
                    note_activity("Signed in")
                else:
                    wait = login_guard().minutes_left()
                    if not was_locked:      # tries during a lock are refused unread; logging them would let anyone flood the log
                        note_activity("Wrong password, sign-in locked" if wait else "Wrong password")
                    if wait:
                        logger.warning("Investigator sign-in is locked after repeated wrong passwords.")
                        st.error(f"Too many wrong passwords. Try again in {wait} min.")
                    else:
                        st.error("Wrong password.")
    st.caption("v2.0 · prototype")

# ---------------------------------------------------------------- main
st.markdown(masthead_html(), unsafe_allow_html=True)
col_main, col_news = st.columns([2.6, 1], gap="large")

with col_main:
    mode = st.segmented_control("What do you want to check?", ["One message", "A whole chat", "Demo: find the network"],
                                default="One message", key="mode", label_visibility="collapsed")
    if mode == "A whole chat":
        chat_mode()
    elif mode == "Demo: find the network":
        demo_mode()
    else:
        st.selectbox("Try an example (all fictional)", ["Choose an example"] + list(EXAMPLES.keys()),
                     key="example_choice", on_change=load_example)
        raw_message = st.text_area("Paste the suspicious SMS, email or chat", key="message", height=150,
                                   placeholder="e.g. URGENT: Your bank account is suspended. Update KYC within 24 hours at …")
        st.caption(f"{len(raw_message):,} / {MAX_CHARS:,} characters")

        with st.expander("Or read the text from a screenshot"):
            shot = st.file_uploader("Upload a screenshot", type=["png", "jpg", "jpeg", "webp"], key="shot")
            if shot is not None and st.button("Read text from screenshot", key="run_ocr", width="stretch"):
                data = shot.getvalue()
                res = extract_text_from_image_bytes(data)
                if res.get("ok") and res.get("text"):
                    existing = st.session_state.get("message", "").strip()
                    st.session_state["message"] = f"{existing}\n\n{res['text']}".strip() if existing else res["text"]
                    st.session_state["ocr_text"] = res["text"]
                    st.session_state["ocr_image_sha256"] = compute_sha256(data)
                    st.rerun()
                else:
                    st.warning(res.get("error") or "No text was found in that image.")

        b1, b2, _ = st.columns([2, 1, 2])
        check_clicked = b1.button("Check message", type="primary", width="stretch")
        b2.button("Clear", on_click=clear_text, width="stretch")

        if check_clicked:
            if not raw_message.strip():
                st.toast("Paste a message first.")
            else:
                with st.spinner("Masking personal numbers and checking the message…"):
                    output = run_analysis(raw_message)
                st.session_state["result"] = output
                st.session_state["analyzed_payload"] = raw_message
                st.session_state["analyzed_at"] = datetime.now(timezone.utc)
                if "error" not in output:
                    # look for earlier linked cases; saving needs a separate click
                    payload = raw_message
                    rules, _, _, final = score(output, payload)
                    level = "High" if final >= 70 else "Medium" if final >= 40 else "Low"
                    ioc = extract_indicators(payload)
                    stages = [s["stage_name"] for s in parse_and_analyze_chat(payload)["kill_chain_breakdown"] if s["status"] == "TRIGGERED"]
                    ocr_text = st.session_state["ocr_text"]
                    from_shot = bool(ocr_text) and ocr_text in payload
                    source = ("screenshot" if payload.strip() == ocr_text.strip() else "screenshot + typed text") if from_shot else "text"
                    st.session_state["case"] = None
                    st.session_state["case_details"] = dict(
                        raw_text=payload, indicators=ioc, scam_type=str(output.get("label", "Unknown")), risk_level=level,
                        text_sha256=generate_hash(payload), image_sha256=st.session_state["ocr_image_sha256"] if from_shot else "",
                        source_type=source, rules=[n for n, _ in rules["hits"]], stages=stages)
                    st.session_state["linked"] = search_cases(ioc, stages, payload, [st.session_state["case_details"][k] for k in ("text_sha256", "image_sha256")])
                    st.session_state["audit_log"].insert(0, {
                        "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                        "verdict": str(output.get("label", "Unknown")),
                        "snippet": raw_message[:35] + ("…" if len(raw_message) > 35 else "")})

        result = st.session_state["result"]
        payload = st.session_state["analyzed_payload"]
        analyzed_at = st.session_state["analyzed_at"]
        ok = bool(result) and "error" not in result

        if result and not ok:
            st.error(result["error"])
        elif ok:
            fallback = result.get("_engine") in ("offline", "rules")
            label = result.get("label", "Unknown")
            rules, confidence, ai_risk, final_risk = score(result, payload)
            if final_risk >= 70:
                color, headline, sub, level = PALETTE["oxide"], "High risk: this looks like a scam", "Do not reply, click links, call back or share OTPs.", "High"
            elif final_risk >= 40:
                color, headline, sub, level = PALETTE["amber"], "Medium risk: be careful", "Some scam signs were found. Check through the official app or number before you act.", "Medium"
            else:
                color, headline, sub, level = PALETTE["patina"], "Low risk: no strong scam signs", "This is not a guarantee. If anything feels off, verify it independently.", "Low"
            st.markdown(verdict_html(final_risk, color, headline, sub), unsafe_allow_html=True)
            if fallback:
                st.caption("Checked without Gemini, using ScamKavach's built-in offline model and rules. "
                           "It is usually less nuanced than the AI, so treat borderline results with care.")

            save_panel("case", st.session_state["linked"], st.session_state["case_details"])

            t1, t2, t3 = st.tabs(["Verdict", "How it was scored", "What to do"])

            with t1:
                conf = f"offline model scam probability {ai_risk}%" if fallback else f"AI confidence {confidence}%"
                st.caption(f"Classified as **{md(label)}** · {conf} · source: {md(result.get('_source'))} · "
                           f"checked {analyzed_at.strftime('%d %b %Y, %H:%M:%S')} UTC")
                if fallback and result.get("_drivers"):
                    st.caption("Words the offline model weighed most: " + ", ".join(md(d) for d in result["_drivers"]))
                st.markdown("##### Red flags found in the message")
                flags = result.get("red_flags", [])
                st.markdown("\n".join(f"- {md(f)}" for f in flags) if flags else "None found.")
                c_en, c_hi = st.columns(2)
                with c_en:
                    st.markdown("##### In plain English")
                    note(result.get("explanation_en", ""))
                    st.markdown(f"**What to do:** {md(result.get('advice_en', ''))}")
                with c_hi:
                    st.markdown("##### सरल हिंदी में")
                    note(result.get("explanation_hi", ""))
                    st.markdown(f"**क्या करें:** {md(result.get('advice_hi', ''))}")

            with t2:
                a, b = st.columns(2)
                with a:
                    st.markdown("**Offline model risk**" if fallback else "**AI risk**")
                    st.progress(ai_risk / 100)
                    st.caption("The built-in model's probability that this is a scam." if fallback
                               else "From the AI's label and confidence (inverted when the label is Safe).")
                with b:
                    st.markdown("**Rule score**")
                    st.progress(min(100, rules["score"]) / 100)
                    st.caption("Points for urgency, OTP requests, fake authority, threats and payment demands.")
                st.caption(("Overall = 60% offline model + 40% rules." if fallback else "Overall = 60% AI + 40% rules.")
                           + " When the rule score is 60 or more, the overall score is never lower than it.")
                st.markdown("**Rules that fired**")
                st.markdown("\n".join(f"- **{md(n)}** (found: {md(m)})" for n, m in rules["hits"]) if rules["hits"] else "No rule-based red flags.")

                st.markdown("##### What the AI would see" if fallback else "##### What the AI saw")
                masked_text, counts = mask_sensitive(payload.strip())
                st.caption(", ".join(f"{k}: {v}" for k, v in counts.items()) + " hidden." if counts else "No personal numbers were found to hide.")
                st.code(masked_text, language="text", wrap_lines=True)

                st.markdown("##### Indicators found (links defanged so they can't be clicked)")
                iocs = extract_iocs(payload)
                rows = [("Link", defang(u)) for u in iocs["urls"]] + [("Phone", p) for p in iocs["phones"]] + \
                       [("UPI ID", u) for u in iocs["upis"]] + [("Email", e) for e in iocs["emails"]] + [("IP address", i) for i in iocs["ips"]] + \
                       [("Account", a) for a in iocs["accounts"]] + [("UTR", u) for u in iocs["utrs"]]
                st.code("\n".join(f"{k:<11}{v}" for k, v in rows) if rows else "None found", language="text", wrap_lines=True)

                st.markdown("##### Linked earlier cases")
                linked = st.session_state["linked"]
                if linked:
                    for item in linked[:10]:
                        bits = []
                        if item["matched_indicators"]:
                            bits.append("shares " + ", ".join(item["matched_indicators"]))
                        if item["matched_script"]:
                            bits.append("same message template")
                        if item["shared_stages"]:
                            bits.append("same scam stages")
                        st.markdown(f"- **{md(item['case_id'])}** ({md(item['risk_level'])} risk, {md(item['source_type'])}): {md('; '.join(bits))}")
                else:
                    st.caption(NO_LINKS if linked == [] else search_failed_note())

                st.markdown("##### Integrity hash")
                msg_hash = generate_hash(payload)
                image_hash = st.session_state["case_details"]["image_sha256"]
                st.code(f"SHA-256 of the text:  {msg_hash}" + (f"\nSHA-256 of the image: {image_hash}" if image_hash else ""), language="text", wrap_lines=True)
                st.caption("Lets anyone check that this exact text was analyzed. It does not prove who sent the message, and it does not stop someone editing a downloaded report.")

            with t3:
                st.checkbox("Read the explanation above", value=True, disabled=True)
                st.checkbox("Do not click links or call the numbers in the message")
                st.checkbox("If it claims to be a bank or office, check through its official app or website")
                st.checkbox("Keep the original message and take screenshots; don't delete the chat")
                st.checkbox("Lost money? Call 1930 now and tell your bank")
                st.checkbox("Download the report below and attach it to your complaint")
                generated = datetime.now(timezone.utc)
                stamp = analyzed_at.strftime("%Y%m%d_%H%M%S")
                iocs = extract_iocs(payload)
                d1, d2 = st.columns(2)
                with d1:
                    if HAS_PDF:
                        st.download_button("Download PDF report (English)", data=generate_pdf_dossier(
                            analyzed_at.strftime("%Y-%m-%d %H:%M:%S"), generated.strftime("%Y-%m-%d %H:%M:%S"),
                            result, final_risk, generate_hash(payload), payload, rules, iocs),
                            file_name=f"{APP_NAME}_Report_{stamp}.pdf", mime="application/pdf", width="stretch")
                with d2:
                    st.download_button("Download HTML report (English + Hindi)",
                                       data=build_report_html(payload, result, rules, final_risk, level, extract_indicators(payload), analyzed_at),
                                       file_name=f"{APP_NAME}_Report_{stamp}.html", mime="text/html", width="stretch")
                l1, l2 = st.columns(2)
                l1.link_button("Report at cybercrime.gov.in", url="https://cybercrime.gov.in", width="stretch")
                l2.link_button("Report a call or SMS (Chakshu)", url="https://sancharsaathi.gov.in/sfc/", width="stretch")
                st.caption("For money lost to fraud, call 1930 immediately. This tool is not legal advice.")

        else:
            st.caption("Paste a message and press **Check message**. You'll get a risk score, the red flags, advice in English and Hindi, and a report for your complaint.")

with col_news:          # after the main column, so a slow feed never holds up the check
    news_panel()

# ---------------------------------------------------------------- investigator view (signed-in only)
if st.session_state["is_admin"] and secret("ADMIN_PASSWORD"):
    st.divider()
    st.markdown("### Case database (investigators only)")
    st.caption(f"Storage: {db.describe()}.")
    if key_problem():
        st.warning(f"New cases are not being saved or linked. {key_problem()} Add a private key to the app's secrets.")
    try:
        cases, inds = load_tables()
        ignored = load_ignored()
        activity = load_activity()
        total = count_cases()
        networks = find_networks(load_shared())
    except Exception as exc:
        logger.error("Case database unavailable: %s", exc)
        cases, inds, ignored, activity = [], [], [], None
        st.error("The case database could not be reached. Check DATABASE_URL in the app's secrets.")
    if not cases:
        st.caption("No cases recorded yet.")
    else:
        k1, k2, k3 = st.columns(3)
        k1.metric("Cases", total["cases"]); k2.metric("Indicators", total["indicators"])
        k3.metric("Repeated templates", total["repeated"])
        if total["cases"] > len(cases):
            st.caption(f"These two tables list the latest {len(cases):,} cases. Connected cases, below, covers all {total['cases']:,}.")
        st.dataframe([{"Case ID": c["case_id"], "Time (UTC)": c["created_at"][:19], "Station": c.get("station_id") or "",
                       "Type": c["scam_type"],
                       "Risk": c["risk_level"], "Template": c["script_hash"]} for c in cases], width="stretch", hide_index=True)
        st.dataframe([{"Case ID": i["case_id"], "Type": i["indicator_type"], "Preview": i["indicator_preview"]} for i in inds],
                     width="stretch", hide_index=True)
        st.markdown("##### Connected cases")
        if networks:
            pick = st.selectbox("Network", range(len(networks)), key=f"net_pick_{len(ignored)}_{total['cases']}",
                                format_func=lambda n: f"Network {n + 1}: {len(networks[n]['cases'])} cases")
            show_network(networks[pick])
            repeats_panel(networks[pick])
            ignore_panel(networks[pick])
        else:
            st.caption("No saved cases share a detail yet.")
        ignored_list(ignored)
        st.caption("Cases saved under an older key appear in separate networks from newer ones.")
        st.caption("Indicator values are stored only as keyed fingerprints; previews are redacted and links are defanged.")
    if activity is not None:
        st.markdown("##### Activity log")
        if activity:
            st.dataframe([{"Time (UTC)": a["created_at"][:19].replace("T", " "), "Station": a["station_id"] or "", "Action": a["action"],
                           "Detail": a["detail"]} for a in activity], width="stretch", hide_index=True)
        st.caption("The latest 500 entries: sign-ins, wrong passwords, saved cases, and details marked or undone. All investigators "
                   "share one password, so the log shows what happened and when, not who did it.")

st.divider()
st.caption("ScamKavach is an AI-assisted prototype. Results can be wrong. Not legal advice.")
