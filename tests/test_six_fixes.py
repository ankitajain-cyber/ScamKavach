"""Slow input, false template matches, diluted scams, masking gaps, short links and phone formats. Details are invented."""
import hashlib
import hmac
import time

import pytest

from scamkavach import case_linker as cl
from scamkavach import offline_model
from scamkavach.chat_analysis import analyze_chat
from scamkavach.indicators import MAX_PER_TYPE, defang, extract_indicators
from scamkavach.masking import mask_sensitive
from scamkavach.rules import check_rules, suspicious_part

KEY = "k" * 32


@pytest.fixture
def path(monkeypatch, tmp_path):
    for name in ("CASE_LINK_OLD_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CASE_LINK_KEY", KEY)
    return tmp_path / "cases.db"


def linked(path, first, second):
    cl.record_case(raw_text=first, indicators=extract_indicators(first), db_path=path)
    return cl.find_linked_cases(extract_indicators(second), raw_text=second, db_path=path)


# ---- 1. long junk text
@pytest.mark.parametrize("piece", ["a.", "a-", "a@", "a", "9", "1 ", " ", "\t", "( at ", "a1@bb ", "upi id a.", "otp ", "account ", "ref no "])
def test_long_junk_takes_seconds_not_minutes(piece):
    text = "A: " + (piece * 200_000)[:200_000]
    start = time.perf_counter()
    extract_indicators(text)
    mask_sensitive(text)
    check_rules(text)
    defang(text)
    assert time.perf_counter() - start < 10     # was several minutes; normally well under 2 s


@pytest.mark.parametrize("word", ["account", "password", "utr", "upi a", "transfer", "cvv", "otp", "one", "000450012345"])
def test_long_gaps_after_a_keyword_are_fast(word):
    text = word + " " * 100_000 + "!"
    start = time.perf_counter()
    extract_indicators(text)
    mask_sensitive(text)
    check_rules(text)
    assert time.perf_counter() - start < 10


def test_number_of_details_is_limited():
    text = " ".join(f"60000{i:05d}" for i in range(MAX_PER_TYPE + 50))
    assert len(extract_indicators(text)["Phone numbers"]) == MAX_PER_TYPE


# ---- 2. templates
@pytest.mark.parametrize("a,b", [
    ("உங்கள் வங்கி கணக்கு இன்று முடக்கப்பட்டது உடனே", "நாளை மாலை வீட்டுக்கு வாருங்கள் அம்மா காத்திருக்கிறார்"),
    ("আপনার ব্যাংক অ্যাকাউন্ট আজ বন্ধ হবে", "কাল বিকেলে বাড়িতে দেখা হবে সবাই আসবে"),
    ("9876543210", "8123456780"), ("call me now please", "please call me now")])
def test_unrelated_messages_share_no_template(path, a, b):
    assert linked(path, a, b) == []


def test_same_tamil_template_links(path):
    a = "உங்கள் வங்கி கணக்கு இன்று முடக்கப்பட்டது உடனே அழைக்கவும் 6000000012"
    assert linked(path, a, a.replace("6000000012", "6000000034"))[0]["matched_script"]


def test_fingerprint_of_existing_cases_is_unchanged():
    assert cl.compute_script_fingerprint("Dear customer, your KYC is expired 😀😀😀 call 98765") == \
        hashlib.sha256(b"call customer dear expired kyc your").hexdigest()[:16]
    assert cl.compute_script_fingerprint("आपका बैंक खाता आज बंद हो जाएगा").strip()


# ---- 3. harmless sentences cannot hide a scam
@pytest.mark.parametrize("scam", [
    "Your account is blocked. Send the OTP now.", "Your electricity will be disconnected tonight. Pay Rs 10 fee at once.",
    "CBI officer here. Transfer Rs 50000 or you will be arrested today."])
@pytest.mark.parametrize("extra", ["Ok bhai.", "Never share OTP with others.", "This is for maintenance.",
                                   "Kal dinner pe milte hain, mummy ne bulaya hai."])
def test_added_sentence_does_not_lower_the_score(scam, extra):
    for text in (f"{scam} {extra}", f"{extra} {scam}"):
        assert check_rules(text)["score"] >= check_rules(scam)["score"]
        assert offline_model.assess(text)[0] >= offline_model.assess(scam)[0] - 0.05


@pytest.mark.parametrize("text,rule", [
    ("Your OTP is 4821. Never share OTP with anyone.", "Asks for OTP / PIN / CVV"),
    ("Your refund of Rs. 500 has been credited to your original source.", "Prize / lottery / refund bait"),
    ("Power cut tonight for maintenance", "Utility disconnection threat")])
def test_exclusions_still_work_in_the_same_sentence(text, rule):
    assert rule not in [n for n, _ in check_rules(text)["hits"]]


def test_nothing_suspicious_leaves_the_model_alone():
    text = "Mummy, train is late. Dinner mat banana."
    assert suspicious_part(text) == ""
    assert offline_model.assess(text) == offline_model.explain(text)


# ---- 4. masking
@pytest.mark.parametrize("text", [
    "Your OTP\n482913", "482913\nis your OTP", "OTP: 48-29-13", "call 98765\u200b43210", "call 98765\u200d43210",
    "aadhaar 2345.6789.0123", "card 4111.1111.1111.1111", "PAN ABCDE 1234 F", "call (98765) 43210"])
def test_private_numbers_are_masked(text):
    assert not any(c.isdigit() for c in mask_sensitive(text)[0])


def test_ordinary_words_are_not_masked_as_pan():
    assert mask_sensitive("hello 2024 a new year")[1] == {}


# ---- 5. short links
def test_short_links_differ_by_capitals(path):
    assert linked(path, "open bit.ly/AbCdE", "open bit.ly/aBcDe") == []
    assert len(cl.find_linked_cases(extract_indicators("see https://BIT.ly/AbCdE"), db_path=path)) == 1


def test_short_links_saved_by_earlier_versions_still_link(path):
    cl.record_case(indicators={"Phone numbers": ["6000000012"]}, db_path=path)
    old = hmac.new(KEY.encode(), b"Links|bit.ly/abcde", hashlib.sha256).hexdigest()
    with cl.db.connect(path) as conn:
        conn.execute("UPDATE indicators SET indicator_type = 'Links', indicator_value = ?", (old,))
    assert len(cl.find_linked_cases(extract_indicators("open bit.ly/AbCdE"), db_path=path)) == 1


# ---- 6. phone formats
@pytest.mark.parametrize("text", ["600.000.0012", "(60000) 00012", "60000*00012", "60000_00012", "60000 - 00012", "0091 6000000012",
                                  "60000\u200b00012", "６０００００００１２", "৬০০০০০০০১২", "6000 000 012"])
def test_phone_formats_link(path, text):
    assert len(linked(path, "call 6000000012 now", f"call {text} now")) == 1


@pytest.mark.parametrize("text", ["12.12.2026 10:30", "version 9.8.7.6", "Rs 65,432.10 paid", "192.168.44.55", "order 600-0000-00123"])
def test_these_are_not_phones(text):
    assert extract_indicators(text)["Phone numbers"] == []


@pytest.mark.parametrize("text", ["call 9999999999", "account no 000000000000", "UTR 111111111111"])
def test_filler_numbers_never_link(path, text):
    assert linked(path, text, text) == []


def test_chat_still_finds_the_number():
    res = analyze_chat("+91 (60000) 00012: Officer here, pay now or arrest\nMe: why?")
    assert cl.normalize_indicator("Phone numbers", res["iocs"]["Phone numbers"][0]) == "6000000012"
