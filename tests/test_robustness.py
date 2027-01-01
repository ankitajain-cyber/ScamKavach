"""Innocent shared details, disguised details and AI failures. All details are invented."""
import hashlib
import hmac

import pytest

from scamkavach import analyzer, case_linker as cl
from scamkavach.ai_pause import AiPause
from scamkavach.indicators import extract_indicators
from scamkavach.masking import mask_sensitive

KEY = "k" * 32


@pytest.fixture
def path(monkeypatch, tmp_path):
    for name in ("CASE_LINK_OLD_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CASE_LINK_KEY", KEY)
    return tmp_path / "cases.db"


def digest(kind, value, key=KEY):
    return hmac.new(key.encode(), f"{kind}|{value}".encode(), hashlib.sha256).hexdigest()


# ---- details marked as not suspicious
def test_ignored_detail_stops_linking_and_can_be_restored(path):
    courier, gang = {"Phone numbers": ["6999999999"]}, {"Phone numbers": ["6000000012"]}
    cl.record_case(indicators=courier, db_path=path)
    cl.record_case(indicators=gang, db_path=path)
    d = digest("Phone numbers", "6999999999")
    cl.ignore_detail("Phone numbers", d, "69XXXXXX99", "courier", db_path=path)
    cl.ignore_detail("Phone numbers", d, "69XXXXXX99", "again", db_path=path)        # twice is harmless
    assert cl.find_linked_cases(courier, db_path=path) == []
    assert len(cl.find_linked_cases(gang, db_path=path)) == 1
    assert [i["reason"] for i in cl.load_ignored(db_path=path)] == ["courier"]
    cl.restore_detail("Phone numbers", d, db_path=path)
    assert len(cl.find_linked_cases(courier, db_path=path)) == 1


def test_ignored_detail_also_covers_cases_saved_with_the_old_key(monkeypatch, path):
    with monkeypatch.context() as m:
        m.setattr(cl, "_secret_key", lambda: cl._OLD_PUBLIC_KEY.encode())
        cl.record_case(indicators={"Phone numbers": ["6999999999"]}, db_path=path)
    cl.ignore_detail("Phone numbers", digest("Phone numbers", "6999999999"), "p", "courier", db_path=path)
    assert cl.find_linked_cases({"Phone numbers": ["6999999999"]}, db_path=path) == []


def test_ignoring_needs_a_reason(path):
    with pytest.raises(ValueError):
        cl.ignore_detail("Phone numbers", "x", "p", "  ", db_path=path)


def test_government_and_home_pages_never_link(path):
    for link in ("https://cybercrime.gov.in", "https://www.amazon.in/"):
        cl.record_case(indicators={"Links": [link]}, db_path=path)
        assert cl.find_linked_cases({"Links": [link]}, db_path=path) == []
    fake = {"Links": ["http://cybercrime-gov.in/pay"]}
    cl.record_case(indicators=fake, db_path=path)
    assert len(cl.find_linked_cases(fake, db_path=path)) == 1


# ---- disguised details
@pytest.mark.parametrize("text,kind,value", [
    ("call 6OOOO 12345", "Phone numbers", "60000 12345"), ("call 98765O43l0", "Phone numbers", "9876504310"),
    ("pay on UPI pay.help7 at demobank", "UPI IDs", "pay.help7@demobank"), ("UPI id: rahul at ybl", "UPI IDs", "rahul@ybl"),
    ("rahul(at)ybl", "UPI IDs", "rahul@ybl"), ("officer7(at)verify7.example", "Emails", "officer7@verify7.example"),
    ("open update7.example/pay", "Links", "update7.example/pay"), ("redeem at sbi-rewardz.in", "Links", "sbi-rewardz.in"),
    ("hxxp://bad[.]example/a", "Links", "http://bad.example/a"),
    ("transfer to SBI 000700000012 today", "Bank accounts", "000700000012"), ("send to 0007 0000 0012", "Bank accounts", "000700000012")])
def test_disguised_details_are_found(text, kind, value):
    found = extract_indicators(text)
    assert found[kind] == [value]
    assert [k for k, v in found.items() if v] == [kind]


@pytest.mark.parametrize("text", [
    "I paid.in cash", "He came.me too", "UPI is at risk", "look at sbi", "meet at station", "open challan.apk",
    "call SBI 18001234567", "Sent Rs.500 on 12.12.2026", "version 2.in beta", "90 lollipop Ill loool"])
def test_ordinary_text_gives_no_details(text):
    assert {k: v for k, v in extract_indicators(text).items() if v} == {}


@pytest.mark.parametrize("text", ["call SBI 919876543210", "send to 09876543210", "call SBI 9876543210"])
def test_phone_after_a_bank_name_is_not_an_account(text):
    found = extract_indicators(text)
    assert found["Bank accounts"] == [] and len(found["Phone numbers"]) == 1


def test_email_is_not_also_a_link():
    found = extract_indicators("write to a.b@verify-7.example or pay.desk.com@ybl")
    assert found["Links"] == []


@pytest.mark.parametrize("text", ["call 6OOOO12345", "transfer to SBI 000700000012"])
def test_disguised_numbers_are_masked_before_ai(text):
    assert not any(c.isdigit() for c in mask_sensitive(text)[0])


def test_same_link_written_differently_links(path):
    cl.record_case(indicators={"Links": ["https://www.update7.example/pay/"]}, db_path=path)
    assert len(cl.find_linked_cases({"Links": ["update7.example/pay"]}, db_path=path)) == 1


@pytest.mark.parametrize("old", ["http://update7.example/pay", "https://www.update7.example/pay/", "www.update7.example/pay"])
def test_links_saved_by_earlier_versions_still_link(path, old):
    cl.record_case(indicators={"Phone numbers": ["6000000012"]}, db_path=path)
    with cl.db.connect(path) as conn:       # as stored before links were simplified
        conn.execute("UPDATE indicators SET indicator_type = ?, indicator_value = ?", ("Links", digest("Links", old)))
    assert len(cl.find_linked_cases({"Links": ["update7.example/pay"]}, db_path=path)) == 1


# ---- AI failures
def test_pause_grows_then_lets_one_caller_try():
    now = [0.0]
    p = AiPause(clock=lambda: now[0])
    assert p.may_call() and p.may_call()
    p.failed(0.0)
    p.failed(0.0)                           # a second call from the same moment is the same outage
    now[0] = 59
    assert not p.may_call()
    now[0] = 60
    assert p.may_call() and not p.may_call()
    p.failed(60)
    now[0] = 179
    assert not p.may_call()
    now[0] = 180
    assert p.may_call()
    p.worked()
    assert p.may_call() and p.may_call()


def test_pause_never_exceeds_30_minutes():
    now = [0.0]
    p = AiPause(clock=lambda: now[0])
    for _ in range(12):
        p.failed(now[0])
        now[0] += 30 * 60
        assert p.may_call()


@pytest.mark.parametrize("code,reason", [(429, "rate_limited"), (503, "unavailable"), (None, "unavailable"), (400, "failed")])
def test_analyzer_says_why_it_failed(monkeypatch, code, reason):
    class Boom(Exception):
        pass
    boom = Boom()
    if code:
        boom.code = code

    class Client:
        def __init__(self, **kwargs):
            self.models = self

        def generate_content(self, **kwargs):
            raise boom
    monkeypatch.setattr(analyzer.genai, "Client", Client)
    monkeypatch.setenv("GEMINI_API_KEY", "fake")
    assert analyzer.analyze_message("hello")["_reason"] == reason
