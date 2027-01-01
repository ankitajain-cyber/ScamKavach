"""Extraction of account and payment details, and finding connected cases. All details are invented."""
import json

import pytest

from scamkavach import DATA_DIR
from scamkavach.case_linker import find_linked_cases, match_rows, record_case
from scamkavach.chat_analysis import analyze_chat
from scamkavach.indicators import extract_indicators
from scamkavach.masking import mask_sensitive
from scamkavach.network import find_networks, network_dot


@pytest.mark.parametrize("text", [
    "Send to account no. 000450012345", "a/c 0004 5001 2345 IFSC DEMO0000045", "A/C No: 0004-5001-2345",
    "khata number 000450012345", "खाता संख्या ०००४५००१२३४५", "pay 000450012345, IFSC DEMO0000045"])
def test_bank_account_formats(text):
    found = extract_indicators(text)
    assert found["Bank accounts"] == ["000450012345"]
    assert found["Phone numbers"] == []


@pytest.mark.parametrize("text", [
    "Your a/c X4821 debited by Rs 2,000", "order 000450012345 shipped", "from your account. Call 6000000011",
    "account me paise gaye, call 6000000011", "account 12345678"])
def test_other_numbers_are_not_accounts(text):
    assert extract_indicators(text)["Bank accounts"] == []


@pytest.mark.parametrize("text,utr", [
    ("UTR 126320000202", "126320000202"), ("UPI Ref No: 126320000202", "126320000202"),
    ("Txn ID 126320000202", "126320000202"), ("utr no. demon26320000101", "DEMON26320000101"),
    ("RTGS ref DEMOR52026110100012345", "DEMOR52026110100012345")])
def test_utr_formats(text, utr):
    found = extract_indicators(text)
    assert found["UTRs"] == [utr]
    assert found["Bank accounts"] == found["Phone numbers"] == []


@pytest.mark.parametrize("text", ["order 126320000202", "UTR will be shared soon", "UTR 12345", "transaction id pending"])
def test_other_numbers_are_not_utrs(text):
    assert extract_indicators(text)["UTRs"] == []


@pytest.mark.parametrize("text", ["6000000012", "60000 00012", "+91-6000000012", "06000000012", "600-000-0012",
                                  "6 0 0 0 0 0 0 0 1 2", "६००००००० १२".replace(" ", "")])
def test_phone_written_differently_still_links(monkeypatch, tmp_path, text):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    path = tmp_path / "cases.db"
    record_case(indicators={"Phone numbers": ["6000000012"]}, db_path=path)
    assert len(find_linked_cases(extract_indicators(f"call {text} now"), db_path=path)) == 1


@pytest.mark.parametrize("text", ["on 9-12-2026 at 10:30", "₹ 6 500 and 7 200"])
def test_dates_and_amounts_are_not_phones(text):
    assert extract_indicators(text)["Phone numbers"] == []


@pytest.mark.parametrize("text", ["call 6 0 0 0 0 0 0 0 1 2", "call ६००००००० १२".replace(" १", "१"), "otp is 4 8 2 9 1 3",
                                  "a/c 0004 5001 2345", "UTR DEMON26320000101"])
def test_disguised_numbers_are_masked_before_ai(text):
    assert not any(ch.isdigit() for ch in mask_sensitive(text)[0])


def test_utr_written_by_the_victim_is_kept():
    res = analyze_chat("Officer: Pay now or arrest warrant. Send money to account no. 000450012345\nMe: paid, UTR 126320000202")
    assert res["iocs"]["UTRs"] == ["126320000202"]
    assert res["iocs"]["Bank accounts"] == ["000450012345"]


def test_network_joins_cases_through_a_middle_case():
    nets = find_networks([("A", "Phone", "1", "p"), ("B", "Phone", "1", "p"), ("B", "UPI", "2", "u"),
                          ("C", "UPI", "2", "u"), ("D", "UPI", "9", "x"), ("E", "Phone", "2", "different type, same key")])
    assert [n["cases"] for n in nets] == [["A", "B", "C"]]
    assert [s["cases"] for s in nets[0]["shared"]] == [["A", "B"], ["B", "C"]]


def test_network_drawing_escapes_untrusted_text():
    dot = network_dot({"cases": ["A", "B"], "shared": [{"type": "Links", "preview": 'x" ]; evil \\', "cases": ["A", "B"]}]})
    assert 'Link: x\\" ]; evil \\\\"' in dot


def test_demo_hides_one_network_of_eleven():
    cases = json.loads((DATA_DIR / "demo_complaints.json").read_text(encoding="utf-8"))["complaints"]
    assert len(cases) == 30
    nets = find_networks(r for c in cases for r in match_rows(c["id"], c["text"], b"test"))
    assert [len(n["cases"]) for n in nets] == [11, 2]
    assert max(len(s["cases"]) for s in nets[0]["shared"]) == 3      # no single detail gives it away
    members = [c for c in cases if c["id"] in nets[0]["cases"]]
    assert len({c["station"] for c in members}) == 6
