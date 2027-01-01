"""Part of a phone number must not join cases; complete numbers must link exactly as before."""
import hashlib
import hmac

import pytest

from scamkavach import case_linker as cl
from scamkavach.network import find_networks

KEY = "k" * 48


@pytest.fixture
def path(monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", KEY)
    return tmp_path / "c.db"


@pytest.mark.parametrize("part", ["833", "877", "1930", "98765", "+91", "98765 4321", "12212026", "9" + "12345678" * 2, "unknown"])
def test_part_of_a_number_joins_nothing(path, part):
    phone = {"Phone numbers": [part]}
    for _ in range(2):
        cl.record_case(indicators=phone, db_path=path)
    assert cl.find_linked_cases(phone, db_path=path) == []
    assert find_networks(cl.load_shared(path)) == [] and cl.count_cases(path)["indicators"] == 0


@pytest.mark.parametrize("first, second", [
    ("6000000012", "+91 60000 00012"), ("06000000012", "0091 6000000012"), ("8334101092", "833-410-1092"),
    ("+44 7911 123456", "447911123456")])
def test_complete_numbers_still_link(path, first, second):
    cl.record_case(indicators={"Phone numbers": [first]}, db_path=path)
    assert len(cl.find_linked_cases({"Phone numbers": [second]}, db_path=path)) == 1


def test_other_details_in_the_same_case_still_link(path):
    cl.record_case(indicators={"Phone numbers": ["833"], "UPI IDs": ["a.b@demobank"]}, db_path=path)
    linked = cl.find_linked_cases({"Phone numbers": ["833"], "UPI IDs": ["a.b@demobank"]}, db_path=path)
    assert len(linked) == 1 and len(linked[0]["matched_indicators"]) == 1


def test_fingerprints_of_saved_numbers_have_not_changed():
    row = cl._flatten_indicators({"Phone numbers": ["+91 60000 00012"]}, KEY.encode())
    assert row == [("Phone numbers", hmac.new(KEY.encode(), b"Phone numbers|6000000012", hashlib.sha256).hexdigest(), "60XXXXXX12")]
