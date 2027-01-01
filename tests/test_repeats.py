"""Networks over every saved case, and hints that two cases are one complaint. All details are invented."""
import pytest

from scamkavach import case_linker as cl
from scamkavach.network import SAME_MESSAGE, SAME_UTR, find_networks, part_to_draw, possible_repeats

PHONE = {"Phone numbers": ["6000000012"]}


@pytest.fixture
def path(monkeypatch, tmp_path):
    for name in ("CASE_LINK_OLD_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    return tmp_path / "cases.db"


def save(path, n, indicators=PHONE, text="", **more):
    cl.record_case(case_id=n, raw_text=text, indicators=indicators, db_path=path, **more)


def test_shared_details_cover_cases_older_than_the_table_limit(path):
    save(path, "old-1")
    save(path, "old-2")
    for i in range(5):
        save(path, f"new-{i}", {"Phone numbers": [f"600000010{i}"]})
    assert len(cl.load_tables(path, limit=3)[0]) == 3
    assert [n["cases"] for n in find_networks(cl.load_shared(path))] == [["old-1", "old-2"]]
    assert cl.count_cases(path)["cases"] == 7


def test_shared_details_leave_out_ignored_ones(path):
    save(path, "a")
    save(path, "b")
    _, kind, digest, preview = cl.load_shared(path)[0]
    cl.ignore_detail(kind, digest, preview, "courier", db_path=path)
    assert cl.load_shared(path) == []
    cl.restore_detail(kind, digest, db_path=path)
    assert len(cl.load_shared(path)) == 2


def test_no_database_yet(path):
    assert cl.load_shared(path) == []
    assert cl.count_cases(path)["cases"] == 0
    assert not path.exists()


@pytest.mark.parametrize("new,why", [
    (dict(indicators={"UTRs": ["126320000202"]}), [SAME_UTR]),
    (dict(evidence=[cl.compute_sha256("pay now")]), [SAME_MESSAGE]),
    (dict(evidence=["img"]), [SAME_MESSAGE]),
    (dict(indicators=PHONE, evidence=["another", ""]), []),
])
def test_repeat_hint_when_searching(path, new, why):
    save(path, "a", {**PHONE, "UTRs": ["126320000202"]}, text="pay now", image_sha256="img")
    assert [c["repeat"] for c in cl.find_linked_cases(db_path=path, **new)] == [why]


def test_missing_hashes_are_not_the_same_evidence(path):
    save(path, "a")
    save(path, "b")
    assert possible_repeats(find_networks(cl.load_shared(path))[0], cl.load_evidence(["a", "b"], path)) == ([], 2)


def test_possible_repeats_count_each_complaint_once(path):
    utr = {**PHONE, "UTRs": ["126320000202"]}
    save(path, "a", utr, text="one")
    save(path, "b", utr, text="two")
    save(path, "c", text="two")                 # b and c share the message, a and b the payment: all one complaint
    save(path, "d", text="three")
    net = find_networks(cl.load_shared(path))[0]
    groups, count = possible_repeats(net, cl.load_evidence(net["cases"], path))
    assert [(g["why"], g["cases"]) for g in groups] == [(SAME_UTR, ["a", "b"]), (SAME_MESSAGE, ["b", "c"])]
    assert count == 2


def test_large_network_is_cut_down_for_drawing_but_keeps_the_linking_case():
    rows = [(f"c{i:03d}", "Phone numbers", "1", "p") for i in range(100)] + [("c099", "UPI IDs", "2", "u"), ("x", "UPI IDs", "2", "u")]
    net = find_networks(rows)[0]
    part = part_to_draw(net)
    assert len(part["cases"]) == 40 and "c099" in part["cases"]
    assert {s["type"] for s in part["shared"]} == {"Phone numbers", "UPI IDs"}
    assert len(net["cases"]) == 101             # the original is untouched
    small = find_networks(rows[:5])[0]
    assert part_to_draw(small) is small
