"""The public page (docs/index.html) shows one worked example. It must match what the app really does."""
import html
import re
from pathlib import Path

from scamkavach.case_linker import match_rows
from scamkavach.masking import mask_sensitive
from scamkavach.rules import check_rules
from scamkavach.theme import verdict_html

PAGE = (Path(__file__).resolve().parents[1] / "docs" / "index.html").read_text(encoding="utf-8")
TEXT = html.unescape(re.sub(r"</?mark[^>]*>", "", PAGE))
MESSAGE = re.search(r"This is Inspector Rathore.*?98765 43210\.", TEXT).group()


def test_page_shows_the_real_masked_text():
    assert mask_sensitive(MESSAGE)[0] in TEXT


def test_page_shows_the_real_previews_and_fingerprints():
    for _, _, digest, preview in match_rows("C", MESSAGE, b"demo key for the public page only"):
        assert digest in TEXT and preview in TEXT


def test_page_counts_the_patterns_that_really_fire():
    assert len(check_rules(MESSAGE)["hits"]) == 6 and "Six scam patterns" in PAGE


def test_verdict_marks_the_right_band():
    for score, name in ((0, "Low"), (39, "Low"), (40, "Medium, from 40"), (69, "Medium, from 40"), (70, "High, from 70"), (100, "High, from 70")):
        out = verdict_html(score, "#000", "h", "s")
        assert f"<b>{name}</b>" in out and f"left:{score}%" in out
