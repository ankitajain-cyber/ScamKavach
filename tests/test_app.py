"""Runs the real app without a browser, network or API key."""
import urllib.request
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from scamkavach import case_linker

APP = str(Path(__file__).resolve().parent.parent / "app.py")
SCAM = "Your SBI account is blocked. Update KYC now at http://sbi-kyc.xyz and call 9876543210"


@pytest.fixture
def app(monkeypatch, tmp_path):
    def offline(*args, **kwargs):
        raise OSError("no network in tests")
    monkeypatch.setattr(urllib.request, "urlopen", offline)
    for name in ("GEMINI_API_KEY", "CASE_LINK_KEY", "CASE_LINK_OLD_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ADMIN_PASSWORD", "right-password")
    monkeypatch.setattr(case_linker.db.connect.__wrapped__, "__defaults__", (tmp_path / "cases.db",))
    for fn in (case_linker.record_case, case_linker.find_linked_cases, case_linker.load_tables):
        monkeypatch.setattr(fn, "__defaults__", tuple(
            tmp_path / "cases.db" if d == case_linker.DEFAULT_DB_PATH else d for d in fn.__defaults__))
    st.cache_resource.clear()
    st.cache_data.clear()
    return AppTest.from_file(APP, default_timeout=60)


def button(at, label):
    return next(b for b in at.button if b.label == label)


def captions(at):
    return " ".join(c.value for c in at.caption)


def check(at):
    at.text_area(key="message").set_value(SCAM)
    button(at, "Check message").click()
    at.run()
    assert not at.exception
    return captions(at)


def test_check_works_but_is_not_saved_without_a_key(app):
    text = check(app.run())
    assert "switched off because this server has no private case key" in text
    assert "Saved as case" not in text


def test_second_check_links_to_the_first(app, monkeypatch):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    assert "No earlier case shares" in check(app.run())
    text = check(app)
    assert "Saved as case" in text
    assert any("shares" in m.value and "98XXXXXX10" in m.value for m in app.markdown)


def test_sign_in_lock_holds_in_a_new_browser_session(app):
    def sign_in(at, password):
        at.text_input(key="admin_pw").set_value(password)
        at.button(key="signin").click()
        at.run()
        assert not at.exception
        return " ".join(e.value for e in at.error)

    app.run()
    assert sign_in(app, "wrong") == "Wrong password."
    for _ in range(4):
        message = sign_in(app, "wrong")
    assert "Try again in 15 min" in message
    other = AppTest.from_file(APP, default_timeout=60).run()
    assert "Too many wrong passwords" in sign_in(other, "right-password")
    assert not other.session_state["is_admin"]
