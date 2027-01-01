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
    for fn in (case_linker.record_case, case_linker.find_linked_cases, case_linker.load_tables, case_linker.load_ignored,
               case_linker.load_shared, case_linker.load_evidence, case_linker.count_cases,
               case_linker.ignore_detail, case_linker.restore_detail, case_linker.log_activity, case_linker.load_activity):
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


def saved_cases(tmp_path):
    return case_linker.load_tables(tmp_path / "cases.db")[0]


def test_case_is_saved_only_on_click_and_then_links(app, monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    assert "No saved case shares" in check(app.run())
    check(app)
    assert saved_cases(tmp_path) == []

    button(app, "Save as case").click()
    app.run()
    assert not app.exception
    assert "Saved as case" in app.success[0].value
    assert not any(b.label == "Save as case" for b in app.button)
    app.run()                                   # a rerun must not save it again
    assert len(saved_cases(tmp_path)) == 1

    check(app)
    assert any("shares" in m.value and "98XXXXXX10" in m.value for m in app.markdown)
    assert len(saved_cases(tmp_path)) == 1


def test_chat_is_saved_only_on_click(app, monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    app.run()
    app.session_state["mode"] = "A whole chat"
    app.run()
    app.text_area(key="chat_in").set_value("Officer: You will be arrested. Transfer money to account no. 000450012345\nMe: paid, UTR 126320000202")
    app.button(key="chat_go").click()
    app.run()
    assert not app.exception
    assert saved_cases(tmp_path) == []
    app.button(key="save_chat_case").click()
    app.run()
    assert not app.exception
    assert len(saved_cases(tmp_path)) == 1


def test_demo_finds_the_network_without_any_setup(app, tmp_path):
    app.run()
    app.session_state["mode"] = "Demo: find the network"
    app.run()
    app.button(key="demo_go").click()
    app.run()
    assert not app.exception
    assert any("11 connected complaints" in m.value for m in app.markdown)
    assert app.metric[0].value == "₹20,85,000"
    assert not (tmp_path / "cases.db").exists()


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


def test_ai_is_called_once_then_paused_for_everyone(app, monkeypatch):
    from scamkavach import analyzer
    calls = []

    def busy(text):
        calls.append(text)
        return {"error": "The AI service is busy.", "_reason": "rate_limited"}
    monkeypatch.setenv("GEMINI_API_KEY", "fake")
    monkeypatch.setattr(analyzer, "analyze_message", busy)
    check(app.run())
    check(app)
    other = AppTest.from_file(APP, default_timeout=60).run()
    assert "offline model" in check(other)
    assert len(calls) == 1


def test_investigator_marks_a_detail_as_not_suspicious_and_undoes_it(app, monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    for _ in range(2):
        case_linker.record_case(indicators={"Phone numbers": ["6999999999"], "UPI IDs": ["a.b@demobank"]},
                                db_path=tmp_path / "cases.db")
    app.run()
    app.session_state["is_admin"] = True
    app.run()
    app.button(key="ignore_go").click()
    app.run()
    assert "Write a reason" in app.error[0].value
    next(t for t in app.text_input if t.label == "Reason").set_value("courier")
    app.button(key="ignore_go").click()
    app.run()
    assert not app.exception
    assert [i["indicator_type"] for i in case_linker.load_ignored()] == ["Phone numbers"]
    assert next(t for t in app.text_input if t.label == "Reason").value == ""
    app.button(key="ignore_go").click()         # a second press must not mark the next detail
    app.run()
    assert len(case_linker.load_ignored()) == 1
    next(b for b in app.button if b.label == "Undo").click()
    app.run()
    assert not app.exception
    assert app.button(key="ignore_go")


def test_warns_before_saving_the_same_message_twice(app, monkeypatch):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    check(app.run())
    assert not any("may already be saved" in w.value for w in app.warning)
    button(app, "Save as case").click()
    app.run()
    check(app)
    assert any("may already be saved" in w.value and "same message" in w.value for w in app.warning)
    assert button(app, "Save as case")          # only a warning: a second victim can still be saved


def test_investigator_sees_old_networks_and_possible_repeats(app, monkeypatch):
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    monkeypatch.setattr(case_linker.load_tables, "__defaults__", (case_linker.load_tables.__defaults__[0], 1))
    for text in ("first words", "first words", "other words"):
        case_linker.record_case(raw_text=text, indicators={"Phone numbers": ["6000000012"]})
    case_linker.record_case(raw_text="newest", indicators={"Phone numbers": ["6000000099"]})
    app.run()
    app.session_state["is_admin"] = True
    app.run()
    assert not app.exception
    assert next(m for m in app.metric if m.label == "Cases").value == "4"
    assert "latest 1 cases" in captions(app)
    assert any("3 cases may be the same complaint" in w.value and "leaves 2" in w.value for w in app.warning)


def _feed(monkeypatch, reply):
    import io
    import urllib.request
    import streamlit as st

    def urlopen(*args, **kwargs):
        if reply is None:
            raise OSError("offline")
        return io.BytesIO(reply)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    st.cache_data.clear()


def test_news_sits_beside_every_mode_and_escapes_headlines(monkeypatch):
    _feed(monkeypatch, b"<rss><channel><item><title>Fake &lt;img src=x onerror=alert(1)&gt; arrest</title>"
                       b"<link>https://example.com/a?b=1&amp;quot;c</link><source>A &lt;b&gt;Paper&lt;/b&gt;</source></item></channel></rss>")
    app = AppTest.from_file(APP, default_timeout=60).run()
    for mode in ("One message", "A whole chat", "Demo: find the network"):
        app.session_state["mode"] = mode
        app.run()
        assert not app.exception
        item = next(m.value for m in app.markdown if 'class="news"' in m.value)
        assert "&lt;img src=x" in item and "<img" not in item and "<b>" not in item


def test_news_shows_safety_tips_when_the_feed_is_down(monkeypatch):
    _feed(monkeypatch, None)
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception and any("Call 1930 immediately" in m.value for m in app.markdown)
