"""The activity log: every change to the case database leaves an entry. Details are invented."""
import sqlite3

import pytest

from scamkavach import case_linker as cl
from scamkavach.indicators import extract_indicators
from test_app import app, button, captions, check     # noqa: F401  (app is a fixture)

TEXT = "Pay Rs 10 to kyc.verify@demobank now and share the OTP."


@pytest.fixture
def path(monkeypatch, tmp_path):
    for name in ("CASE_LINK_OLD_KEY", "DATABASE_URL", "STATION_ID"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CASE_LINK_KEY", "k" * 32)
    return tmp_path / "cases.db"


def save(path):
    return cl.record_case(raw_text=TEXT, indicators=extract_indicators(TEXT), db_path=path)["case_id"]


def actions(path):
    return [a["action"] for a in cl.load_activity(path)]


def shared_detail(path):
    save(path), save(path)
    _, kind, digest, preview = cl.load_shared(path)[0]
    return kind, digest, preview


def test_save_mark_and_undo_are_logged_newest_first(path, monkeypatch):
    monkeypatch.setenv("STATION_ID", "demo-unit")
    kind, digest, preview = shared_detail(path)
    cl.ignore_detail(kind, digest, preview, "genuine business", path)
    cl.restore_detail(kind, digest, path)
    log = cl.load_activity(path)
    assert [a["action"] for a in log] == ["Mark undone", "Marked not suspicious", "Case saved", "Case saved"]
    assert all("genuine business" in a["detail"] and preview in a["detail"] for a in log[:2])   # survives the undo
    assert {a["station_id"] for a in log} == {"demo-unit"}
    assert {a["detail"] for a in log[2:]} == {c["case_id"] for c in cl.load_tables(path)[0]}


def test_full_details_never_reach_the_log(path):
    kind, digest, preview = shared_detail(path)
    cl.ignore_detail(kind, digest, preview, "checked", path)
    everything = str(cl.load_activity(path))
    assert "kyc.verify" not in everything and digest not in everything


def test_repeating_a_mark_or_undo_adds_nothing(path):
    kind, digest, preview = shared_detail(path)
    for _ in range(2):
        cl.ignore_detail(kind, digest, preview, "checked", path)
    for _ in range(2):
        cl.restore_detail(kind, digest, path)
    assert actions(path).count("Marked not suspicious") == actions(path).count("Mark undone") == 1


def test_a_change_that_cannot_be_logged_does_not_happen(path, monkeypatch):
    kind, digest, preview = shared_detail(path)

    def broken(*args):
        raise RuntimeError("log failed")
    monkeypatch.setattr(cl, "_log", broken)
    with pytest.raises(RuntimeError):
        save(path)
    with pytest.raises(RuntimeError):
        cl.ignore_detail(kind, digest, preview, "checked", path)
    assert cl.count_cases(path)["cases"] == 2 and cl.load_ignored(path) == []


def test_an_older_database_gains_the_log_and_keeps_its_cases(path):
    case = save(path)
    with sqlite3.connect(path) as raw:
        raw.execute("DROP TABLE activity_log")
    cl.db._schema_ready.clear()
    assert actions(path) == []
    assert cl.load_tables(path)[0][0]["case_id"] == case


def sign_in(at, password):
    at.text_input(key="admin_pw").set_value(password)
    at.button(key="signin").click()
    at.run()
    assert not at.exception


def test_sign_ins_are_logged_without_the_password(app, tmp_path):
    app.run()
    sign_in(app, "wrong-guess")
    sign_in(app, "right-password")
    app.run()
    assert "Activity log" in " ".join(m.value for m in app.markdown)
    button(app, "Sign out").click()
    app.run()
    db = tmp_path / "cases.db"
    assert actions(db) == ["Signed out", "Signed in", "Wrong password"]
    assert "wrong-guess" not in str(cl.load_activity(db)) and "right-password" not in str(cl.load_activity(db))


def test_guesses_during_a_lock_do_not_flood_the_log(app, tmp_path):
    app.run()
    for n in range(9):
        sign_in(app, f"guess {n}")
    assert actions(tmp_path / "cases.db") == ["Wrong password, sign-in locked"] + ["Wrong password"] * 4


def test_sign_in_still_works_when_the_log_cannot_be_written(app, monkeypatch):
    def down(*args, **kwargs):
        raise OSError("database down")
    monkeypatch.setattr(cl, "log_activity", down)
    app.run()
    sign_in(app, "right-password")
    assert app.session_state["is_admin"]


def test_visitors_cannot_see_the_log(app):
    app.run()
    check(app)
    assert "Activity log" not in " ".join(m.value for m in app.markdown) and "sign-ins" not in captions(app)


def test_a_blank_password_is_not_counted_as_a_guess(app, tmp_path):
    app.run()
    for _ in range(6):
        sign_in(app, "")
        assert [e.value for e in app.error] == ["Type the password first."]
    sign_in(app, "right-password")
    assert app.session_state["is_admin"]
    assert actions(tmp_path / "cases.db") == ["Signed in"]


def test_the_password_box_and_button_are_one_form(app):
    """Outside a form, pressing Tab before clicking sent an empty password."""
    app.run()
    assert app.text_input(key="admin_pw").proto.form_id == app.button(key="signin").proto.form_id == "signin_form"
