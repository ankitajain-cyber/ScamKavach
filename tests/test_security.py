"""Private key, case linking across keys, sign-in lockout and the evaluation retry."""
import hashlib
import hmac
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
import evaluate  # noqa: E402
from scamkavach import analyzer, case_linker  # noqa: E402
from scamkavach.login_guard import LoginGuard  # noqa: E402

KEY_A, KEY_B = "a" * 32, "b" * 32
PHONE = {"Phone numbers": ["+91 98765 43210"]}


@pytest.fixture(autouse=True)
def clean_settings(monkeypatch):
    for name in ("CASE_LINK_KEY", "CASE_LINK_OLD_KEY", "DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("key", [None, "   ", "x" * 31, case_linker._OLD_PUBLIC_KEY,
                                 "generate-with: python -c 'import secrets; print(secrets.token_hex(32))'"])
def test_nothing_is_saved_without_a_private_key(monkeypatch, tmp_path, key):
    if key is not None:
        monkeypatch.setenv("CASE_LINK_KEY", key)
    path = tmp_path / "cases.db"
    with pytest.raises(case_linker.CaseKeyError):
        case_linker.record_case(raw_text="hello", indicators=PHONE, db_path=path)
    with pytest.raises(case_linker.CaseKeyError):
        case_linker.find_linked_cases(PHONE, db_path=path)
    assert not path.exists()


def test_same_number_links_two_cases(monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", KEY_A)
    path = tmp_path / "cases.db"
    first = case_linker.record_case(indicators=PHONE, db_path=path)["case_id"]
    second = case_linker.record_case(indicators={"Phone numbers": ["09876543210"]}, db_path=path)["case_id"]
    linked = case_linker.find_linked_cases(PHONE, exclude_case_id=second, db_path=path)
    assert [c["case_id"] for c in linked] == [first]
    assert linked[0]["matched_indicators"] == ["Phone numbers: 98XXXXXX10"]


def test_cases_saved_with_the_old_public_key_still_link(monkeypatch, tmp_path):
    path = tmp_path / "cases.db"
    with monkeypatch.context() as m:        # save a case the way earlier versions did
        m.setattr(case_linker, "_secret_key", lambda: b"scamkavach-local-dev-key-change-me")
        old = case_linker.record_case(indicators=PHONE, db_path=path)["case_id"]
    monkeypatch.setenv("CASE_LINK_KEY", KEY_A)
    assert [c["case_id"] for c in case_linker.find_linked_cases(PHONE, db_path=path)] == [old]


def test_new_cases_are_saved_with_the_private_key_only(monkeypatch, tmp_path):
    monkeypatch.setenv("CASE_LINK_KEY", KEY_A)
    path = tmp_path / "cases.db"
    case_linker.record_case(indicators=PHONE, db_path=path)
    with case_linker.db.connect(path) as conn:
        stored = [r["indicator_value"] for r in conn.query("SELECT indicator_value FROM indicators")]
    assert stored == [hmac.new(KEY_A.encode(), b"Phone numbers|9876543210", hashlib.sha256).hexdigest()]


def test_changed_key_links_old_cases_through_old_key_setting(monkeypatch, tmp_path):
    path = tmp_path / "cases.db"
    monkeypatch.setenv("CASE_LINK_KEY", KEY_A)
    case_linker.record_case(indicators=PHONE, db_path=path)
    monkeypatch.setenv("CASE_LINK_KEY", KEY_B)
    assert case_linker.find_linked_cases(PHONE, db_path=path) == []
    monkeypatch.setenv("CASE_LINK_OLD_KEY", KEY_A)
    assert len(case_linker.find_linked_cases(PHONE, db_path=path)) == 1


def test_sign_in_locks_after_five_wrong_passwords_then_reopens():
    now = [0.0]
    guard = LoginGuard(clock=lambda: now[0])
    for _ in range(4):
        assert not guard.try_password("wrong", "right")
    assert guard.minutes_left() == 0
    assert not guard.try_password("wrong", "right")
    assert guard.minutes_left() == 15
    assert not guard.try_password("right", "right")      # refused while locked
    now[0] = 15 * 60
    assert guard.minutes_left() == 0
    assert guard.try_password("right", "right")


def test_right_password_resets_the_count():
    guard = LoginGuard()
    for _ in range(3):
        for _ in range(4):
            guard.try_password("wrong", "right")
        assert guard.try_password("right", "right")


def test_evaluation_retries_when_gemini_is_busy(monkeypatch):
    replies = [{"error": "busy", "_reason": "rate_limited"}, {"label": "Phishing", "confidence": 90}]
    monkeypatch.setattr(analyzer, "analyze_message", lambda text: replies.pop(0))
    monkeypatch.setattr(evaluate.time, "sleep", lambda s: None)
    assert evaluate.gemini_risk("text", 0) == 54


def test_evaluation_stops_on_other_errors(monkeypatch):
    monkeypatch.setattr(analyzer, "analyze_message", lambda text: {"error": "no key", "_reason": "not_configured"})
    with pytest.raises(RuntimeError):
        evaluate.gemini_risk("text", 0)
