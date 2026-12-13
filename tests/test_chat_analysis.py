"""Run with:  python -m pytest tests   (or: python tests/test_chat_analysis.py)
All chats are fictional."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scamkavach.chat_analysis import analyze_chat, parse_chat

ANDROID_DIGITAL_ARREST = """12/11/26, 10:02 am - Messages and calls are end-to-end encrypted. No one outside of this chat can read them.
12/11/26, 10:02 am - +91 98765 43210: Hello sir, this is Inspector Rathore from Mumbai Cyber Cell.
12/11/26, 10:03 am - +91 98765 43210: A parcel in your name with illegal drugs was seized by customs. FIR no 4471 is registered.
12/11/26, 10:04 am - Priya: What? I never sent any parcel
12/11/26, 10:05 am - +91 98765 43210: You are under digital arrest. Non-bailable warrant will be issued within 2 hours.
12/11/26, 10:06 am - +91 98765 43210: Join Skype video call now and do not disconnect. Don't tell your family, this is confidential.
12/11/26, 10:20 am - +91 98765 43210: To verify your funds transfer Rs 2,50,000 to safe custody account. UPI: rbi.verify@ybl
12/11/26, 10:41 am - Priya: I have transferred the money. Please close the case."""

IOS_JOB = """[05/12/2026, 18:01:10] HR Neha: Congratulations! You are selected for part time job. Earn Rs 3000 daily by liking YouTube videos.
[05/12/2026, 18:02:44] Rahul: ok how
[05/12/2026, 18:03:12] HR Neha: Join our telegram group. First prepaid task needs Rs 1000 registration fee.
[05/12/2026, 18:05:00] Rahul: paid"""

TELEGRAM = """Support Desk, [01.12.2026 09:15]: Dear customer your SBI KYC is pending, account will be blocked today.
Support Desk, [01.12.2026 09:16]: Share the OTP sent to your phone to update KYC immediately.
Amit, [01.12.2026 09:20]: OTP is 482913"""

SAFE = """Mom: Beta khana kha liya?
Me: Haan mummy, abhi khaya
Mom: Theek hai, kal sham ko call karna
Me: Pakka, good night"""


def test_android_digital_arrest():
    r = analyze_chat(ANDROID_DIGITAL_ARREST)
    assert r["suspect"] == "+91 98765 43210"
    assert all(m.sender != "Unknown" for m in r["messages"])   # system notice skipped
    assert r["stages_reached"] == [1, 2, 3, 4, 5]
    assert any(c == "Money sent" for c, _ in r["compliance"])
    assert r["risk"] >= 85
    assert r["escalation_minutes"] == 18
    assert "rbi.verify@ybl" in r["iocs"]["UPI IDs"]


def test_ios_job_scam():
    r = analyze_chat(IOS_JOB)
    assert r["suspect"] == "HR Neha" and 5 in r["stages_reached"] and r["compliance"]


def test_telegram_otp_shared():
    r = analyze_chat(TELEGRAM)
    assert len(parse_chat(TELEGRAM)) == 3
    assert r["suspect"] == "Support Desk"
    assert any(c == "OTP or PIN shared" for c, _ in r["compliance"])


def test_safe_family_chat():
    r = analyze_chat(SAFE)
    assert r["risk"] < 40 and not r["compliance"] and r["furthest_stage"] <= 1


def test_continuation_lines_and_limits():
    msgs = parse_chat("A: line one\nstill line one\nB: second")
    assert len(msgs) == 2 and "still line one" in msgs[0].text


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn(); print("ok", name)


def test_sender_number_is_indicator():
    r = analyze_chat(ANDROID_DIGITAL_ARREST)
    assert any("98765" in p or "43210" in p for p in r["iocs"]["Phone numbers"]), r["iocs"]


if __name__ == "__main__":
    test_sender_number_is_indicator()
    print("sender number test ok")
