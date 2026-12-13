"""Offline checks for masking, indicator extraction, rules and the built-in model.
Run with:  python -m pytest tests
All messages are fictional."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scamkavach import offline_model  # noqa: E402
from scamkavach.indicators import extract_indicators  # noqa: E402
from scamkavach.masking import mask_sensitive  # noqa: E402
from scamkavach.rules import check_rules  # noqa: E402

SCAM = "Your SBI account is blocked. Update KYC now at http://sbi-kyc.xyz and send the OTP you receive."
SAFE = "Bhai, aaj raat dinner ke liye bahar chalein? Mai 8 baje tak ready ho jaunga."


def test_masking_hides_otp_and_account_number():
    masked, counts = mask_sensitive("Your OTP is 482913, a/c 123456789012")
    assert "482913" not in masked and "123456789012" not in masked
    assert counts


def test_indicators_are_extracted():
    found = extract_indicators("Pay to fraud@ybl or visit http://bad.xyz, call 9876543210")
    assert found["UPI IDs"] == ["fraud@ybl"]
    assert found["Links"] == ["http://bad.xyz"]
    assert found["Phone numbers"] == ["9876543210"]


def test_rules_score_scam_above_safe():
    assert check_rules(SCAM)["score"] >= 40
    assert check_rules(SAFE)["score"] < 40


def test_offline_model_separates_examples():
    if not offline_model.available():
        return
    assert offline_model.scam_probability(SCAM) > 0.5
    assert offline_model.scam_probability(SAFE) < 0.5
