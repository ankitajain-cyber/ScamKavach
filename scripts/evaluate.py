"""Measure how well ScamKavach separates scam messages from safe ones.

Usage:
    python scripts/evaluate.py                          # offline model + rules, labelled set
    python scripts/evaluate.py data/benchmark_500.csv   # another dataset
    python scripts/evaluate.py --engine gemini          # Gemini + rules (needs GEMINI_API_KEY)

A dataset is a CSV with a text column ("text" or "payload") and a label column
("label" or "expected_label"); any label other than "safe" counts as a scam.
An optional "language" column adds a per-language breakdown.

Scores are combined the same way as in the app, and a message is flagged when
its final risk reaches the app's "Suspicious" threshold.
"""
import argparse
import csv
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scamkavach import DATA_DIR, offline_model  # noqa: E402
from scamkavach.rules import check_rules  # noqa: E402

THRESHOLD = 40


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    out = []
    for r in rows:
        text = r.get("text") or r.get("payload") or ""
        label = (r.get("label") or r.get("expected_label") or "").strip().lower()
        out.append((text, label != "safe", r.get("language") or "-"))
    return out


def offline_risk(text, rule_score):
    prob = offline_model.scam_probability(text) if offline_model.available() else rule_score / 100
    return max(round(0.6 * prob * 100 + 0.4 * rule_score), rule_score if rule_score >= 60 else 0)


def gemini_risk(text, rule_score):
    from scamkavach.analyzer import analyze_message

    for attempt in range(4):
        result = analyze_message(text)
        if "error" not in result:
            break
        if "429" not in result["error"] and "RESOURCE_EXHAUSTED" not in result["error"]:
            raise RuntimeError(result["error"])
        time.sleep(30 * (attempt + 1))
    else:
        raise RuntimeError("Gemini quota exhausted")
    confidence = max(0, min(100, int(result.get("confidence", 0))))
    ai_risk = confidence if result.get("label") != "Safe" else 100 - confidence
    final = round(0.6 * ai_risk + 0.4 * rule_score)
    return max(final, rule_score) if rule_score >= 60 else final


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dataset", nargs="?", default=DATA_DIR / "labelled_messages.csv")
    parser.add_argument("--engine", choices=("offline", "gemini"), default="offline")
    parser.add_argument("--delay", type=float, default=4.0, help="seconds between Gemini calls")
    args = parser.parse_args()

    rows = load(args.dataset)
    tp = fp = fn = tn = 0
    by_lang = defaultdict(lambda: [0, 0])
    wrong = []
    for text, is_scam, lang in rows:
        rule_score = check_rules(text)["score"]
        if args.engine == "gemini":
            risk = gemini_risk(text, rule_score)
            time.sleep(args.delay)
        else:
            risk = offline_risk(text, rule_score)
        flagged = risk >= THRESHOLD
        tp += flagged and is_scam
        fp += flagged and not is_scam
        fn += not flagged and is_scam
        tn += not flagged and not is_scam
        by_lang[lang][0] += 1
        by_lang[lang][1] += flagged == is_scam
        if flagged != is_scam:
            wrong.append((risk, "scam" if is_scam else "safe", text[:70]))

    n = len(rows)
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    print(f"Dataset: {args.dataset}  (n = {n}, engine = {args.engine}, threshold = {THRESHOLD})")
    print(f"Accuracy {(tp + tn) / n:.1%}  precision {precision:.1%}  recall {recall:.1%}  F1 {f1:.3f}")
    print(f"TP {tp}  FP {fp}  FN {fn}  TN {tn}")
    if len(by_lang) > 1:
        print("\nBy language:")
        for lang, (count, correct) in sorted(by_lang.items()):
            print(f"  {lang:<10} {correct}/{count}")
    if wrong:
        print("\nMisclassified:")
        for risk, truth, text in wrong:
            print(f"  risk {risk:3d}  truth {truth}  {text}")


if __name__ == "__main__":
    main()
