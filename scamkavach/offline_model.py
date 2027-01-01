"""Built-in offline scam model: works with no API key and no internet.

A TF-IDF + logistic-regression model trained by tools/train_offline_model.py and
stored as plain JSON in models/offline_model.json. Inference is reimplemented
here in pure Python (no scikit-learn, no pickle), and the training script checks
that it matches scikit-learn's output.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

from .rules import suspicious_part

MODEL_PATH = Path(__file__).resolve().parent / "models" / "offline_model.json"
_MODEL = None
_TOKEN = re.compile(r"(?u)\b\w\w+\b")      # scikit-learn's default token pattern
_SPACES = re.compile(r"\s\s+")


def _load():
    global _MODEL
    if _MODEL is None:
        raw = json.loads(MODEL_PATH.read_text(encoding="utf-8"))
        for part in ("word", "char"):
            p = raw[part]
            p["index"] = {t: i for i, t in enumerate(p["terms"])}
        _MODEL = raw
    return _MODEL


def available() -> bool:
    try:
        _load()
        return True
    except (OSError, ValueError, KeyError):
        return False


def _word_ngrams(text):
    toks = _TOKEN.findall(text.lower())
    grams = list(toks)
    grams += [f"{a} {b}" for a, b in zip(toks, toks[1:])]
    return grams


def _char_wb_ngrams(text, lo=2, hi=5):
    text = _SPACES.sub(" ", text.lower())
    grams = []
    for w in text.split():
        w = f" {w} "
        for n in range(lo, hi + 1):
            offset = 0
            grams.append(w[offset:offset + n])
            while offset + n < len(w):
                offset += 1
                grams.append(w[offset:offset + n])
            if offset == 0:
                break
    return grams


def _tfidf(grams, part):
    """Sparse TF-IDF vector {feature_index: value}, sublinear tf, L2-normalised."""
    index, idf = part["index"], part["idf"]
    vec = {}
    for g, c in Counter(grams).items():
        i = index.get(g)
        if i is not None:
            vec[i] = (1.0 + math.log(c)) * idf[i]
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {i: v / norm for i, v in vec.items()}


def _score(text):
    m = _load()
    wv = _tfidf(_word_ngrams(text), m["word"])
    cv = _tfidf(_char_wb_ngrams(text), m["char"])
    z = m["intercept"]
    z += sum(m["word"]["coef"][i] * v for i, v in wv.items())
    z += sum(m["char"]["coef"][i] * v for i, v in cv.items())
    return z, wv


def scam_probability(text: str) -> float:
    z, _ = _score(text or "")
    return 1.0 / (1.0 + math.exp(-z))


_STOP = set("""a an the to of in on for and or is are was be your you me my we our it this that with at by from as
have has will can do not no so if but please now hi hello dear ke ka ki hai hain ho se ko me mein aur
kar karo kare karein ye yeh wo woh hum aap aapka aapke tum""".split()) | {"के", "का", "की", "है", "हैं", "और", "में", "को", "से", "पर", "कर", "इस", "आज", "यह"}


def _useful(term: str) -> bool:
    words = term.split()
    return (not all(w in _STOP for w in words)) and len(term) >= 3 and not term.isdigit() and not re.search(r"[\u0900-\u097f]", term)


def explain(text: str, top: int = 5):
    """Probability plus the words/phrases in the message that pushed most towards 'scam'."""
    z, wv = _score(text or "")
    terms, coef = _load()["word"]["terms"], _load()["word"]["coef"]
    contrib = sorted(((coef[i] * v, terms[i]) for i, v in wv.items() if coef[i] > 0 and _useful(terms[i])), reverse=True)
    drivers = []
    for _, t in contrib:
        if not any(t in d or d in t for d in drivers):
            drivers.append(t)
        if len(drivers) == top:
            break
    return 1.0 / (1.0 + math.exp(-z)), drivers


def assess(text: str):
    """Like explain(), but friendly sentences cannot dilute a scam.

    The sentences where a rule fires are also scored alone, and the higher result counts.
    """
    whole, part = explain(text), suspicious_part(text)
    if not part or part == (text or "").strip():
        return whole
    return max(whole, explain(part), key=lambda r: r[0])
