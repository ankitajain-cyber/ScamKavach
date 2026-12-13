"""Train ScamKavach's built-in offline model and export it to models/offline_model.json.

The app never needs scikit-learn: inference is reimplemented in plain Python in
offline_model.py and checked against scikit-learn here.

Data
----
* UCI SMS Spam Collection (Almeida & Hidalgo, 2011; CC BY 4.0), 5,574 English SMS.
  Downloaded from a public mirror at training time, not stored in this repo.
* The app's own fictional Hindi / Hinglish / English examples (examples.py,
  test_batch.py, test_sachet.py, dataset*.csv), labelled scam or safe.
* data/india_safe_extra.json: hand-written fictional everyday Indian messages,
  added so the model does not learn "Hindi = scam".

Usage:  pip install scikit-learn numpy  &&  python tools/train_offline_model.py
"""
import ast, csv, json, re, sys, urllib.request
from pathlib import Path

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import StratifiedKFold

ROOT = Path(__file__).resolve().parent.parent
UCI_URL = "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv"
INDIA_WEIGHT = 4.0
WORD = dict(analyzer="word", ngram_range=(1, 2), lowercase=True, sublinear_tf=True, min_df=2, max_features=8000)
CHAR = dict(analyzer="char_wb", ngram_range=(2, 5), lowercase=True, sublinear_tf=True, min_df=2, max_features=15000)


def load_uci(path=None):
    raw = Path(path).read_text(encoding="utf-8") if path else urllib.request.urlopen(UCI_URL, timeout=60).read().decode("utf-8")
    rows = [ln.split("\t", 1) for ln in raw.splitlines() if "\t" in ln]
    seen = {}
    for lab, t in rows:                      # the collection contains repeated messages; keep one copy
        seen.setdefault(t.strip(), lab == "spam")
    return list(seen.items())


def load_india():
    seen = {}
    def add(t, s):
        t = re.sub(r"\s+", " ", t).strip()
        if t:
            seen.setdefault(t, bool(s))
    for f in ("test_batch.py", "test_sachet.py"):
        for node in ast.walk(ast.parse((ROOT / f).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "TESTS" for t in node.targets):
                for e in ast.literal_eval(node.value):
                    add(e[0], e[1])
    ex = ast.literal_eval(ast.parse((ROOT / "examples.py").read_text(encoding="utf-8")).body[0].value)
    for name, text in ex.items():
        add(text, not name.lower().startswith("safe"))
    for f in ("dataset_500.csv", "dataset.csv"):
        for r in csv.DictReader(open(ROOT / f, encoding="utf-8-sig")):
            add(r["payload"], r["expected_label"].strip().lower() != "safe")
    for t in json.loads((ROOT / "data" / "india_safe_extra.json").read_text(encoding="utf-8")):
        add(t, False)
    return list(seen.items())


def fit(texts, y, w):
    wv, cv = TfidfVectorizer(**WORD), TfidfVectorizer(**CHAR)
    X = hstack([wv.fit_transform(texts), cv.fit_transform(texts)]).tocsr()
    clf = LogisticRegression(C=8.0, class_weight="balanced", max_iter=4000)
    clf.fit(X, y, sample_weight=w)
    return wv, cv, clf


def report(name, y, p):
    pr, rc, f1, _ = precision_recall_fscore_support(y, p, average="binary", zero_division=0)
    acc = float((np.array(y) == np.array(p)).mean())
    print(f"{name:<28} n={len(y):>5}  accuracy {acc:.3f}  scam precision {pr:.3f}  recall {rc:.3f}  F1 {f1:.3f}")
    return {"n": len(y), "accuracy": round(acc, 3), "precision": round(pr, 3), "recall": round(rc, 3), "f1": round(f1, 3)}


def main():
    uci = load_uci(sys.argv[1] if len(sys.argv) > 1 else None)
    india = load_india()
    texts = [t for t, _ in uci] + [t for t, _ in india]
    y = np.array([int(s) for _, s in uci] + [int(s) for _, s in india])
    src = np.array(["uci"] * len(uci) + ["india"] * len(india))
    w = np.where(src == "india", INDIA_WEIGHT, 1.0)

    # 5-fold cross-validation, reported separately for each source
    pred = np.zeros(len(y), dtype=int)
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=42).split(texts, y * 2 + (src == "india")):
        wv, cv, clf = fit([texts[i] for i in tr], y[tr], w[tr])
        Xte = hstack([wv.transform([texts[i] for i in te]), cv.transform([texts[i] for i in te])])
        pred[te] = clf.predict(Xte)
    metrics = {"all": report("Cross-validated, all", y, pred),
               "uci": report("  UCI SMS (English)", y[src == "uci"], pred[src == "uci"]),
               "india": report("  Indian examples", y[src == "india"], pred[src == "india"])}

    wv, cv, clf = fit(texts, y, w)
    coef = clf.coef_[0]
    nw = len(wv.vocabulary_)
    def part(vec, c):
        terms = sorted(vec.vocabulary_, key=vec.vocabulary_.get)
        return {"terms": terms, "idf": [round(float(v), 6) for v in vec.idf_], "coef": [round(float(v), 6) for v in c]}
    model = {
        "version": 1,
        "about": "TF-IDF (word 1-2 grams + char_wb 2-5 grams) + logistic regression. "
                 "Trained on the UCI SMS Spam Collection (Almeida & Hidalgo, 2011, CC BY 4.0) and ScamKavach's fictional Indian examples.",
        "word": part(wv, coef[:nw]), "char": part(cv, coef[nw:]),
        "intercept": round(float(clf.intercept_[0]), 6),
        "cv_metrics": metrics,
    }
    out = ROOT / "models" / "offline_model.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(model, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print("saved", out, f"{out.stat().st_size/1e6:.2f} MB")

    # check the pure-Python reimplementation matches scikit-learn
    sys.path.insert(0, str(ROOT))
    import offline_model
    offline_model._MODEL = None
    sample = texts[::37]
    X = hstack([wv.transform(sample), cv.transform(sample)])
    ref = clf.predict_proba(X)[:, 1]
    mine = np.array([offline_model.scam_probability(t) for t in sample])
    print("max difference vs scikit-learn:", float(np.abs(ref - mine).max()))


if __name__ == "__main__":
    main()
