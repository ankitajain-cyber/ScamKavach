"""Run the example messages through Gemini once and save the results to
data/examples_cache.json, so the demo examples in the app load instantly and use
no API quota. Safe to re-run: examples already saved are skipped.

Usage:  GEMINI_API_KEY=... python scripts/build_examples_cache.py
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scamkavach import DATA_DIR  # noqa: E402
from scamkavach.analyzer import analyze_message  # noqa: E402
from scamkavach.examples import EXAMPLES  # noqa: E402
from scamkavach.masking import mask_sensitive, text_key  # noqa: E402

PATH = DATA_DIR / "examples_cache.json"
cache = json.load(open(PATH, encoding="utf-8")) if os.path.exists(PATH) else {}

for name, text in EXAMPLES.items():
    key = text_key(text)
    if key in cache:
        print(f"skip (already saved): {name}")
        continue
    masked, _ = mask_sensitive(text.strip())
    for attempt in range(3):
        out = analyze_message(masked)
        if "error" not in out:
            break
        print(f"   error: {out['error'][:120]}")
        time.sleep(30 * (attempt + 1))
    else:
        print("Stopped. Progress saved. Run again later.")
        break
    cache[key] = out
    with open(PATH, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=1)
    print(f"saved: {name} -> {out['label']}")
    time.sleep(15)