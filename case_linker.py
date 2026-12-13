"""Case linker: record scam cases and find earlier cases that share indicators.

Privacy design
--------------
* The submitted message text is never stored.
* Indicators (links, phone numbers, UPI IDs, emails) are stored as keyed
  HMAC-SHA256 digests, so cases can still be matched on the same value
  without the database holding the value itself. Only a redacted preview
  (e.g. "98XXXXXX10") is kept for display to authorised users.
* The HMAC key comes from the CASE_LINK_KEY environment variable or
  Streamlit secret. Keep it secret: anyone with the key and the database
  could test guesses against the digests.
"""
import hashlib
import hmac
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "scam_cases.db"
_DEV_KEY = "scamkavach-local-dev-key-change-me"


def _secret_key() -> bytes:
    key = os.getenv("CASE_LINK_KEY")
    if not key:
        try:
            import streamlit as st  # optional: only when running inside the app
            key = st.secrets.get("CASE_LINK_KEY")
        except Exception:
            key = None
    return (key or _DEV_KEY).encode("utf-8")


def compute_sha256(data: bytes | str) -> str:
    """Return a lowercase hex SHA-256 digest for raw bytes or UTF-8 text."""
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.sha256(payload).hexdigest()


def normalize_indicator(indicator_type: str, value: str) -> str:
    val = (value or "").strip()
    if indicator_type in ("Links", "UPI IDs", "Emails"):
        val = val.lower().rstrip(".,;:)")
    elif indicator_type == "Phone numbers":
        digits = "".join(ch for ch in val if ch.isdigit())
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        if len(digits) == 11 and digits.startswith("0"):
            digits = digits[1:]
        val = digits or val.lower()
    else:
        val = val.lower()
    return val


def indicator_digest(indicator_type: str, normalized_value: str) -> str:
    msg = f"{indicator_type}|{normalized_value}".encode("utf-8")
    return hmac.new(_secret_key(), msg, hashlib.sha256).hexdigest()


def redact(indicator_type: str, value: str) -> str:
    """Short preview that identifies the indicator to an officer without exposing it fully."""
    v = value
    if indicator_type == "Phone numbers" and len(v) >= 6:
        return v[:2] + "X" * (len(v) - 4) + v[-2:]
    if indicator_type in ("UPI IDs", "Emails") and "@" in v:
        user, _, domain = v.partition("@")
        return (user[:2] + "***@" + domain) if len(user) > 2 else ("***@" + domain)
    if indicator_type == "Links":
        host = re.sub(r"^(?:https?://)?(?:www\.)?", "", v).split("/")[0]
        return host.replace(".", "[.]")  # defanged, never clickable
    return v[:3] + "***"


def init_db(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            scam_type TEXT,
            risk_level TEXT,
            script_hash TEXT,
            evidence_sha256 TEXT,
            metadata_json TEXT
        );
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            indicator_type TEXT NOT NULL,
            indicator_value TEXT NOT NULL,      -- HMAC digest, not the raw value
            indicator_preview TEXT,             -- redacted, for display
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_indicator_lookup ON indicators (indicator_type, indicator_value);
        CREATE INDEX IF NOT EXISTS idx_cases_script_hash ON cases (script_hash);
        """
    )
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(indicators)")}
    if "indicator_preview" not in cols:  # upgrade an older database
        conn.execute("ALTER TABLE indicators ADD COLUMN indicator_preview TEXT")
    conn.commit()
    return conn


def compute_script_fingerprint(raw_text: str) -> str:
    """Short deterministic fingerprint for repeated scam templates (numbers and links removed)."""
    cleaned = (raw_text or "").lower()
    cleaned = re.sub(r"https?://\S+|www\.\S+", " ", cleaned)
    cleaned = re.sub(r"\d+", " ", cleaned)
    tokens = sorted(set(re.findall(r"[a-zऀ-ॿ]{3,}", cleaned)))
    return hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:16]


def _flatten_indicators(indicators: Optional[Dict[str, List[str]]]) -> List[tuple]:
    rows = set()
    for ind_type, values in (indicators or {}).items():
        for raw_val in values or []:
            norm = normalize_indicator(ind_type, raw_val)
            if norm:
                rows.add((ind_type, indicator_digest(ind_type, norm), redact(ind_type, norm)))
    return sorted(rows)


def _generate_case_id(seed: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = hashlib.sha256(f"{seed}|{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:6].upper()
    return f"SK-{stamp}-{suffix}"


def find_linked_cases(
    indicators: Optional[Dict[str, List[str]]] = None,
    stages: Optional[List[str]] = None,
    raw_text: str = "",
    exclude_case_id: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    """Earlier cases sharing an indicator, the same script fingerprint, or two or more scam stages."""
    pairs = _flatten_indicators(indicators)
    target_stages = {s.strip() for s in (stages or []) if s and s.strip()}
    script_hash = compute_script_fingerprint(raw_text) if (raw_text or "").strip() else ""
    matches: Dict[str, Dict[str, Any]] = {}

    def entry(row) -> Dict[str, Any]:
        cid = row["case_id"]
        if cid not in matches:
            meta = json.loads(row["metadata_json"] or "{}")
            matches[cid] = {
                "case_id": cid,
                "created_at": row["created_at"],
                "risk_level": row["risk_level"] or "",
                "source_type": meta.get("source_type", ""),
                "matched_indicators": [],
                "shared_stages": [],
                "matched_script": False,
            }
        return matches[cid]

    conn = init_db(db_path)
    try:
        for ind_type, digest, preview in pairs:
            rows = conn.execute(
                """SELECT DISTINCT c.case_id, c.created_at, c.risk_level, c.metadata_json
                   FROM indicators i JOIN cases c ON c.case_id = i.case_id
                   WHERE i.indicator_type = ? AND i.indicator_value = ? AND i.case_id != ?""",
                (ind_type, digest, exclude_case_id),
            ).fetchall()
            for r in rows:
                e = entry(r)
                label = f"{ind_type}: {preview}"
                if label not in e["matched_indicators"]:
                    e["matched_indicators"].append(label)

        if target_stages or script_hash:
            for r in conn.execute(
                "SELECT case_id, created_at, risk_level, script_hash, metadata_json FROM cases WHERE case_id != ?",
                (exclude_case_id,),
            ):
                meta = json.loads(r["metadata_json"] or "{}")
                shared = sorted(target_stages & set(meta.get("stages") or []))
                script_hit = bool(script_hash and r["script_hash"] == script_hash)
                # one shared stage is too common to mean anything; require two
                if script_hit or len(shared) >= 2:
                    e = entry(r)
                    e["shared_stages"] = shared
                    e["matched_script"] = script_hit
    finally:
        conn.close()

    results = list(matches.values())
    results.sort(key=lambda x: (-(len(x["matched_indicators"]) * 3 + x["matched_script"] * 2 + len(x["shared_stages"])), x["case_id"]))
    return results


def record_case(
    raw_text: str = "",
    indicators: Optional[Dict[str, List[str]]] = None,
    scam_type: str = "Unknown",
    risk_level: str = "Unknown",
    text_sha256: str = "",
    image_sha256: str = "",
    source_type: str = "text",
    rules: Optional[List[str]] = None,
    stages: Optional[List[str]] = None,
    case_id: Optional[str] = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> Dict[str, Any]:
    """Store one case. raw_text is used only to compute the script fingerprint and is not saved."""
    text_sha256 = text_sha256 or (compute_sha256(raw_text) if raw_text else "")
    final_id = case_id or _generate_case_id(text_sha256 or image_sha256)
    pairs = _flatten_indicators(indicators)
    meta = {
        "source_type": source_type,
        "text_sha256": text_sha256,
        "image_sha256": image_sha256,
        "rules": list(rules or []),
        "stages": list(stages or []),
    }
    conn = init_db(db_path)
    try:
        conn.execute(
            """INSERT OR REPLACE INTO cases
               (case_id, created_at, scam_type, risk_level, script_hash, evidence_sha256, metadata_json)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (final_id, datetime.now(timezone.utc).isoformat(), scam_type, risk_level,
             compute_script_fingerprint(raw_text), image_sha256 or text_sha256, json.dumps(meta, ensure_ascii=False)),
        )
        conn.execute("DELETE FROM indicators WHERE case_id = ?", (final_id,))
        conn.executemany(
            "INSERT INTO indicators (case_id, indicator_type, indicator_value, indicator_preview) VALUES (?, ?, ?, ?)",
            [(final_id, t, d, p) for t, d, p in pairs],
        )
        conn.commit()
    finally:
        conn.close()
    return {"case_id": final_id, "stored_indicator_count": len(pairs)}


def load_tables(db_path: Path = DEFAULT_DB_PATH):
    """Cases and redacted indicators, for the admin view."""
    if not Path(db_path).exists():
        return [], []
    conn = init_db(db_path)
    try:
        cases = [dict(r) for r in conn.execute(
            "SELECT case_id, created_at, scam_type, risk_level, script_hash, evidence_sha256, metadata_json FROM cases ORDER BY created_at DESC")]
        inds = [dict(r) for r in conn.execute(
            "SELECT case_id, indicator_type, indicator_preview FROM indicators ORDER BY id DESC")]
        return cases, inds
    finally:
        conn.close()
