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
  could test guesses against the digests. Without a private key, cases are
  neither saved nor linked; message checks still work.
* Cases saved under an older key still link: searches also try the old public
  default key and CASE_LINK_OLD_KEY. New cases are only saved with CASE_LINK_KEY.
"""
import hashlib
import hmac
import json
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import db
from .indicators import extract_indicators
from .network import SAME_MESSAGE, SAME_UTR

DEFAULT_DB_PATH = db.SQLITE_PATH   # used only when DATABASE_URL is not set
MIN_KEY_LENGTH = 32
# Earlier versions used this key when none was set. It is public, so it is only ever
# used to find cases saved back then, never to save new ones.
_OLD_PUBLIC_KEY = "scamkavach-local-dev-key-change-me"


class CaseKeyError(RuntimeError):
    """CASE_LINK_KEY is missing or unsafe, so cases cannot be saved or linked."""


def key_problem() -> str:
    """Why CASE_LINK_KEY cannot be used, or "" when it is fine. Never includes the key."""
    key = str(db._setting("CASE_LINK_KEY", "") or "")
    if not key.strip():
        return "CASE_LINK_KEY is not set."
    if key.strip() == _OLD_PUBLIC_KEY or key.strip().startswith("generate-with"):
        return "CASE_LINK_KEY is a public example value."
    if len(key.strip()) < MIN_KEY_LENGTH:
        return f"CASE_LINK_KEY is shorter than {MIN_KEY_LENGTH} characters."
    return ""


def _secret_key() -> bytes:
    problem = key_problem()
    if problem:
        raise CaseKeyError(problem)
    return str(db._setting("CASE_LINK_KEY")).encode("utf-8")


def _search_keys() -> List[bytes]:
    """The current key first, then the older ones that saved cases may have used."""
    old = str(db._setting("CASE_LINK_OLD_KEY", "") or "")
    keys = [_secret_key(), _OLD_PUBLIC_KEY.encode("utf-8")] + ([old.encode("utf-8")] if old else [])
    return list(dict.fromkeys(keys))


def compute_sha256(data: bytes | str) -> str:
    """Return a lowercase hex SHA-256 digest for raw bytes or UTF-8 text."""
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.sha256(payload).hexdigest()


_CASE_SENSITIVE_HOSTS = {"bit.ly", "cutt.ly", "rb.gy", "is.gd", "t.co", "goo.gl"}


def normalize_indicator(indicator_type: str, value: str) -> str:
    val = (value or "").strip()
    if indicator_type == "Links":       # http://x.in/a, https://www.x.in/a/ and x.in/a are the same link
        val = re.sub(r"(?i)^(?:https?://)?(?:www\.)?", "", val.rstrip(".,;:)")).rstrip("/")
        host, slash, path = val.partition("/")
        # bit.ly/AbC and bit.ly/aBc are two different links
        val = host.lower() + slash + (path if host.lower() in _CASE_SENSITIVE_HOSTS else path.lower())
    elif indicator_type in ("UPI IDs", "Emails"):
        val = val.lower().rstrip(".,;:)")
    elif indicator_type == "Phone numbers":
        digits = "".join(ch for ch in val if ch.isdigit())
        if len(digits) == 14 and digits.startswith("0091"):
            digits = digits[2:]
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        if len(digits) == 11 and digits.startswith("0"):
            digits = digits[1:]
        val = digits or val.lower()
    elif indicator_type == "Bank accounts":
        val = "".join(ch for ch in val if ch.isdigit())
    else:
        val = val.lower()
    return val


def indicator_digest(indicator_type: str, normalized_value: str, key: Optional[bytes] = None) -> str:
    msg = f"{indicator_type}|{normalized_value}".encode("utf-8")
    return hmac.new(key or _secret_key(), msg, hashlib.sha256).hexdigest()


def _older_forms(indicator_type: str, norm: str) -> List[str]:
    """Earlier versions stored links exactly as written, so searches also try the usual spellings."""
    if indicator_type != "Links":
        return []
    return [f for f in dict.fromkeys(
        f"{start}{form}{end}" for form in (norm, norm.lower())      # they also stored links in lower case
        for start in ("", "http://", "https://", "www.", "http://www.", "https://www.") for end in ("", "/")) if f != norm]


_COMMON_SITES = set("""google.com amazon.in amazon.com flipkart.com whatsapp.com facebook.com youtube.com instagram.com
telegram.org sbi.co.in onlinesbi.sbi hdfcbank.com icicibank.com axisbank.com npci.org.in paytm.com phonepe.com
rbi.org.in""".split())


def _never_links(indicator_type: str, norm: str) -> bool:
    """Details that say nothing about who is behind a case: filler such as 9999999999, part of a phone number
    (833), government sites, company home pages."""
    if indicator_type == "Phone numbers" and not 10 <= len(norm) <= 15:      # 10 in India and the US, 15 at most anywhere
        return True
    if indicator_type in ("Phone numbers", "Bank accounts", "UTRs"):
        return len(set(norm)) == 1
    host = norm.split("/")[0]
    return indicator_type == "Links" and (host.endswith((".gov.in", ".nic.in")) or norm in _COMMON_SITES)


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
    if indicator_type in ("Bank accounts", "UTRs") and len(v) > 4:
        return "X" * (len(v) - 4) + v[-4:].upper()
    return v[:3] + "***"


def station_id() -> str:
    """Which station or deployment recorded a case (STATION_ID setting; default "web")."""
    return str(db._setting("STATION_ID", "web") or "web")[:40]


MIN_TEMPLATE_WORDS = 4      # shorter messages are too alike to count as a shared template


def _other_script_words(text: str) -> set:
    """Words written in neither Latin nor Devanagari letters, such as Tamil or Bengali."""
    kept = []
    for ch in text:
        kind = unicodedata.category(ch)
        if kind != "Cf":            # invisible joiners are part of a word
            kept.append(ch if kind[0] in "LM" and ord(ch) > 0x24F and not 0x900 <= ord(ch) <= 0x97F else " ")
    return {w for w in "".join(kept).split() if len(w) >= 3}


def compute_script_fingerprint(raw_text: str) -> str:
    """Short deterministic fingerprint for repeated scam templates (numbers and links removed).

    "" when there are too few words. Latin and Devanagari text gives the same value as in
    earlier versions, so old cases still match.
    """
    cleaned = (raw_text or "").lower()
    cleaned = re.sub(r"https?://\S+|www\.\S+", " ", cleaned)
    cleaned = re.sub(r"\d+", " ", cleaned)
    tokens = sorted(set(re.findall(r"[a-zऀ-ॿ]{3,}", cleaned)) | _other_script_words(cleaned))
    if len(tokens) < MIN_TEMPLATE_WORDS:
        return ""
    return hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:16]


def _flatten_indicators(indicators: Optional[Dict[str, List[str]]], key: bytes) -> List[tuple]:
    rows = set()
    for ind_type, values in (indicators or {}).items():
        for raw_val in values or []:
            norm = normalize_indicator(ind_type, raw_val)
            if norm and not _never_links(ind_type, norm):
                rows.add((ind_type, indicator_digest(ind_type, norm, key), redact(ind_type, norm)))
    return sorted(rows)


def _search_rows(conn, indicators: Optional[Dict[str, List[str]]], keys: List[bytes]) -> List[tuple]:
    """(type, digest, preview) for every form an earlier case may have stored, minus ignored details."""
    ignored = {(r["indicator_type"], r["indicator_value"]) for r in conn.query(
        "SELECT indicator_type, indicator_value FROM ignored_details")}
    rows = []
    for ind_type, values in (indicators or {}).items():
        for norm in sorted({normalize_indicator(ind_type, v) for v in values or []} - {""}):
            if _never_links(ind_type, norm):
                continue
            digests = [indicator_digest(ind_type, form, key) for key in keys for form in [norm, *_older_forms(ind_type, norm)]]
            if not any((ind_type, d) in ignored for d in digests):
                rows += [(ind_type, d, redact(ind_type, norm)) for d in digests]
    return rows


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
    evidence: Iterable[str] = (),
) -> List[Dict[str, Any]]:
    """Earlier cases sharing an indicator, the same script fingerprint, or two or more scam stages.

    evidence: SHA-256 hashes of this message and its screenshot. An earlier case with the same one, or with
    the same UTR, may be the same complaint saved twice; its "repeat" list says why.
    """
    keys = _search_keys()
    hashes = {h for h in evidence if h}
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
                "repeat": [],
            }
        return matches[cid]

    with db.connect(db_path) as conn:
        wanted = {(t, d): p for t, d, p in _search_rows(conn, indicators, keys)}
        order = {pair: n for n, pair in enumerate(wanted)}
        digests, types, rows = [d for _, d in wanted], sorted({t for t, _ in wanted}), []
        for k in range(0, len(digests), 500):
            chunk = digests[k:k + 500]
            rows += conn.query(
                f"""SELECT DISTINCT i.indicator_type, i.indicator_value, c.case_id, c.created_at, c.risk_level, c.metadata_json
                    FROM indicators i JOIN cases c ON c.case_id = i.case_id
                    WHERE i.indicator_type IN ({','.join('?' * len(types))})
                      AND i.indicator_value IN ({','.join('?' * len(chunk))}) AND i.case_id != ?""",
                (*types, *chunk, exclude_case_id))
        rows = [r for r in rows if (r["indicator_type"], r["indicator_value"]) in wanted]
        for r in sorted(rows, key=lambda r: order[(r["indicator_type"], r["indicator_value"])]):
            ind_type, preview = r["indicator_type"], wanted[(r["indicator_type"], r["indicator_value"])]
            e = entry(r)
            label = f"{ind_type}: {preview}"
            if label not in e["matched_indicators"]:
                e["matched_indicators"].append(label)
            if ind_type == "UTRs" and SAME_UTR not in e["repeat"]:
                e["repeat"].append(SAME_UTR)

        if target_stages or script_hash or hashes:
            for r in conn.query(
                "SELECT case_id, created_at, risk_level, script_hash, metadata_json FROM cases WHERE case_id != ?",
                (exclude_case_id,),
            ):
                meta = json.loads(r["metadata_json"] or "{}")
                shared = sorted(target_stages & set(meta.get("stages") or []))
                script_hit = bool(script_hash and r["script_hash"] == script_hash)
                same_evidence = bool(hashes & {meta.get("text_sha256"), meta.get("image_sha256")})
                # one shared stage is too common to mean anything; require two
                if script_hit or same_evidence or len(shared) >= 2:
                    e = entry(r)
                    e["shared_stages"] = shared
                    e["matched_script"] = script_hit
                    if same_evidence:
                        e["repeat"].append(SAME_MESSAGE)

    results = list(matches.values())
    results.sort(key=lambda x: (-(len(x["matched_indicators"]) * 3 + x["matched_script"] * 2 + len(x["shared_stages"])), x["case_id"]))
    return results


def _log(conn, action: str, detail: str = ""):
    conn.execute("INSERT INTO activity_log (created_at, station_id, action, detail) VALUES (?, ?, ?, ?)",
                 (datetime.now(timezone.utc).isoformat(), station_id(), action, detail))


def log_activity(action: str, detail: str = "", db_path: Path = DEFAULT_DB_PATH):
    """Record something that changes no case, such as a sign-in. Changes to cases log themselves."""
    with db.connect(db_path) as conn:
        _log(conn, action, detail)


def load_activity(db_path: Path = DEFAULT_DB_PATH, limit: int = 500) -> List[dict]:
    """The latest entries in the activity log, newest first."""
    if _no_database(db_path):
        return []
    with db.connect(db_path) as conn:
        return conn.query("SELECT created_at, station_id, action, detail FROM activity_log ORDER BY id DESC LIMIT ?", (limit,))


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
    pairs = _flatten_indicators(indicators, _secret_key())
    meta = {
        "source_type": source_type,
        "text_sha256": text_sha256,
        "image_sha256": image_sha256,
        "rules": list(rules or []),
        "stages": list(stages or []),
    }
    with db.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO cases
               (case_id, created_at, station_id, scam_type, risk_level, script_hash, evidence_sha256, metadata_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (final_id, datetime.now(timezone.utc).isoformat(), station_id(), scam_type, risk_level,
             compute_script_fingerprint(raw_text), image_sha256 or text_sha256, json.dumps(meta, ensure_ascii=False)),
        )
        conn.executemany(
            "INSERT INTO indicators (case_id, indicator_type, indicator_value, indicator_preview) VALUES (?, ?, ?, ?)",
            [(final_id, t, d, p) for t, d, p in pairs],
        )
        _log(conn, "Case saved", final_id)      # same transaction: no case without an entry, and no entry without a case
    return {"case_id": final_id, "stored_indicator_count": len(pairs)}


def load_ignored(db_path: Path = DEFAULT_DB_PATH) -> List[dict]:
    """Details marked as not suspicious, newest first."""
    with db.connect(db_path) as conn:
        return conn.query("SELECT indicator_type, indicator_value, indicator_preview, reason, created_at "
                          "FROM ignored_details ORDER BY created_at DESC")


def ignore_detail(indicator_type: str, digest: str, preview: str, reason: str, db_path: Path = DEFAULT_DB_PATH):
    """Stop a detail from joining cases. The cases keep it, so restore_detail() undoes this fully."""
    if not reason.strip():
        raise ValueError("A reason is required.")
    with db.connect(db_path) as conn:
        added = conn.execute(
            "INSERT INTO ignored_details (indicator_type, indicator_value, indicator_preview, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (indicator_type, digest, preview, reason.strip()[:200], datetime.now(timezone.utc).isoformat()))
        if added:       # 0 when another investigator marked it first
            _log(conn, "Marked not suspicious", f"{indicator_type}: {preview}. Reason: {reason.strip()[:200]}")


def restore_detail(indicator_type: str, digest: str, db_path: Path = DEFAULT_DB_PATH):
    with db.connect(db_path) as conn:
        row = conn.query("SELECT indicator_preview, reason FROM ignored_details WHERE indicator_type = ? AND indicator_value = ?",
                         (indicator_type, digest))
        if conn.execute("DELETE FROM ignored_details WHERE indicator_type = ? AND indicator_value = ?", (indicator_type, digest)):
            _log(conn, "Mark undone", f"{indicator_type}: {row[0]['indicator_preview']}. Reason was: {row[0]['reason']}")


def match_rows(case_id: str, text: str, key: bytes) -> List[tuple]:
    """(case_id, type, digest, preview) rows for one text, for network.find_networks."""
    return [(case_id, *row) for row in _flatten_indicators(extract_indicators(text), key)]


def _no_database(db_path) -> bool:
    return db.engine() == "sqlite" and not Path(db_path).exists()


def count_cases(db_path: Path = DEFAULT_DB_PATH) -> Dict[str, int]:
    """Totals over every saved case."""
    if _no_database(db_path):
        return {"cases": 0, "repeated": 0, "indicators": 0}
    with db.connect(db_path) as conn:
        return conn.query("SELECT COUNT(*) AS cases, "
                          "COUNT(NULLIF(script_hash, '')) - COUNT(DISTINCT NULLIF(script_hash, '')) AS repeated, "
                          "(SELECT COUNT(*) FROM indicators) AS indicators FROM cases")[0]


def load_shared(db_path: Path = DEFAULT_DB_PATH) -> List[tuple]:
    """(case_id, type, digest, preview) for every detail that two or more cases share, for network.find_networks.

    Covers all saved cases, however old. Leaves out details marked as not suspicious.
    """
    if _no_database(db_path):
        return []
    with db.connect(db_path) as conn:
        return [(r["case_id"], r["indicator_type"], r["indicator_value"], r["indicator_preview"]) for r in conn.query(
            """SELECT i.case_id, i.indicator_type, i.indicator_value, i.indicator_preview
               FROM indicators i JOIN (
                   SELECT indicator_type, indicator_value FROM indicators
                   GROUP BY indicator_type, indicator_value HAVING COUNT(DISTINCT case_id) > 1) s
               ON s.indicator_type = i.indicator_type AND s.indicator_value = i.indicator_value
               WHERE NOT EXISTS (SELECT 1 FROM ignored_details x
                                 WHERE x.indicator_type = i.indicator_type AND x.indicator_value = i.indicator_value)
               ORDER BY i.id""")]


def load_evidence(case_ids: List[str], db_path: Path = DEFAULT_DB_PATH) -> Dict[str, List[str]]:
    """case_id -> SHA-256 hashes of its message and screenshot."""
    found = {}
    with db.connect(db_path) as conn:
        for k in range(0, len(case_ids), 500):
            chunk = case_ids[k:k + 500]
            for r in conn.query(f"SELECT case_id, metadata_json FROM cases WHERE case_id IN ({','.join('?' * len(chunk))})", tuple(chunk)):
                meta = json.loads(r["metadata_json"] or "{}")
                found[r["case_id"]] = [h for h in (meta.get("text_sha256"), meta.get("image_sha256")) if h]
    return found


def load_tables(db_path: Path = DEFAULT_DB_PATH, limit: int = 2000):
    """Most recent cases and their redacted indicators, for the investigator view."""
    if _no_database(db_path):
        return [], []
    with db.connect(db_path) as conn:
        cases = conn.query(
            "SELECT case_id, created_at, station_id, scam_type, risk_level, script_hash, evidence_sha256, metadata_json "
            "FROM cases ORDER BY created_at DESC LIMIT ?", (limit,))
        ids = [c["case_id"] for c in cases]
        inds = []
        for k in range(0, len(ids), 500):
            chunk = ids[k:k + 500]
            inds += conn.query(
                f"SELECT case_id, indicator_type, indicator_value, indicator_preview FROM indicators WHERE case_id IN ({','.join('?' * len(chunk))}) ORDER BY id DESC",
                tuple(chunk))
    return cases, inds
