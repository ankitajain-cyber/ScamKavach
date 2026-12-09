import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "scam_cases.db"


def compute_sha256(data: bytes | str) -> str:
    """Return a lowercase hex SHA-256 digest for raw bytes or UTF-8 text."""
    if isinstance(data, str):
        payload = data.encode("utf-8")
    else:
        payload = bytes(data)
    return hashlib.sha256(payload).hexdigest()


def _normalize_indicator(indicator_type: str, value: str) -> str:
    val = (value or "").strip()
    if indicator_type in ("Links", "UPI IDs", "Emails"):
        val = val.lower().rstrip(".,;:)")
    elif indicator_type == "Phone numbers":
        digits = "".join(ch for ch in val if ch.isdigit())
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        val = digits or val.lower()
    else:
        val = val.lower()
    return val


def init_db(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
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
            indicator_value TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        );

        CREATE INDEX IF NOT EXISTS idx_indicator_lookup
        ON indicators (indicator_type, indicator_value);

        CREATE INDEX IF NOT EXISTS idx_cases_script_hash
        ON cases (script_hash);
        """
    )
    conn.commit()
    return conn


def compute_script_fingerprint(raw_text: str) -> str:
    """Return a short deterministic fingerprint for repeated scam templates."""
    cleaned = (raw_text or "").lower()
    cleaned = re.sub(r"https?://\S+|www\.\S+", " ", cleaned)
    cleaned = re.sub(r"\d+", " ", cleaned)
    tokens = sorted(set(re.findall(r"[a-z\u0900-\u097f]{3,}", cleaned)))
    canonical = " ".join(tokens)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _flatten_indicators(indicators: Dict[str, List[str]]) -> List[tuple]:
    rows = []
    for ind_type, values in (indicators or {}).items():
        for raw_val in values or []:
            norm_val = _normalize_indicator(ind_type, raw_val)
            if norm_val:
                rows.append((ind_type, norm_val))
    return sorted(set(rows))


def _generate_case_id(evidence_sha256: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    suffix = (evidence_sha256 or hashlib.sha256(stamp.encode()).hexdigest())[:6].upper()
    return f"SK-{stamp}-{suffix}"


def find_linked_cases(
    indicators: Optional[Dict[str, List[str]]] = None,
    stages: Optional[List[str]] = None,
    raw_text: str = "",
    exclude_case_id: str = "",
    db_path: Path = DEFAULT_DB_PATH,
    **kwargs: Any,
) -> List[Dict[str, Any]]:
    """Return list of linked case dicts matching indicators or kill-chain stages."""
    normalized_pairs = _flatten_indicators(indicators or {})
    target_stages = {s.strip() for s in (stages or []) if s and s.strip()}
    script_hash = compute_script_fingerprint(raw_text) if raw_text.strip() else ""

    case_matches: Dict[str, Dict[str, Any]] = {}

    def _ensure_entry(cid: str) -> Dict[str, Any]:
        if cid not in case_matches:
            case_matches[cid] = {
                "case_id": cid,
                "matched_indicators": [],
                "shared_stages": [],
                "matched_script": False,
            }
        return case_matches[cid]

    conn = init_db(db_path)
    try:
        for ind_type, norm_val in normalized_pairs:
            rows = conn.execute(
                """
                SELECT DISTINCT case_id
                FROM indicators
                WHERE indicator_type = ? AND indicator_value = ? AND case_id != ?
                """,
                (ind_type, norm_val, exclude_case_id),
            ).fetchall()
            label = f"{ind_type}: {norm_val}"
            for r in rows:
                entry = _ensure_entry(r["case_id"])
                if label not in entry["matched_indicators"]:
                    entry["matched_indicators"].append(label)

        if target_stages or script_hash:
            case_rows = conn.execute(
                """
                SELECT case_id, script_hash, metadata_json
                FROM cases
                WHERE case_id != ?
                """,
                (exclude_case_id,),
            ).fetchall()
            for r in case_rows:
                cid = r["case_id"]
                meta = {}
                if r["metadata_json"]:
                    try:
                        meta = json.loads(r["metadata_json"])
                    except Exception:
                        meta = {}
                prior_stages = {
                    s.strip()
                    for s in (meta.get("stages") or [])
                    if isinstance(s, str) and s.strip()
                }
                overlap_stages = sorted(target_stages & prior_stages) if target_stages else []
                script_hit = bool(script_hash and r["script_hash"] == script_hash)

                if overlap_stages or script_hit:
                    entry = _ensure_entry(cid)
                    entry["shared_stages"] = overlap_stages
                    entry["matched_script"] = script_hit
    finally:
        conn.close()

    results = list(case_matches.values())
    results.sort(
        key=lambda x: (
            -(len(x["matched_indicators"]) + len(x["shared_stages"])),
            x["case_id"],
        )
    )
    return results


def record_case(
    case_id: Optional[str] = None,
    raw_text: str = "",
    indicators: Optional[Dict[str, List[str]]] = None,
    scam_type: str = "Unknown",
    risk_level: str = "Unknown",
    evidence_sha256: str = "",
    content_for_hash: Optional[str | bytes] = None,
    source_type: str = "text",
    summary: str = "",
    rules: Optional[List[str]] = None,
    stages: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    db_path: Path = DEFAULT_DB_PATH,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Persist a case and its normalized indicators into scam_cases.db."""
    if not evidence_sha256 and content_for_hash is not None:
        evidence_sha256 = compute_sha256(content_for_hash)

    text_source = raw_text or summary or (
        content_for_hash.decode("utf-8", errors="ignore")
        if isinstance(content_for_hash, bytes)
        else (content_for_hash or "")
    )
    final_case_id = case_id or _generate_case_id(evidence_sha256)
    script_hash = compute_script_fingerprint(text_source)
    normalized_pairs = _flatten_indicators(indicators or {})

    combined_meta: Dict[str, Any] = dict(metadata or {})
    combined_meta.update(
        {
            "source_type": source_type,
            "summary": summary,
            "rules": list(rules or []),
            "stages": list(stages or []),
        }
    )
    for k, v in kwargs.items():
        if v is not None:
            combined_meta[k] = (
                str(v)
                if not isinstance(v, (str, int, float, bool, list, dict))
                else v
            )

    conn = init_db(db_path)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO cases
            (case_id, created_at, scam_type, risk_level, script_hash, evidence_sha256, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                final_case_id,
                datetime.now(timezone.utc).isoformat(),
                scam_type,
                risk_level,
                script_hash,
                evidence_sha256,
                json.dumps(combined_meta, ensure_ascii=False),
            ),
        )

        conn.execute("DELETE FROM indicators WHERE case_id = ?", (final_case_id,))
        conn.executemany(
            """
            INSERT INTO indicators (case_id, indicator_type, indicator_value)
            VALUES (?, ?, ?)
            """,
            [
                (final_case_id, ind_type, norm_val)
                for ind_type, norm_val in normalized_pairs
            ],
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "case_id": final_case_id,
        "evidence_sha256": evidence_sha256,
        "script_fingerprint": script_hash,
        "stored_indicator_count": len(normalized_pairs),
        "db_path": str(db_path),
    }


def find_and_store_case(
    case_id: Optional[str] = None,
    raw_text: str = "",
    indicators: Optional[Dict[str, List[str]]] = None,
    scam_type: str = "Unknown",
    risk_level: str = "Unknown",
    evidence_sha256: str = "",
    content_for_hash: Optional[str | bytes] = None,
    metadata: Optional[Dict[str, Any]] = None,
    db_path: Path = DEFAULT_DB_PATH,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Match against prior cases first, then store the current case."""
    linked_list = find_linked_cases(
        indicators=indicators,
        stages=kwargs.get("stages"),
        raw_text=raw_text,
        exclude_case_id=case_id or "",
        db_path=db_path,
    )
    stored = record_case(
        case_id=case_id,
        raw_text=raw_text,
        indicators=indicators,
        scam_type=scam_type,
        risk_level=risk_level,
        evidence_sha256=evidence_sha256,
        content_for_hash=content_for_hash,
        metadata=metadata,
        db_path=db_path,
        **kwargs,
    )
    return {
        **stored,
        "is_linked_campaign": len(linked_list) > 0,
        "linked_cases": linked_list,
        "linked_case_ids": [x["case_id"] for x in linked_list],
    }


def get_cases_by_script_hash(
    script_hash: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> List[Dict[str, Any]]:
    conn = init_db(db_path)
    try:
        rows = conn.execute(
            """
            SELECT case_id, created_at, scam_type, risk_level, evidence_sha256, metadata_json
            FROM cases
            WHERE script_hash = ?
            ORDER BY created_at DESC
            """,
            (script_hash.strip().lower(),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
