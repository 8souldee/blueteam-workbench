#!/usr/bin/env python3
"""
case_store.py — BlueTeam Workbench SQLite Case & IOC Store
Zero external dependencies (Python stdlib sqlite3).
Uses WAL mode and strictly parameterized queries for safe local persistence.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path(os.environ.get("WORKBENCH_DB_PATH") or (Path(__file__).resolve().parent / "blueteam_cases.sqlite3"))

ALLOWED_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
ALLOWED_STATUSES = {"OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"}


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_severity(value: str) -> str:
    sev = str(value or "MEDIUM").strip().upper()
    if sev not in ALLOWED_SEVERITIES:
        raise ValueError(f"Invalid severity '{sev}'. Allowed: {', '.join(sorted(ALLOWED_SEVERITIES))}.")
    return sev


def _normalize_status(value: str) -> str:
    st = str(value or "OPEN").strip().upper()
    if st not in ALLOWED_STATUSES:
        raise ValueError(f"Invalid status '{st}'. Allowed: {', '.join(sorted(ALLOWED_STATUSES))}.")
    return st


def _normalize_iocs(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("IOCs must be a list of strings.")
    cleaned: list[str] = []
    for item in value[:500]:
        text = str(item).strip()
        if text:
            cleaned.append(text[:512])
    return cleaned


def _row_to_dict(row: sqlite3.Row) -> dict:
    keys = row.keys()
    try:
        iocs = json.loads(row["iocs_json"])
        if not isinstance(iocs, list):
            iocs = []
    except (json.JSONDecodeError, TypeError):
        iocs = []
    updated = row["updated_utc"] if "updated_utc" in keys and row["updated_utc"] else row["created_utc"]
    return {
        "id": row["id"],
        "incident_id": row["incident_id"],
        "title": row["title"],
        "severity": row["severity"],
        "status": row["status"],
        "iocs": iocs,
        "notes": row["notes"],
        "created_utc": row["created_utc"],
        "updated_utc": updated,
    }


def connect(db_path: Path | str = DEFAULT_DB) -> sqlite3.Connection:
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN',
            iocs_json TEXT NOT NULL DEFAULT '[]',
            notes TEXT NOT NULL DEFAULT '',
            created_utc TEXT NOT NULL,
            updated_utc TEXT NOT NULL DEFAULT ''
        )
        """
    )
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(cases)").fetchall()}
    if "updated_utc" not in cols:
        conn.execute("ALTER TABLE cases ADD COLUMN updated_utc TEXT NOT NULL DEFAULT ''")
        conn.execute("UPDATE cases SET updated_utc = created_utc WHERE updated_utc = ''")
    conn.commit()
    return conn


def get_journal_mode(db_path: Path | str = DEFAULT_DB) -> str:
    with connect(db_path) as conn:
        row = conn.execute("PRAGMA journal_mode;").fetchone()
        return str(row[0]).lower() if row else ""


def add_case(
    incident_id: str,
    title: str,
    severity: str = "MEDIUM",
    iocs: list[str] | None = None,
    notes: str = "",
    status: str = "OPEN",
    db_path: Path | str = DEFAULT_DB,
) -> dict:
    clean_inc = str(incident_id or "INC-LOCAL").strip()[:120]
    clean_title = str(title or "").strip()[:300]
    if not clean_title:
        raise ValueError("Case title is required.")
    clean_sev = _normalize_severity(severity)
    clean_status = _normalize_status(status)
    clean_iocs = _normalize_iocs(iocs)
    clean_notes = str(notes or "")[:50_000]
    now = _now_utc()

    conn = connect(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO cases (incident_id, title, severity, status, iocs_json, notes, created_utc, updated_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (clean_inc, clean_title, clean_sev, clean_status, json.dumps(clean_iocs), clean_notes, now, now),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _row_to_dict(row)
    finally:
        conn.close()


def get_case(case_id: int, db_path: Path | str = DEFAULT_DB) -> dict | None:
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (int(case_id),)).fetchone()
        return _row_to_dict(row) if row else None
    finally:
        conn.close()


def list_cases(db_path: Path | str = DEFAULT_DB, limit: int = 100) -> list[dict]:
    safe_limit = max(1, min(int(limit), 500))
    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT * FROM cases ORDER BY id DESC LIMIT ?", (safe_limit,)).fetchall()
        return [_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def update_case(case_id: int, updates: dict, db_path: Path | str = DEFAULT_DB) -> dict | None:
    if not isinstance(updates, dict):
        raise ValueError("Updates payload must be a JSON object.")

    fields: list[str] = []
    params: list[object] = []

    if "incident_id" in updates:
        inc = str(updates["incident_id"] or "").strip()[:120]
        if not inc:
            raise ValueError("incident_id cannot be empty.")
        fields.append("incident_id = ?")
        params.append(inc)

    if "title" in updates:
        title = str(updates["title"] or "").strip()[:300]
        if not title:
            raise ValueError("Case title cannot be empty.")
        fields.append("title = ?")
        params.append(title)

    if "severity" in updates:
        fields.append("severity = ?")
        params.append(_normalize_severity(str(updates["severity"])))

    if "status" in updates:
        fields.append("status = ?")
        params.append(_normalize_status(str(updates["status"])))

    if "iocs" in updates:
        fields.append("iocs_json = ?")
        params.append(json.dumps(_normalize_iocs(updates["iocs"])))

    if "notes" in updates:
        fields.append("notes = ?")
        params.append(str(updates["notes"] or "")[:50_000])

    conn = connect(db_path)
    try:
        existing = conn.execute("SELECT * FROM cases WHERE id = ?", (int(case_id),)).fetchone()
        if not existing:
            return None
        if fields:
            fields.append("updated_utc = ?")
            params.append(_now_utc())
            params.append(int(case_id))
            sql = f"UPDATE cases SET {', '.join(fields)} WHERE id = ?"
            conn.execute(sql, tuple(params))
            conn.commit()
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (int(case_id),)).fetchone()
        return _row_to_dict(row) if row else None
    finally:
        conn.close()


def delete_case(case_id: int, db_path: Path | str = DEFAULT_DB) -> bool:
    conn = connect(db_path)
    try:
        cur = conn.execute("DELETE FROM cases WHERE id = ?", (int(case_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] == "list":
        print(json.dumps(list_cases(), indent=2))
    elif sys.argv[1] == "get" and len(sys.argv) >= 3:
        case = get_case(int(sys.argv[2]))
        if not case:
            print("Case not found.", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(case, indent=2))
    elif sys.argv[1] == "add" and len(sys.argv) >= 4:
        sev = sys.argv[4] if len(sys.argv) >= 5 else "MEDIUM"
        print(json.dumps(add_case(sys.argv[2], sys.argv[3], sev), indent=2))
    elif sys.argv[1] == "delete" and len(sys.argv) >= 3:
        ok = delete_case(int(sys.argv[2]))
        print(json.dumps({"deleted": ok, "id": int(sys.argv[2])}))
        if not ok:
            sys.exit(1)
    else:
        print("Usage: case_store.py list | get <id> | add <INC-ID> <title> [severity] | delete <id>", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
