#!/usr/bin/env python3
"""
case_store.py — BlueTeam Workbench SQLite Case & IOC Store
Zero external dependencies (Python stdlib sqlite3).
Persists investigation cases, indicators, and analyst notes locally.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent / "blueteam_cases.sqlite3"


def connect(db_path: Path | str = DEFAULT_DB) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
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
            created_utc TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def add_case(
    incident_id: str,
    title: str,
    severity: str = "MEDIUM",
    iocs: list[str] | None = None,
    notes: str = "",
    db_path: Path | str = DEFAULT_DB,
) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO cases (incident_id, title, severity, iocs_json, notes, created_utc) VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, title, severity.upper(), json.dumps(iocs or []), notes, now),
        )
        conn.commit()
        return {"id": cur.lastrowid, "incident_id": incident_id, "title": title, "severity": severity.upper(), "created_utc": now}


def list_cases(db_path: Path | str = DEFAULT_DB) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM cases ORDER BY id DESC LIMIT 100").fetchall()
        return [
            {
                "id": r["id"],
                "incident_id": r["incident_id"],
                "title": r["title"],
                "severity": r["severity"],
                "status": r["status"],
                "iocs": json.loads(r["iocs_json"]),
                "notes": r["notes"],
                "created_utc": r["created_utc"],
            }
            for r in rows
        ]


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] == "list":
        print(json.dumps(list_cases(), indent=2))
    elif sys.argv[1] == "add" and len(sys.argv) >= 4:
        sev = sys.argv[4] if len(sys.argv) >= 5 else "MEDIUM"
        print(json.dumps(add_case(sys.argv[2], sys.argv[3], sev), indent=2))
    else:
        print("Usage: case_store.py list | add <INC-ID> <title> [severity]", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
