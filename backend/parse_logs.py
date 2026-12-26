#!/usr/bin/env python3
"""
parse_logs.py — BlueTeam Workbench SIEM Log Normalization ETL
Converts messy, unstructured custom application logs into ECS-lite JSON
ready for Splunk HEC, Microsoft Sentinel, ELK Logstash, or NXLog ingestion.
Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

PATTERNS = {
    "timestamp": re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)"),
    "severity": re.compile(r"\b(CRIT(?:ICAL)?|ERR(?:OR)?|WARN(?:ING)?|ALERT|HIGH|INFO|DEBUG)\b", re.I),
    "component": re.compile(r"\[([A-Za-z0-9_.-]+)\]"),
    "host": re.compile(r"(?:host|node|wkst)[=: ]+([A-Z0-9-]+)", re.I),
    "user": re.compile(r"(?:user|acct|usr)[=: ]+([a-zA-Z0-9._\\-]+)", re.I),
    "pid": re.compile(r"\bpid[=: ]+(\d{2,6})\b", re.I),
    "ip_port": re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?"),
    "b64_blob": re.compile(r"\b([A-Za-z0-9+/]{24,}={0,2})\b"),
}


def normalize_line(raw: str) -> dict:
    raw = raw.strip()
    sev_m = PATTERNS["severity"].search(raw)
    sev = (sev_m.group(1) if sev_m else "INFO").upper()
    if sev.startswith("CRIT") or sev == "ALERT":
        severity = "CRITICAL"
    elif sev.startswith("ERR") or sev == "HIGH":
        severity = "HIGH"
    elif sev.startswith("WARN"):
        severity = "MEDIUM"
    else:
        severity = "INFO"

    ip_m = PATTERNS["ip_port"].search(raw)
    ts_m = PATTERNS["timestamp"].search(raw)
    comp_m = PATTERNS["component"].search(raw)
    host_m = PATTERNS["host"].search(raw)
    user_m = PATTERNS["user"].search(raw)
    pid_m = PATTERNS["pid"].search(raw)
    b64_m = PATTERNS["b64_blob"].search(raw)

    return {
        "schema_version": "ecs-lite/1.0",
        "ingest_pipeline": "nxlog-python-etl",
        "timestamp": ts_m.group(1).replace(" ", "T") if ts_m else "unknown",
        "severity": severity,
        "component": comp_m.group(1) if comp_m else "custom_app",
        "host": host_m.group(1) if host_m else "unknown",
        "user": user_m.group(1) if user_m else None,
        "pid": int(pid_m.group(1)) if pid_m else None,
        "encoded_payload": b64_m.group(1) if b64_m else None,
        "dst_ip": ip_m.group(1) if ip_m else None,
        "dst_port": int(ip_m.group(2)) if (ip_m and ip_m.group(2)) else None,
        "raw_message": re.sub(r"^.*?(?:->|::|\|)\s*", "", raw),
    }


def parse_text(text: str) -> list[dict]:
    return [normalize_line(line) for line in text.splitlines() if line.strip()]


def main() -> None:
    default_path = Path(__file__).parent / "sample_data" / "custom_app_logs.txt"
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else default_path
    print(json.dumps(parse_text(src.read_text(encoding="utf-8", errors="replace")), indent=2))


if __name__ == "__main__":
    main()
