#!/usr/bin/env python3
"""
correlate_iocs.py — BlueTeam Workbench Multi-Signal Alert Correlator CLI
Reads raw log text files and clusters lines that share suspicious pivot IOCs
(IPs, PIDs, domains, SHA-256 hashes) into ranked Incident Stories.
Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PID_RE = re.compile(r"\bpid[=: ]+(\d{2,6})\b", re.I)
DOM_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:example|local|com|net|org|io|xyz|top)\b", re.I)
HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")


def correlate_lines(lines: list[str]) -> list[dict]:
    buckets: dict[str, list[dict]] = defaultdict(list)
    for idx, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        pivots: set[str] = set()
        for ip in IP_RE.findall(line):
            pivots.add(f"ip:{ip}")
        for pid in PID_RE.findall(line):
            pivots.add(f"pid:{pid}")
        for dom in DOM_RE.findall(line):
            pivots.add(f"domain:{dom.lower()}")
        for h in HASH_RE.findall(line):
            pivots.add(f"sha256:{h.lower()}")
        for pivot in pivots:
            buckets[pivot].append({"line": idx, "text": line[:180]})

    clusters = []
    for pivot, events in buckets.items():
        if len(events) >= 2:
            confidence = min(99, 55 + len(events) * 12)
            clusters.append({
                "pivot": pivot,
                "signal_count": len(events),
                "confidence_pct": confidence,
                "events": events,
            })
    clusters.sort(key=lambda c: (-c["signal_count"], c["pivot"]))
    return clusters


def main() -> None:
    default_path = Path(__file__).parent / "sample_data" / "custom_app_logs.txt"
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else default_path
    res = correlate_lines(src.read_text(encoding="utf-8", errors="ignore").splitlines())
    print(json.dumps({"source": str(src), "cluster_count": len(res), "clusters": res}, indent=2))


if __name__ == "__main__":
    main()
