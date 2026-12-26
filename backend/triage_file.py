#!/usr/bin/env python3
"""
triage_file.py — BlueTeam Workbench Static Malware, Secret & Vuln Triage CLI
Performs strictly STATIC analysis (never executes target files).
Outputs SHA-256, Shannon entropy, magic-byte mismatch checks, IOCs, and findings.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

STATIC_RULES = [
    ("MAL-001", "CRITICAL", "Encoded PowerShell / Download Cradle",
     re.compile(r"powershell(?:\.exe)?[^\n]{0,40}(?:-enc|-encodedcommand|iex|downloadstring)", re.I)),
    ("MAL-002", "CRITICAL", "Ransomware Shadow-Copy / Recovery Tampering",
     re.compile(r"vssadmin\s+delete\s+shadows|bcdedit[^\n]*recoveryenabled\s+no|readme_to_decrypt", re.I)),
    ("MAL-003", "HIGH", "Persistence Run Key / Scheduled Task",
     re.compile(r"CurrentVersion\\Run|schtasks\s+/create|WinTelemetrySync", re.I)),
    ("SEC-001", "CRITICAL", "Potential Hardcoded Cloud / API Secret",
     re.compile(r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|PRIVATE KEY-----)")),
    ("WEB-001", "CRITICAL", "Potential SQL Injection Concatenation",
     re.compile(r"(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]{0,80}(?:f[\"']SELECT|\+\s*req\.|\$\{)", re.I)),
    ("WEB-002", "HIGH", "Unsafe eval/exec/pickle or Disabled TLS Verification",
     re.compile(r"\b(?:eval|exec|pickle\.loads)\b|verify\s*=\s*False", re.I)),
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def detect_magic(data: bytes, name: str) -> tuple[str, bool]:
    lower = name.lower()
    if data.startswith(b"MZ"):
        return "Windows PE (MZ)", lower.endswith((".pdf", ".doc", ".docx", ".txt", ".jpg", ".png"))
    if data.startswith(b"\x7fELF"):
        return "Linux ELF", lower.endswith((".pdf", ".txt", ".jpg", ".png"))
    if data.startswith(b"%PDF"):
        return "PDF Document", lower.endswith((".exe", ".dll", ".apk", ".sh"))
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office / APK Archive", False
    if re.search(r"\.(?:pdf\.lnk|docx?\.exe|jpg\.scr)$", lower):
        return "Double-Extension Dropper", True
    return "Text / Script / Generic", False


def triage_bytes(name: str, data: bytes) -> dict:
    text = data[:262144].decode("utf-8", errors="ignore")
    entropy = shannon_entropy(data[:131072])
    magic_type, mismatch = detect_magic(data, name)
    findings = []

    if mismatch:
        findings.append({"id": "MAGIC-001", "severity": "CRITICAL", "title": "Extension / Magic-Byte Mismatch"})
    if entropy >= 7.1 and len(data) > 256:
        findings.append({"id": "ENT-001", "severity": "HIGH", "title": f"High Entropy ({entropy} bits/byte)"})

    for rule_id, sev, title, pat in STATIC_RULES:
        m = pat.search(text)
        if m:
            findings.append({"id": rule_id, "severity": sev, "title": title, "evidence": m.group(0)[:120]})

    score = min(
        100,
        sum(32 if f["severity"] == "CRITICAL" else 20 if f["severity"] == "HIGH" else 10 for f in findings),
    )
    verdict = (
        "MALICIOUS / CRITICAL" if score >= 70
        else "HIGH RISK" if score >= 45
        else "SUSPICIOUS" if score >= 18
        else "LOW RISK / CLEAN"
    )
    return {
        "file": name,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entropy": entropy,
        "magic_type": magic_type,
        "magic_mismatch": mismatch,
        "risk_score": score,
        "verdict": verdict,
        "findings": findings,
    }


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python3 triage_file.py <path-to-file>", file=sys.stderr)
        sys.exit(2)
    target = Path(sys.argv[1])
    print(json.dumps(triage_bytes(target.name, target.read_bytes()), indent=2))


if __name__ == "__main__":
    main()
