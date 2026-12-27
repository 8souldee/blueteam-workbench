#!/usr/bin/env python3
"""
vuln_intel.py — BlueTeam Workbench Defensive Vulnerability & Supply-Chain CLI
Zero external dependencies (Python 3.10+ stdlib only).

Subcommands:
  osv-req <requirements.txt>   Query official free OSV.dev batch API for PyPI CVEs
  typosquat <pkg> [pkg...]     Offline edit-distance check against popular packages
  headers <https://url>        Authorized HTTP security-header & TLS grade (A–F)
"""

from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

POPULAR = (
    "requests", "urllib3", "numpy", "pandas", "django", "flask", "fastapi",
    "cryptography", "colorama", "pydantic", "react", "express", "lodash",
    "axios", "typescript", "vite", "next", "cross-env", "jsonwebtoken", "bcrypt",
)


def levenshtein(a: str, b: str) -> int:
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, dp[0] = dp[0], i
        for j, cb in enumerate(b, 1):
            cur = dp[j]
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + (ca != cb))
            prev = cur
    return dp[-1]


def check_typosquats(pkgs: list[str]) -> list[dict]:
    alerts = []
    for pkg in pkgs:
        low = pkg.strip().lower()
        if not low or low in POPULAR:
            continue
        for pop in POPULAR:
            dist = levenshtein(low, pop)
            if 0 < dist <= 2 and abs(len(low) - len(pop)) <= 2:
                alerts.append({"package": pkg, "resembles": pop, "edit_distance": dist})
                break
    return alerts


def parse_requirements(text: str) -> list[dict]:
    queries = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean:
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9._-]+)$", clean)
        if m:
            queries.append({"package": {"name": m.group(1), "ecosystem": "PyPI"}, "version": m.group(2)})
    return queries


def query_osv_batch(queries: list[dict]) -> dict:
    if not queries:
        return {"checked": 0, "results": []}
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "BlueTeam-Workbench/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    out = []
    for q, r in zip(queries, data.get("results", [])):
        vulns = [v.get("id") for v in r.get("vulns", [])]
        out.append({"package": q["package"]["name"], "version": q["version"], "vulns": vulns})
    return {"checked": len(queries), "results": out}


def grade_headers(headers: dict[str, str]) -> dict:
    low = {k.lower(): v for k, v in headers.items()}
    checks = [
        ("Content-Security-Policy", "content-security-policy" in low, 22),
        ("Strict-Transport-Security", "strict-transport-security" in low, 18),
        ("X-Content-Type-Options", "nosniff" in low.get("x-content-type-options", "").lower(), 12),
        ("X-Frame-Options", "x-frame-options" in low or "frame-ancestors" in low.get("content-security-policy", "").lower(), 12),
        ("Referrer-Policy", "referrer-policy" in low, 8),
        ("Strict CORS", low.get("access-control-allow-origin", "").strip() != "*", 14),
        ("Permissions-Policy", "permissions-policy" in low, 14),
    ]
    score = sum(w for _, ok, w in checks if ok)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {
        "score": score,
        "grade": grade,
        "checks": [{"header": name, "pass": ok, "weight": w} for name, ok, w in checks],
    }


def main() -> None:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    cmd = sys.argv[1].lower()
    if cmd == "typosquat":
        print(json.dumps({"alerts": check_typosquats(sys.argv[2:])}, indent=2))
    elif cmd == "osv-req":
        text = Path(sys.argv[2]).read_text(encoding="utf-8", errors="ignore")
        print(json.dumps(query_osv_batch(parse_requirements(text)), indent=2))
    elif cmd == "headers":
        url = sys.argv[2]
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "BlueTeam-Workbench/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(json.dumps({"url": url, "status": resp.status, **grade_headers(dict(resp.headers))}, indent=2))
    else:
        print(f"Unknown command: {cmd}\n{__doc__}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
