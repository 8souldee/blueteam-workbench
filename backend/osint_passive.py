#!/usr/bin/env python3
"""
osint_passive.py — BlueTeam Workbench Authorized Passive OSINT CLI
Zero third-party dependencies (Python 3.10+ stdlib only).

Supported subcommands (strictly public, legal APIs — NO dark-web or dump scraping):
  dns <domain>         Standard DNS resolution (A/AAAA/canonical hostname)
  ct <domain>          Certificate Transparency subdomains via crt.sh JSON API
  rdap <domain>        RDAP registration metadata via rdap.org
  hibp-meta <email>    Have I Been Pwned breach *metadata* only (name/date/data classes;
                       requires official HIBP_API_KEY env var — never downloads leaked data)
"""

from __future__ import annotations

import json
import os
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "BlueTeam-Workbench-PassiveOSINT/1.0"


def _get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 15) -> dict | list:
    req_headers = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def normalize_domain(raw: str) -> str:
    return raw.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]


def lookup_dns(domain: str) -> dict:
    clean = normalize_domain(domain)
    try:
        infos = socket.getaddrinfo(clean, None)
        ips = sorted({item[4][0] for item in infos})
        return {"domain": clean, "ips": ips, "count": len(ips)}
    except socket.gaierror as exc:
        return {"domain": clean, "ips": [], "error": str(exc)}


def lookup_ct_subdomains(domain: str) -> dict:
    clean = normalize_domain(domain)
    url = f"https://crt.sh/?q={urllib.parse.quote(f'%.{clean}')}&output=json"
    try:
        rows = _get_json(url)
        subs: set[str] = set()
        if isinstance(rows, list):
            for row in rows:
                for entry in str(row.get("name_value", "")).splitlines():
                    name = entry.strip().lower().lstrip("*.")
                    if name.endswith(clean):
                        subs.add(name)
        sorted_subs = sorted(subs)
        return {"domain": clean, "source": "crt.sh", "subdomains": sorted_subs[:200], "count": len(sorted_subs)}
    except Exception as exc:
        return {"domain": clean, "source": "crt.sh", "error": str(exc)}


def lookup_rdap(domain: str) -> dict:
    clean = normalize_domain(domain)
    url = f"https://rdap.org/domain/{urllib.parse.quote(clean)}"
    try:
        data = _get_json(url)
        if not isinstance(data, dict):
            return {"domain": clean, "error": "Unexpected RDAP response format."}
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        ns = [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")]
        return {
            "domain": clean,
            "source": "rdap.org",
            "status": data.get("status", []),
            "events": events,
            "nameservers": ns,
        }
    except Exception as exc:
        return {"domain": clean, "source": "rdap.org", "error": str(exc)}


def lookup_hibp_metadata(email: str) -> dict:
    api_key = os.environ.get("HIBP_API_KEY", "").strip()
    if not api_key:
        return {
            "account": email,
            "configured": False,
            "note": "Set HIBP_API_KEY to query official Have I Been Pwned breach metadata (breach names/dates/data classes only).",
        }
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}?truncateResponse=false"
    try:
        rows = _get_json(url, headers={"hibp-api-key": api_key})
        summary = [
            {
                "name": b.get("Name"),
                "breach_date": b.get("BreachDate"),
                "data_classes": b.get("DataClasses", []),
                "verified": b.get("IsVerified"),
            }
            for b in (rows if isinstance(rows, list) else [])
        ]
        return {"account": email, "breach_count": len(summary), "breaches": summary}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"account": email, "breach_count": 0, "breaches": []}
        return {"account": email, "error": f"HIBP HTTP {exc.code}"}
    except Exception as exc:
        return {"account": email, "error": str(exc)}


def main() -> None:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    cmd, target = sys.argv[1].lower(), sys.argv[2]
    if cmd == "dns":
        out = lookup_dns(target)
    elif cmd == "ct":
        out = lookup_ct_subdomains(target)
    elif cmd == "rdap":
        out = lookup_rdap(target)
    elif cmd == "hibp-meta":
        out = lookup_hibp_metadata(target)
    else:
        print(f"Unknown command: {cmd}\n{__doc__}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
