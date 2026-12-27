#!/usr/bin/env python3
"""
ir_runbook.py — BlueTeam Workbench Incident War-Room Case Kit Generator
Creates a structured, timestamped incident response folder with:
  - README.md (case header, severity, owners, golden-hour checklist)
  - timeline.md (UTC incident chronology template)
  - iocs_defanged.txt (defanged IOC intake file)
  - chain_of_custody.json (tamper-evident artifact tracking log)
  - regulatory_notice_template.md (CERT-In 6-hr / GDPR 72-hr readiness draft)
Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


def create_case_kit(incident_id: str, base_dir: Path) -> dict:
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", incident_id.strip()) or "INC-NEW"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    case_dir = base_dir / safe_id
    case_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("evidence", "logs", "pcaps", "reports"):
        (case_dir / sub).mkdir(exist_ok=True)

    files = {
        "README.md": (
            f"# Incident Case Kit — {safe_id}\n\n"
            f"- **Opened (UTC):** {now}\n"
            f"- **Status:** OPEN / TRIAGE\n"
            f"- **Severity:** SEV-? (update immediately)\n"
            f"- **Incident Commander:** TBD\n\n"
            "## Golden-Hour Checklist\n"
            "- [ ] Preserve volatile RAM & logs before rebooting/killing suspect PID\n"
            "- [ ] Isolate compromised endpoint(s) via EDR\n"
            "- [ ] Block confirmed C2 IPs/domains at firewall/DNS\n"
            "- [ ] Revoke affected OAuth/cloud refresh tokens & rotate creds\n"
            "- [ ] Assess statutory notification deadlines (e.g., CERT-In 6h / GDPR 72h)\n"
        ),
        "timeline.md": f"# Chronology — {safe_id} (All Times UTC)\n\n| Timestamp (UTC) | Source | Event | Analyst |\n| --- | --- | --- | --- |\n| {now} | SOC | Case opened | TBD |\n",
        "iocs_defanged.txt": "# Record DEFANGED IOCs here (hxxps[://], [.], [@]) to avoid accidental clicks\n",
        "chain_of_custody.json": json.dumps({"incident_id": safe_id, "created_utc": now, "artifacts": []}, indent=2) + "\n",
        "regulatory_notice_template.md": (
            f"# Preliminary Regulatory Readiness Draft — {safe_id}\n\n"
            "- **Notice Check:** Verify applicability of CERT-In (6-hour window in India), GDPR (72-hour), or sector rules.\n"
            "- **Incident Summary:** TBD\n"
            "- **Affected Systems / Data Scope:** TBD\n"
            "- **Containment Actions Taken:** TBD\n"
            "- **Primary Contact:** TBD\n"
        ),
    }
    for name, content in files.items():
        (case_dir / name).write_text(content, encoding="utf-8")

    return {"incident_id": safe_id, "case_dir": str(case_dir), "files_created": sorted(files.keys())}


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python3 ir_runbook.py <INCIDENT-ID> [output-base-dir]", file=sys.stderr)
        sys.exit(2)
    base = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("./ir-cases")
    print(json.dumps(create_case_kit(sys.argv[1], base), indent=2))


if __name__ == "__main__":
    main()
