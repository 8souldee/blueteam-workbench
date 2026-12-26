#!/usr/bin/env python3
"""
audit_posture.py — BlueTeam Workbench Local Read-Only Security Gap Auditor
Checks basic host hardening indicators (SSH config, permissions, firewall status,
available security tools) without making changes or touching external networks.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
from pathlib import Path


def run_posture_audit() -> dict:
    checks: list[dict] = []

    # 1. Check installed defensive / assessment tools
    tools = ["nmap", "tshark", "tcpdump", "python3", "openssl", "ufw", "yara", "git"]
    installed = {t: bool(shutil.which(t)) for t in tools}
    missing_tools = [t for t, ok in installed.items() if not ok]
    checks.append({
        "id": "POST-001",
        "control": "Core Security Toolchain Availability",
        "status": "PASS" if len(missing_tools) <= 3 else "WARN",
        "detail": f"Installed: {', '.join(t for t, ok in installed.items() if ok) or 'none'}",
        "remediation": f"Optional tools missing: {', '.join(missing_tools)}" if missing_tools else "Toolchain complete.",
    })

    # 2. Check SSH daemon config if present (read-only)
    sshd = Path("/etc/ssh/sshd_config")
    if sshd.exists() and os.access(sshd, os.R_OK):
        content = sshd.read_text(encoding="utf-8", errors="ignore")
        root_yes = any(
            line.strip().lower() == "permitrootlogin yes"
            for line in content.splitlines()
            if not line.strip().startswith("#")
        )
        checks.append({
            "id": "POST-002",
            "control": "SSH Root Login Hardening (CIS 5.2)",
            "status": "FAIL" if root_yes else "PASS",
            "detail": "PermitRootLogin yes detected." if root_yes else "Root login not explicitly enabled.",
            "remediation": "Set PermitRootLogin no and enforce key-based auth." if root_yes else "No action needed.",
        })
    else:
        checks.append({
            "id": "POST-002",
            "control": "SSH Daemon Configuration",
            "status": "INFO",
            "detail": "/etc/ssh/sshd_config not readable or SSH server absent.",
            "remediation": "Run on target Linux host with read access to audit SSH hardening.",
        })

    # 3. Check world-writable home directory risk
    home = Path.home()
    try:
        mode = home.stat().st_mode & 0o777
        world_write = bool(mode & 0o002)
        checks.append({
            "id": "POST-003",
            "control": "Home Directory Permissions (Least Privilege)",
            "status": "FAIL" if world_write else "PASS",
            "detail": f"{home} permissions: {oct(mode)}",
            "remediation": "Run chmod o-w on home directory." if world_write else "Permissions are protected.",
        })
    except OSError:
        pass

    return {
        "host": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "installed_tools": installed,
        "checks": checks,
    }


if __name__ == "__main__":
    print(json.dumps(run_posture_audit(), indent=2))
