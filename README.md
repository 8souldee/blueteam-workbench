# BlueTeam Workbench — SOC, DFIR & Incident Response Simulator

An AMOLED true-black, cross-device (laptop, tablet, mobile PWA) cybersecurity workbench combining an interactive **Quasar/DarkLedger-RAT incident response simulator** with **real client-side defensive triage tools** and a **zero-dependency Python CLI & server suite**.

> **Safety & Authorization Note:** All threat scenarios, IPs (`198.51.100.42`, `203.0.113.77`, `192.0.2.15` — RFC 5737), and domains (`sync-edge.cobalt-relay.example` — RFC 2606) are fictional, safe documentation indicators. Static triage tools never execute uploaded files.

## What's Inside

1. **Red vs. Blue Kill-Chain Comparator** — Side-by-side split view contrasting scripted adversary steps against noisy real-time Blue Team visibility, partial firewall blocks, and blind spots.
2. **Multi-Source SIEM Console (Splunk / Sentinel / ELK + NXLog style)** — Searchable, filterable viewer across 5 feeds (`Network & Firewall`, `System & Security`, `Unstructured Custom App Logs`, `Cloud *aaS Logs` with 14-min lag, and `Endpoint Memory RAM Dump`) with a live **Python ETL toggle** that parses messy raw text into structured JSON.
3. **Interactive DFIR & Malware Analysis Lab**:
   - **Working CyberChef & `strings` Utility** (Base64, PowerShell UTF-16LE Base64, Hex, XOR Key + 256-key brute-force, ROT13, URL decode, ASCII `strings`, SHA-256, IOC auto-extraction)
   - **Wireshark Packet Inspector** with display filter, protocol dissection, Hex/ASCII byte dump, and 1-click CyberChef handoff
   - **FTK Imager & Autopsy** carved disk image & registry hive panel
   - **VirusTotal** simulated multi-engine hash/IP/domain lookup
   - **ANY.RUN & VMware Sandbox** dynamic process execution tree
   - **Ghidra Decompiler** annotated pseudo-code revealing the XOR `0x5A` C2 config
4. **Universal Drop-Box Static Triage & Gap Analyzer** — Drop any real file or paste code/URL/logs to compute SHA-256, Shannon entropy, magic-byte mismatches, ransomware/macro/secret/OWASP cues, and CIS/NIST/OWASP control gaps offline.
5. **Unified Attack-Path Exposure Graph** — Interactive SVG kill-chain map with live "Kill-Chain Breaker" choke-point mitigation simulation.
6. **SecOps Command Deck** — Interactive sandboxed **Kali Linux terminal**, **Nmap** port scanner tables, **Burp Suite** HTTP Proxy/Repeater header auditor, and **OSINT Search-Dork Builder**.
7. **Python Automation & Tool Matrix** — Copyable PyCharm script panel (`backend/parse_logs.py`) + searchable 24-entry tool matrix covering Enterprise Stack, Log Pipelines, DFIR, Legacy RATs, and Kali/Recon.
8. **Guided "Hunt the Incursion" Mission Tracker** — Collapsible objective drawer verifying 3 core IOCs (C2 domain, malicious PID/process, and persistence key) with hints and closure report export.
9. **Sentinel AI Suite (4 Specialist Modes)** — Gemini Interactions API (`gemini-3.5-flash-lite`, `gemini-helium`, `gemini-4-carbon`, `gemini-4-neon`, `store: false`) with dedicated **Automation**, **OSINT Analyst**, **Deep Reasoning (Resonance)**, and **Sigma/YARA Engineer** modes, plus a **4-Step Auto-Triage Pipeline** and offline fallback. Strictly defensive & authorized.
10. **Purple-Team Ops, 2026 Breach Lab & AI Security** — Interactive authorized Red/Blue MITRE ATT&CK matrix with detection coverage scoring & RoE export, 2026 threat-archetype playbooks (OAuth token replay, AI prompt injection, supply-chain poisoning, RaaS, Web3 bridges, API BOLA), heuristic LLM prompt-injection tester, and live local host posture scanning (`GET /api/posture`).
11. **SecOps Power Utilities (7 Real Offline Tools)** — JWT decoder & security auditor, HTTP response header grader (`A–F`), Bitcoin/EVM address & Solidity static security audit, password/key entropy & crack-time lab, IPv4 CIDR/subnet segmentation calculator, CVSS v3.1-style estimator, and Sigma/YARA rule studio.
12. **Threat Hunt, Email Forensics & FIM Suite** — Bulk SSH/Nginx/app log anomaly hunter, raw `.eml` header spoofing & SPF/DKIM/DMARC analyzer, SHA-256 config drift/tamper diffing, IOC defang/refang + live regex tester, and downloadable forensic case bundle (`.md`).
13. **Authorized Pentest & Reporting Workspace** — Interactive PTES + OWASP WSTG/API checklist (`TODO`/`PASS`/`FINDING`/`N/A`), Scope Allowlist Manager, and Finding & Retest report builder exporting Markdown reports.
14. **Major OSINT & Breach-Metadata Hub** — 14 legal OSINT platform launchers (`crt.sh`, `ICANN RDAP`, `Shodan`, `Censys`, `URLScan`, `VirusTotal`, `AbuseIPDB`, `ThreatFox`, `HIBP`, `CISA KEV`, `NVD/OSV`) + `backend/osint_passive.py` (uses official breach metadata APIs only — zero dark-web or stolen dump scraping).
15. **OSINT-to-Defense ASM & Supply-Chain Lab** — Maps passive OSINT signals to risk/fixes/detection rules, audits `package.json`/`requirements.txt` for risky install hooks & typosquats, scores CVE urgency with KEV + EPSS, and pairs with `backend/vuln_intel.py` (official `OSV.dev` batch CVE API & authorized HTTP header grader).
16. **Active Deception, Auto-Correlator & Blast-Radius Lab** — Multi-signal alert correlation clustering raw SIEM + PCAP events into Incident Stories, harmless defensive **Canary / Tripwire Generator** (Nginx decoy route, synthetic `.env` bait, Linux `auditd` read rule — zero hack-back), and single-credential Blast-Radius Simulator + `backend/correlate_iocs.py`.
17. **Crisis War-Room, Compliance Hub & `Ctrl+K` Command Palette** — Golden-hour IR runbook with SITREP export, live `NIST CSF 2.0` / `CIS v8` / `SOC 2` / `ISO 27001` / `CERT-In (India)` readiness gauges, personal cyber-hygiene checklist, `localStorage` mission persistence, global `Ctrl+K`/`Cmd+K` jump palette, and `backend/ir_runbook.py` case-kit generator.
18. **Live Session Brain — Time-Travel Replay & Blind-Spot Simulator** — Scrub through the breach chronologically with animated SVG attack graph, toggle 6 defensive controls ON/OFF to expose live blind spots, and ingest your own real log/config files into Sentinel AI.

## Footprint
- **Slim PWA + Python stdlib:** **< 1 MB** built (`dist/index.html` ~460 KB) with **zero API keys required**.
- **Full Powerhouse Appliance (`Dockerfile.full`):** **~100–130 MB** Alpine container bundling real `nmap`, `nmap-scripts`, `tcpdump`, `yara`, `openssl`, `bind-tools` (`dig`), `whois`, `sqlite`, `jq`, `curl`, `bash`, and [backend/rules/blueteam_core.yar](backend/rules/blueteam_core.yar).

## Quickstart

### Install on Mobile (Android / iPhone / iPad)
1. **Recommended (Live Installable PWA):** Open `https://8souldee.github.io/blueteam-workbench/`
   - **Android (Chrome):** tap `⋮` → **Install app** / **Add to Home screen**
   - **iPhone / iPad (Safari):** tap **Share** → **Add to Home Screen**
2. **Offline Single-File Release:** Download `blueteam-workbench-v1.0.0.html` from the **Releases** tab and open it in any browser (zero internet needed).

### Docker — Slim Default vs. Full ~100 MB Appliance
```bash
# Slim default (http://127.0.0.1:8080)
docker compose up --build -d

# Full real defensive CLI appliance (http://127.0.0.1:8081)
docker compose --profile full up --build -d blueteam-full
# Optional keys via env/.env: GEMINI_API_KEY, HIBP_API_KEY
```

### Frontend (React + Vite + Single-File PWA)
```bash
npm install
npm run dev      # local development
npm run build    # outputs self-contained dist/index.html
```

### Python Defensive Backend & CLI (stdlib only)
```bash
python3 backend/case_store.py list
python3 backend/parse_logs.py
python3 backend/correlate_iocs.py backend/sample_data/custom_app_logs.txt
python3 backend/ir_runbook.py INC-2026-0419 /tmp/ir-cases
python3 backend/triage_file.py backend/sample_data/custom_app_logs.txt
python3 backend/audit_posture.py
python3 backend/vuln_intel.py typosquat reqeusts lodahs crossenv
python3 backend/vuln_intel.py osv-req requirements.txt
python3 backend/vuln_intel.py headers https://example.com
python3 backend/osint_passive.py dns example.com
python3 backend/osint_passive.py ct example.com
python3 backend/osint_passive.py rdap example.com
python3 backend/osint_passive.py hibp-meta security@example.com  # requires HIBP_API_KEY
python3 backend/fim_diff.py snapshot backend/sample_data /tmp/baseline.json
python3 backend/fim_diff.py verify backend/sample_data /tmp/baseline.json
python3 -m unittest backend/tests/test_backend.py

# Serve app + local APIs (optional: export GEMINI_API_KEY for live Sentinel AI)
export GEMINI_API_KEY="your-key-from-google-ai-studio"
python3 backend/server.py 8080
```

## License
Private repository — all rights reserved.
