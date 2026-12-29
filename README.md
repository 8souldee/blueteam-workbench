# BlueTeam Workbench — SOC, DFIR & Incident Response Simulator (v2)

A calm, cross-device (desktop, tablet, mobile PWA) defensive cybersecurity workbench built around **The Evidence Ledger** design system (Light, Dark & System themes, IBM Plex woff2 typography, WCAG 2.2 AA). It combines an interactive **Quasar-style .NET RAT incident response simulator** (`INC-2026-0419`), **two additional JSON training scenarios**, a **deterministic Automation Brain running in a Web Worker**, **client-side DFIR & detection tools**, and a **hardened zero-dependency Python stdlib backend**.

> **Safety & Authorization Note:** Strictly defensive, legal, and educational. All threat scenarios, IPs (`198.51.100.42`, `203.0.113.77`, `192.0.2.15` — RFC 5737; `10.14.22.105` — RFC 1918), and domains (`sync-edge.cobalt-relay.example` — RFC 2606) are fictional documentation indicators. Static triage tools never execute uploaded files, never render untrusted HTML, and make zero external calls except the optional user-initiated Gemini Interactions API (`store: false`). Simulated results are always labeled `Simulated`. *(Note: DarkComet is written in Delphi; the `INC-2026-0419` scenario models a Quasar-style .NET RAT.)*

## Screenshots

| Dark — Home & Incident Ribbon (`1440px`) | Light — Home & Incident Ribbon (`1440px`) |
|---|---|
| ![Home Dark 1440px](docs/screenshots/home-dark-1440.png) | ![Home Light 1440px](docs/screenshots/home-light-1440.png) |

| Dark — Live Automation Brain (`1440px`) | Light — Exposure Graph (`820px`) |
|---|---|
| ![Brain Dark 1440px](docs/screenshots/brain-dark-1440.png) | ![Exposure Graph Light 820px](docs/screenshots/graph-light-820.png) |

| Dark — Cases Workspace (`1440px`) | Light — Sigma Detection Studio (`1440px`) |
|---|---|
| ![Cases Dark 1440px](docs/screenshots/cases-dark-1440.png) | ![Detection Studio Light 1440px](docs/screenshots/detection-light-1440.png) |

| Light — Mobile Stacked SIEM (`390px`) | Dark — Mobile Offline Forensic Lab (`390px`) |
|---|---|
| ![Mobile SIEM Light 390px](docs/screenshots/siem-light-390.png) | ![Mobile Forensic Lab Dark 390px](docs/screenshots/forensic-dark-390.png) |

## What's Inside (6 Areas + Side Panel)

A persistent **Incident Ribbon** displays all 27 events in time order; blind-spot events are hatched and lift live as you enable sensors. Selecting any event, IP, domain, process, or hash opens the **unified Inspector / Sentinel AI / Quiz side panel** (swipeable bottom sheet on phones), plus `Ctrl/Cmd+K` Command Palette, `j`/`k`/`Enter`/`Esc`/`?` shortcuts, and a 4-step tour.

| Area | Views & Capabilities |
|---|---|
| **Home** | One-sentence incident brief (`Operation Quiet Ledger`), interactive Incident Ribbon, 4 sensor blind-spot switches, and workspace jump cards. |
| **Brain** | **Live Automation Brain** (pure TS deterministic pipeline in an inlined Web Worker with Run/Pause/Step/Reset/`0.5x–8x`/scrub, 6 blind-spot switches, computed detection rate, Why-explained approval queue with Undo, `When / Then` rules editor, 4-step auto-triage, audit log), **Red vs. Blue Kill-Chain Comparator**, and **Exposure Graph** (full-width interactive SVG with choke-point fixes). |
| **Investigate** | **SIEM Console** (5 feeds, Python ETL toggle, stacked mobile rows), **DFIR Lab** (CyberChef & `strings`, Wireshark packet inspector, FTK/Autopsy, VirusTotal sim, ANY.RUN/VMware sim, Ghidra decompiler), **Universal Drop-Box Triage** (SHA-256, entropy, magic bytes, OWASP/CIS cues), **Threat Hunt / Email / FIM**, and **Detection Studio** (documented Sigma subset evaluated live + Splunk SPL / Elastic / Sentinel KQL export). |
| **Respond** | **Cases Workspace** (multi-case CRUD, pinned evidence synced globally, notes, SHA-256 chain of custody, Executive/Technical Markdown & Print/PDF reports, STIX 2.1 / ATT&CK Navigator v4.5 / CSV / Blocklist exports), **Scenarios & Training** (`INC-2026-0419` Quasar-style .NET RAT, `INC-2026-0502` OAuth token theft "Ghost Grant", `INC-2026-0518` Ransomware precursor "Silent Precursor" + custom JSON import, hints & scored objectives), **Deception & Blast Radius**, and **War Room & Compliance** (NIST CSF 2.0, CIS v8, SOC 2, ISO 27001, CERT-In India). |
| **Harden** | **Purple-Team Ops & 2026 Breach Lab** (coverage scoring, RoE export, LLM guardrail tester, live local host posture check via `GET /api/posture`), **Authorized Pentest Workspace**, and **OSINT-to-Defense ASM & Supply Chain**. |
| **Toolbox** | **Offline Forensic Lab** (8 utilities: Timestamp converter Unix/FILETIME/WebKit/ISO/IST, X.509 PEM decoder, URL & phishing dissector that never fetches, DNS tunneling & DGA scorer, Windows/Sysmon/PowerShell Event ID reference, CVSS 4.0 vs. 3.1 estimator, text diff, hash identifier), **SecOps Utilities** (JWT, HTTP headers, Web3/Solidity static audit, entropy, CIDR, rule studio), **Command Deck** (sandboxed simulated Kali shell, Nmap, Burp auditor, OSINT dork builder), **OSINT Hub** (live-audited legal links; official metadata APIs only), and **Tool Matrix**. |

### Sentinel AI Side Panel (Optional)
- Available everywhere alongside the Inspector & Quiz tabs.
- Models configured in [src/config/aiModels.ts](src/config/aiModels.ts): `gemini-helium` (default), `gemini-3.5-flash-lite`, `gemini-4-carbon`, `gemini-4-neon`.
- Calls the Gemini Interactions API (`v1beta/interactions?alt=sse`, `store: false`) with RAM-only keys (never written to disk, `localStorage`, or logs).
- Works fully offline via deterministic rule-based answers when no API key is provided. Logs/files are fenced strictly as untrusted data; AI suggests actions and never executes them.

## Budgets & Verification

- **Single-file PWA (`dist/index.html`):** **839.40 kB** raw / **337.72 kB** gzip (budget `<= 900 KB`, **60.60 kB** headroom), zero external CDNs, woff2-only Latin IBM Plex fonts inlined.
- **PWA:** Installable, offline-capable (`blueteam-workbench-v2`), maskable SVG icon, user-confirmed `"New version available → Reload"` prompt.
- **Tests:** **11/11** Vitest engine & utility tests + **21/21** Python unit & security tests (including AST check for zero `shell=True`).
- **QA:** `0px` horizontal overflow across all **21 routes** at `360px`, **0 CSP violations**, **0 console/page errors**, **0 unnamed icon buttons**.
- **Full Appliance (`Dockerfile.full`):** **~100–130 MB** Alpine image bundling `nmap`, `nmap-scripts`, `tcpdump`, `yara`, `openssl`, `bind-tools`, `whois`, `sqlite`, `jq`, `curl`, `bash`, and [backend/rules/blueteam_core.yar](backend/rules/blueteam_core.yar).

## Quickstart

### Install on Mobile (Android / iPhone / iPad)
1. **Live Installable PWA:** Open `https://8souldee.github.io/blueteam-workbench/`
   - **Android (Chrome):** tap `⋮` → **Install app** / **Add to Home screen**
   - **iPhone / iPad (Safari):** tap **Share** → **Add to Home Screen**
2. **Offline Single-File Release:** Download the latest release HTML asset from **Releases** and open it in any browser (zero internet required; server-only actions show a quiet `"Needs local server"` notice).

### Hardened Local Python Server (stdlib only)
```bash
# Safe loopback default (http://127.0.0.1:8080, no token required on loopback)
python3 backend/server.py 8080

# Non-loopback binding requires WORKBENCH_API_TOKEN (fails closed otherwise)
export BIND_HOST=0.0.0.0
export WORKBENCH_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ALLOWED_HOSTS="your-host.local"   # optional comma-separated Host allowlist
export GEMINI_API_KEY="optional-key"     # optional server-side Sentinel AI key
python3 backend/server.py 8080
```

**API Endpoints:**
- `GET /api/health` *(open for healthchecks)* · `GET /api/ai/status` · `GET /api/posture` · `GET /api/stream` *(SSE, heartbeat, max 8 clients)*
- `GET /api/cases` · `GET /api/cases/<id>` · `POST /api/cases` · `PUT/PATCH /api/cases/<id>` · `DELETE /api/cases/<id>` *(SQLite WAL, parameterized)*
- `POST /api/parse-logs` · `POST /api/triage` · `POST /api/detections/run` *(safe Sigma subset)* · `POST /api/ai`

**Security Hardening:** SHA-256 hashed single-file CSP (`script-src` & `style-src-elem` hashed, `worker-src 'self' blob:`, `connect-src 'self' https://generativelanguage.googleapis.com`), `Host`/`Origin` DNS-rebinding checks with zero wildcard CORS, `2 MB` body cap, `15s` socket timeouts, path-traversal blocking, non-loopback Bearer auth (`hmac.compare_digest`), and structured `{"error":{"code":"...","message":"..."}}` error responses.

### Docker (Slim & Full Appliance)
```bash
export WORKBENCH_API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

# Slim default (http://127.0.0.1:8080, read-only rootfs + persistent /data WAL volume)
docker compose up --build -d

# Full defensive CLI appliance (http://127.0.0.1:8081)
docker compose --profile full up --build -d blueteam-full
```

### Development & Tests
```bash
npm install
npm run dev                                        # local Vite dev server
npm test                                           # Vitest (engine + Phase 6 utils)
npm run build                                      # single-file dist/index.html
python3 -m unittest discover -s backend/tests -v   # 21 backend & security tests
docker compose --profile full config --quiet       # validate Compose config
```

### Standalone Python CLIs
```bash
python3 backend/case_store.py list
python3 backend/parse_logs.py
python3 backend/correlate_iocs.py backend/sample_data/custom_app_logs.txt
python3 backend/ir_runbook.py INC-2026-0419 /tmp/ir-cases
python3 backend/triage_file.py backend/sample_data/custom_app_logs.txt
python3 backend/audit_posture.py
python3 backend/vuln_intel.py typosquat reqeusts lodahs crossenv
python3 backend/osint_passive.py dns example.com
python3 backend/fim_diff.py snapshot backend/sample_data /tmp/baseline.json
```

## License
Public repository for authorized defensive education and SOC/DFIR practice. All scenarios and indicators are fictional simulations.
