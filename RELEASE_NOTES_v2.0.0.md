# BlueTeam Workbench v2.0.0 — Release Notes (Draft)

> **Status:** Prepared locally on branch `redesign/v2`. Not yet pushed, merged to `main`, or tagged.

BlueTeam Workbench v2 (**The Evidence Ledger**) redesigns all 18 legacy screens into **6 calm, mobile-first areas** with full Light / Dark / System parity, a real deterministic **Automation Brain** running in an inlined Web Worker, **new offline DFIR & Sigma detection tools**, **3 JSON training scenarios**, and a **hardened Python stdlib backend**.

## Highlights

- **Evidence Ledger Design System (Phases 1–3):**
  - IBM Plex Latin `woff2`-only fonts inlined with zero external CDNs.
  - WCAG 2.2 AA semantic tokens for Light, Dark, and System themes (`data-theme` set before first paint, zero flash).
  - Signature **Incident Ribbon** showing all 27 events in time order; blind-spot events hatch out and wipe clear live when sensors turn on.
  - Calm motion choreography (`View Transitions`, once-per-session `1.15s` launch sequence, animated count-up, swipe-down mobile sheet, strict `prefers-reduced-motion: reduce`).
  - Unified **Inspector | Sentinel AI | Quiz** right side panel (swipeable bottom sheet below `860px`), `Ctrl/Cmd+K` Command Palette, `j`/`k`/`Enter`/`Esc`/`?` shortcuts, and 4-step tour.
- **Deterministic Automation Brain (Phase 4):**
  - Pure TypeScript engine in `src/engine/` running inside an inlined Web Worker (unit-tested with Vitest).
  - Live pipeline counts, `Run`/`Pause`/`Step`/`Reset`/`0.5x–8x`/scrub controls, 6 blind-spot switches, dynamically computed detection rate, Why-explained approval queue with Undo, `When / Then` rules editor (hits/misses/false positives), 4-step auto-triage, and audit log.
  - Sentinel AI side panel (`gemini-helium` default, `gemini-3.5-flash-lite`, `gemini-4-carbon`, `gemini-4-neon`, `store: false`, RAM-only API keys, offline rule-based fallback).
- **Area Migration & Cleanup (Phase 5):**
  - Removed 7 replaced v1 components and dead shell CSS (`−1,833` net lines).
  - Stacked mobile SIEM evidence rows opening the unified Inspector; full-width responsive Exposure Graph SVG with keyboard focus and clean `TCP/4443 beacon` pill spacing.
- **New Features & Offline Tools (Phase 6):**
  - **Cases Workspace (`#/respond/cases`):** multi-case CRUD, pinned evidence synced globally, SHA-256 chain of custody, Executive/Technical Markdown & Print/PDF reports, STIX 2.1 / ATT&CK Navigator v4.5 / CSV / Blocklist exports.
  - **Detection Studio (`#/investigate/detection`):** live documented Sigma subset evaluator + Splunk SPL, Elastic, and Sentinel KQL export.
  - **Scenarios & Training (`#/respond/scenarios`):** 3 built-in JSON scenarios (`INC-2026-0419` Quasar-style .NET RAT, `INC-2026-0502` OAuth token theft, `INC-2026-0518` Ransomware precursor) + custom JSON import, hints, and scored objectives.
  - **Offline Forensic Lab (`#/toolbox/forensic`):** 8 offline utilities (Timestamp converter, X.509 PEM decoder, non-fetching URL & phishing dissector, DNS tunneling/DGA scorer, Windows/Sysmon Event ID reference, CVSS 4.0 vs. 3.1 estimator, text diff, hash identifier).
  - Live-audited OSINT Hub (`crt.sh` timeout note, `DNSDumpster` update, added `OSV.dev`).
- **Backend & Security Hardening (Phase 7):**
  - SQLite **WAL mode** with automatic schema migration and strictly parameterized full Case CRUD (`GET`/`POST`/`PUT`/`PATCH`/`DELETE /api/cases`).
  - Safe pure-stdlib `POST /api/detections/run` (built-in + custom Sigma-subset YAML).
  - Bounded `GET /api/stream` SSE hub (`event: ready`, heartbeat, max 8 clients returning `503`).
  - Dynamic SHA-256 hashed single-file CSP (`script-src` & `style-src-elem` strictly hashed, `worker-src 'self' blob:`, `connect-src 'self' https://generativelanguage.googleapis.com`), `Host`/`Origin` DNS-rebinding protection with zero wildcard CORS, non-loopback `WORKBENCH_API_TOKEN` Bearer auth (fail-closed), `2 MB` body cap, `15s` timeouts, path-traversal blocking, and structured `{"error":{"code":"...","message":"..."}}` error responses.
  - Persistent `/data` WAL volume config in `Dockerfile`, `Dockerfile.full`, and `docker-compose.yml`.
- **PWA & QA Polish (Phase 8):**
  - Upgraded service worker cache to `blueteam-workbench-v2` with user-confirmed `"New version available → Reload"` toast (`SKIP_WAITING` on click).
  - Verified `0px` horizontal overflow across all 21 routes at `360px`, `0` CSP violations, `0` console/page errors, `0` unnamed icon buttons, `21/21` Python tests, `11/11` Vitest tests.

## Breaking Changes
- **Non-loopback server startup:** When `BIND_HOST` is non-loopback (including Docker's `0.0.0.0`), `WORKBENCH_API_TOKEN` must be set or `backend/server.py` intentionally exits non-zero at startup.
- **API error format:** Error responses now consistently return `{"error":{"code":"...","message":"..."}}`.
- **Routes:** Consolidated from 18 flat views into 6 hash-routed areas (`#/home`, `#/brain/*`, `#/investigate/*`, `#/respond/*`, `#/harden/*`, `#/toolbox/*`).

## Bundle & Budgets
- `dist/index.html`: **839.40 kB** raw (`839,395 B`) / **337.72 kB** gzip (`337,724 B`) — within the `900 KB` budget.
- Attribution fix preserved: `INC-2026-0419` is labeled as a **Quasar-style .NET RAT** (DarkComet is written in Delphi).
