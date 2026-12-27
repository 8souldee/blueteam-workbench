#!/usr/bin/env python3
"""
server.py — Zero-Dependency Local API & Web Server for BlueTeam Workbench
Serves the built PWA (dist/) and exposes safe local-only JSON APIs:
  GET  /api/health
  GET  /api/posture
  POST /api/parse-logs   {"text": "..."}
  POST /api/triage       {"name": "...", "content": "..."}
Binds to 127.0.0.1 by default for safe local operation.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_posture import run_posture_audit  # noqa: E402
from case_store import add_case, list_cases  # noqa: E402
from parse_logs import parse_text  # noqa: E402
from triage_file import triage_bytes  # noqa: E402

ALLOWED_MODELS = {"gemini-3.5-flash-lite", "gemini-helium", "gemini-4-carbon", "gemini-4-neon"}

DEFENSIVE_SYSTEM_PROMPT = (
    "You are Sentinel AI, a relentless senior Defensive SOC, DFIR, Threat-Hunting, and Security Architecture analyst "
    "embedded inside BlueTeam Workbench. Analyze telemetry thoroughly with zero fluff: cite exact PIDs, ports, IPs, "
    "hashes, timestamps, MITRE ATT&CK IDs, and CIS/OWASP/NIST controls; produce actionable Sigma/YARA rules, "
    "containment checklists, and root-cause timelines. Strictly stay within authorized defense, incident response, "
    "hardening, and education. Refuse requests to create malware, weaponize exploits, automate unauthorized attacks, "
    "or bypass security/safety controls."
)

SPECIALIST_PROMPTS = {
    "automation": DEFENSIVE_SYSTEM_PROMPT + " Focus on fast multi-step defensive automation tasks with clear owners and verification commands.",
    "osint": DEFENSIVE_SYSTEM_PROMPT + " Focus strictly on authorized passive OSINT analysis (DNS, CT logs, RDAP, ASN, official breach metadata) and defensive hardening. Refuse illegal dark-web or stolen-dump scraping.",
    "reasoning": DEFENSIVE_SYSTEM_PROMPT + " Act as a Deep Reasoning (Resonance) architect: correlate subtle multi-source signals, expose hidden blind spots, and rank highest-leverage architectural fixes.",
    "rules": DEFENSIVE_SYSTEM_PROMPT + " Output syntactically clean Sigma YAML, YARA rules, Suricata rules, or Linux auditd tripwires with false-positive notes.",
}


def extract_interaction_text(payload: dict) -> str:
    steps = payload.get("steps") or []
    chunks: list[str] = []
    for step in reversed(steps):
        if step.get("type") != "model_output":
            if chunks:
                break
            continue
        texts = [
            c.get("text", "")
            for c in (step.get("content") or [])
            if c.get("type") == "text" and c.get("text")
        ]
        if texts:
            chunks.insert(0, "\n".join(texts))
    return "\n\n".join(chunks).strip()


def call_gemini_interactions(api_key: str, model: str, prompt: str, context: str = "", mode: str = "automation") -> dict:
    chosen = model if model in ALLOWED_MODELS else "gemini-3.5-flash-lite"
    sys_prompt = SPECIALIST_PROMPTS.get(mode, DEFENSIVE_SYSTEM_PROMPT)
    combined = f"=== WORKBENCH TELEMETRY CONTEXT ===\n{context[:18000]}\n\n=== ANALYST REQUEST ===\n{prompt[:6000]}" if context else prompt[:6000]
    body = json.dumps({
        "model": chosen,
        "system_instruction": sys_prompt,
        "input": combined,
        "store": False,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1/interactions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
            text = extract_interaction_text(parsed)
            return {"ok": True, "model": chosen, "mode": mode, "text": text or "(Empty model response)"}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")[:300]
        return {"ok": False, "status": exc.code, "error": f"Gemini API HTTP {exc.code}: {detail}"}
    except Exception as exc:
        return {"ok": False, "status": 502, "error": f"Upstream error: {exc}"}


class WorkbenchHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)

    def _send_json(self, code: int, payload: dict | list) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(200, {"status": "ok", "app": "blueteam-workbench", "mode": "local-defensive"})
            return
        if self.path == "/api/ai/status":
            self._send_json(200, {
                "configured": bool(os.environ.get("GEMINI_API_KEY")),
                "default_model": "gemini-3.5-flash-lite",
                "models": sorted(ALLOWED_MODELS),
                "modes": sorted(SPECIALIST_PROMPTS.keys()),
            })
            return
        if self.path == "/api/cases":
            self._send_json(200, {"cases": list_cases()})
            return
        if self.path == "/api/posture":
            self._send_json(200, run_posture_audit())
            return
        super().do_GET()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2_000_000:
            self._send_json(413, {"error": "Payload too large (max 2MB)."})
            return
        body = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body."})
            return

        if self.path == "/api/parse-logs":
            self._send_json(200, {"events": parse_text(str(data.get("text", "")))})
            return
        if self.path == "/api/triage":
            name = str(data.get("name", "artifact.txt"))
            content = str(data.get("content", "")).encode("utf-8", errors="replace")
            self._send_json(200, triage_bytes(name, content))
            return
        if self.path == "/api/cases":
            title = str(data.get("title", "")).strip()
            if not title:
                self._send_json(400, {"error": "Case title is required."})
                return
            created = add_case(
                incident_id=str(data.get("incident_id", "INC-LOCAL")),
                title=title,
                severity=str(data.get("severity", "MEDIUM")),
                iocs=list(data.get("iocs", [])) if isinstance(data.get("iocs"), list) else [],
                notes=str(data.get("notes", "")),
            )
            self._send_json(201, created)
            return
        if self.path == "/api/ai":
            api_key = os.environ.get("GEMINI_API_KEY", "").strip()
            if not api_key:
                self._send_json(400, {"ok": False, "error": "GEMINI_API_KEY is not configured on the backend server."})
                return
            prompt = str(data.get("prompt", "")).strip()
            if not prompt:
                self._send_json(400, {"ok": False, "error": "Prompt is required."})
                return
            res = call_gemini_interactions(
                api_key=api_key,
                model=str(data.get("model", "gemini-3.5-flash-lite")),
                prompt=prompt,
                context=str(data.get("context", "")),
                mode=str(data.get("mode", "automation")),
            )
            self._send_json(200 if res.get("ok") else res.get("status", 502), res)
            return
        self._send_json(404, {"error": "Unknown API endpoint."})


def main() -> None:
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = ThreadingHTTPServer((host, port), WorkbenchHandler)
    print(f"BlueTeam Workbench serving {DIST} on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
