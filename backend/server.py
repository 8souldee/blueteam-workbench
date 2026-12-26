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
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_posture import run_posture_audit  # noqa: E402
from parse_logs import parse_text  # noqa: E402
from triage_file import triage_bytes  # noqa: E402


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
        self._send_json(404, {"error": "Unknown API endpoint."})


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = ThreadingHTTPServer(("127.0.0.1", port), WorkbenchHandler)
    print(f"BlueTeam Workbench serving {DIST} on http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
