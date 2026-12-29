import http.client
import json
import re
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BACKEND_DIR.parent
sys.path.insert(0, str(BACKEND_DIR))

from case_store import get_journal_mode, list_cases  # noqa: E402
from server import ServerConfig, compute_csp_header, create_server, is_loopback_host  # noqa: E402


def _start_test_server(tmp_dir: Path, **overrides):
    dist_dir = tmp_dir / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    html = (
        "<!doctype html><html><head>"
        "<script>document.documentElement.dataset.theme='dark';</script>"
        "<style>body{background:#000;color:#fff;}</style>"
        "</head><body><h1>Test</h1></body></html>"
    )
    (dist_dir / "index.html").write_text(html, encoding="utf-8")
    (tmp_dir / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")
    (dist_dir / ".env").write_text("HIDDEN=1", encoding="utf-8")

    cfg = ServerConfig(
        bind_host=overrides.pop("bind_host", "127.0.0.1"),
        port=0,
        dist_dir=overrides.pop("dist_dir", dist_dir),
        db_path=overrides.pop("db_path", tmp_dir / "cases.sqlite3"),
        api_token=overrides.pop("api_token", ""),
        allowed_hosts=overrides.pop("allowed_hosts", {"127.0.0.1", "localhost", "::1"}),
        allowed_origins=overrides.pop("allowed_origins", set()),
        max_body_bytes=overrides.pop("max_body_bytes", 1024),
        request_timeout=overrides.pop("request_timeout", 5.0),
        max_sse_clients=overrides.pop("max_sse_clients", 2),
        sse_heartbeat_sec=overrides.pop("sse_heartbeat_sec", 0.2),
        require_token_non_loopback=overrides.pop("require_token_non_loopback", True),
    )
    server = create_server(cfg)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, cfg


def _raw_req(port: int, method: str, path: str, body: bytes | str | None = None, headers: dict[str, str] | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = dict(headers or {})
    payload = body.encode("utf-8") if isinstance(body, str) else body
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    resp_headers = dict(resp.getheaders())
    status = resp.status
    conn.close()
    return status, resp_headers, raw


def _assert_error_shape(testcase: unittest.TestCase, raw: bytes) -> dict:
    data = json.loads(raw.decode("utf-8"))
    testcase.assertIn("error", data)
    testcase.assertIsInstance(data["error"], dict)
    testcase.assertIn("code", data["error"])
    testcase.assertIn("message", data["error"])
    return data["error"]


class Phase7SecurityAndApiTests(unittest.TestCase):
    def test_no_shell_true_in_backend(self):
        import ast

        for py in BACKEND_DIR.glob("*.py"):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=py.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        self.fail(f"shell=True keyword argument found in {py.name}:{node.lineno}")
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "os" and node.func.attr in ("system", "popen"):
                        self.fail(f"Unsafe os.{node.func.attr} call found in {py.name}:{node.lineno}")

    def test_loopback_detection_and_non_loopback_fail_closed(self):
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("192.0.2.10"))

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                create_server(ServerConfig(bind_host="0.0.0.0", port=0, dist_dir=Path(tmp), db_path=Path(tmp) / "db.sqlite3"))

    def test_case_store_wal_and_legacy_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "legacy.sqlite3"
            conn = sqlite3.connect(str(db))
            conn.execute(
                """
                CREATE TABLE cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    iocs_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    created_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO cases (incident_id, title, severity, status, iocs_json, notes, created_utc) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("INC-LEGACY", "Legacy Row", "HIGH", "OPEN", '["198.51.100.42"]', "legacy note", "2026-01-01T00:00:00Z"),
            )
            conn.commit()
            conn.close()

            self.assertEqual(get_journal_mode(db), "wal")
            rows = list_cases(db_path=db)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["updated_utc"], "2026-01-01T00:00:00Z")

    def test_full_case_crud_and_sqli_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, cfg = _start_test_server(Path(tmp))
            try:
                sqli = "x'); DROP TABLE cases; --"
                st, _, raw = _raw_req(
                    port,
                    "POST",
                    "/api/cases",
                    json.dumps({"incident_id": "INC-2026-0419", "title": sqli, "severity": "CRITICAL", "iocs": ["198.51.100.42"]}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 201)
                created = json.loads(raw.decode("utf-8"))
                cid = created["id"]
                self.assertEqual(created["title"], sqli)

                st, _, raw = _raw_req(port, "GET", f"/api/cases/{cid}")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw.decode("utf-8"))["title"], sqli)

                st, _, raw = _raw_req(
                    port,
                    "PATCH",
                    f"/api/cases/{cid}",
                    json.dumps({"status": "CONTAINED", "notes": "Host isolated"}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 200)
                updated = json.loads(raw.decode("utf-8"))
                self.assertEqual(updated["status"], "CONTAINED")
                self.assertEqual(updated["notes"], "Host isolated")

                st, _, raw = _raw_req(
                    port,
                    "PUT",
                    f"/api/cases/{cid}",
                    json.dumps({"severity": "INVALID_SEV"}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 400)
                _assert_error_shape(self, raw)

                st, _, raw = _raw_req(port, "DELETE", f"/api/cases/{cid}")
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode("utf-8"))["deleted"])

                st, _, raw = _raw_req(port, "GET", f"/api/cases/{cid}")
                self.assertEqual(st, 404)
                _assert_error_shape(self, raw)
                self.assertEqual(get_journal_mode(cfg.db_path), "wal")
            finally:
                server.shutdown()
                server.server_close()

    def test_detections_run_endpoint_and_sigma_subset(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_test_server(Path(tmp))
            try:
                # Built-in rules
                st, _, raw = _raw_req(
                    port,
                    "POST",
                    "/api/detections/run",
                    json.dumps({
                        "events": [
                            {"id": "E1", "summary": "svch0st_upd.exe wrote Run key WinTelemetrySync"},
                            {"id": "E2", "summary": "Normal browser update"},
                        ]
                    }),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 200)
                res = json.loads(raw.decode("utf-8"))
                self.assertEqual(res["mode"], "local-defensive")
                self.assertGreaterEqual(res["total_matches"], 1)
                self.assertTrue(any(m["event_id"] == "E1" for m in res["matches"]))

                # Custom Sigma-subset YAML
                sigma = """
title: Test Encoded PowerShell
id: sigma-test-1
level: high
tags:
  - attack.t1059.001
detection:
  selection:
    CommandLine|contains:
      - -EncodedCommand
  condition: selection
"""
                st, _, raw = _raw_req(
                    port,
                    "POST",
                    "/api/detections/run",
                    json.dumps({"events": [{"id": "E9", "CommandLine": "powershell -EncodedCommand ZQBjAGgAbwA="}], "rule_yaml": sigma}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 200)
                res2 = json.loads(raw.decode("utf-8"))
                self.assertEqual(res2["total_matches"], 1)
                self.assertEqual(res2["matches"][0]["rule_id"], "sigma-test-1")

                # Invalid Sigma rule -> structured 400
                st, _, raw = _raw_req(
                    port,
                    "POST",
                    "/api/detections/run",
                    json.dumps({"rule_yaml": "title: broken"}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 400)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "invalid_rule")
            finally:
                server.shutdown()
                server.server_close()

    def test_security_headers_csp_host_origin_cors_and_body_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_test_server(Path(tmp), max_body_bytes=256)
            try:
                # HTML response headers + strict hashed CSP
                st, hdrs, _ = _raw_req(port, "GET", "/")
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
                self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(hdrs.get("Cross-Origin-Opener-Policy"), "same-origin")
                self.assertNotEqual(hdrs.get("Access-Control-Allow-Origin"), "*")
                csp = hdrs.get("Content-Security-Policy", "")
                self.assertIn("worker-src 'self' blob:", csp)
                self.assertIn("connect-src 'self' https://generativelanguage.googleapis.com", csp)
                script_part = re.search(r"script-src ([^;]+)", csp)
                self.assertIsNotNone(script_part)
                self.assertIn("'sha256-", script_part.group(1))
                self.assertNotIn("'unsafe-inline'", script_part.group(1))
                self.assertNotIn("'unsafe-eval'", csp)
                style_elem_part = re.search(r"style-src-elem ([^;]+)", csp)
                self.assertIsNotNone(style_elem_part)
                self.assertIn("'sha256-", style_elem_part.group(1))
                self.assertNotIn("'unsafe-inline'", style_elem_part.group(1))

                # DNS rebinding Host rejection
                st, _, raw = _raw_req(port, "GET", "/api/health", headers={"Host": "attacker.evil"})
                self.assertEqual(st, 403)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "forbidden_host")

                # Disallowed Origin + null Origin rejection, no wildcard CORS
                st, hdrs, raw = _raw_req(port, "GET", "/api/health", headers={"Origin": "https://evil.example"})
                self.assertEqual(st, 403)
                self.assertNotIn("Access-Control-Allow-Origin", hdrs)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "forbidden_origin")

                st, _, raw = _raw_req(port, "GET", "/api/health", headers={"Origin": "null"})
                self.assertEqual(st, 403)
                _assert_error_shape(self, raw)

                # Allowed Origin echoes exact origin + Vary: Origin
                st, hdrs, _ = _raw_req(port, "GET", "/api/health", headers={"Origin": f"http://localhost:{port}"})
                self.assertEqual(st, 200)
                self.assertEqual(hdrs.get("Access-Control-Allow-Origin"), f"http://localhost:{port}")
                self.assertEqual(hdrs.get("Vary"), "Origin")

                # Body size limit -> 413
                st, _, raw = _raw_req(
                    port,
                    "POST",
                    "/api/parse-logs",
                    json.dumps({"text": "A" * 512}),
                    {"Content-Type": "application/json"},
                )
                self.assertEqual(st, 413)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "payload_too_large")

                # Malformed JSON -> 400
                st, _, raw = _raw_req(port, "POST", "/api/parse-logs", "{bad", {"Content-Type": "application/json"})
                self.assertEqual(st, 400)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "invalid_json")

                # Existing /api/ai without key returns structured 400
                st, _, raw = _raw_req(port, "POST", "/api/ai", json.dumps({"prompt": "hi"}), {"Content-Type": "application/json"})
                self.assertEqual(st, 400)
                self.assertEqual(_assert_error_shape(self, raw)["code"], "not_configured")

                # OPTIONS preflight never sends wildcard
                st, hdrs, _ = _raw_req(port, "OPTIONS", "/api/cases", headers={"Origin": f"http://127.0.0.1:{port}"})
                self.assertEqual(st, 204)
                self.assertEqual(hdrs.get("Access-Control-Allow-Origin"), f"http://127.0.0.1:{port}")
            finally:
                server.shutdown()
                server.server_close()

    def test_path_traversal_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_test_server(Path(tmp))
            try:
                for bad_path in (
                    "/../secret.txt",
                    "/%2e%2e/secret.txt",
                    "/%2fetc/passwd",
                    "/..\\secret.txt",
                    "/.env",
                ):
                    st, _, raw = _raw_req(port, "GET", bad_path)
                    self.assertIn(st, (403, 404), f"Unexpected status {st} for {bad_path}")
                    self.assertNotIn(b"TOP_SECRET", raw)
                    self.assertNotIn(b"HIDDEN=1", raw)
                    _assert_error_shape(self, raw)
            finally:
                server.shutdown()
                server.server_close()

    def test_bearer_auth_enforced_when_token_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_test_server(Path(tmp), api_token="s3cr3t-lab-token")
            try:
                # /api/health remains readable for healthchecks
                st, _, raw = _raw_req(port, "GET", "/api/health")
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw.decode("utf-8"))["auth_required"])

                # Missing token -> 401
                st, hdrs, raw = _raw_req(port, "GET", "/api/cases")
                self.assertEqual(st, 401)
                self.assertEqual(hdrs.get("WWW-Authenticate"), "Bearer")
                self.assertEqual(_assert_error_shape(self, raw)["code"], "unauthorized")

                # Wrong token -> 401
                st, _, raw = _raw_req(port, "GET", "/api/cases", headers={"Authorization": "Bearer wrong"})
                self.assertEqual(st, 401)
                _assert_error_shape(self, raw)

                # Valid token -> 200
                st, _, _ = _raw_req(port, "GET", "/api/cases", headers={"Authorization": "Bearer s3cr3t-lab-token"})
                self.assertEqual(st, 200)
            finally:
                server.shutdown()
                server.server_close()

    def test_sse_stream_heartbeat_event_and_connection_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, port, _ = _start_test_server(Path(tmp), max_sse_clients=1, sse_heartbeat_sec=0.15)
            conn1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn1.request("GET", "/api/stream")
                resp1 = conn1.getresponse()
                self.assertEqual(resp1.status, 200)
                self.assertIn("text/event-stream", resp1.getheader("Content-Type", ""))

                # Read initial ready event
                ready_chunk = resp1.readline().decode("utf-8") + resp1.readline().decode("utf-8")
                self.assertIn("event: ready", ready_chunk)

                # Wait briefly for heartbeat + publish event
                server.stream_hub.publish("case.created", {"id": 42})
                time.sleep(0.25)

                # Second client must hit connection cap (503)
                st2, _, raw2 = _raw_req(port, "GET", "/api/stream")
                self.assertEqual(st2, 503)
                self.assertEqual(_assert_error_shape(self, raw2)["code"], "too_many_connections")

                # Verify streamed content includes case.created and heartbeat
                collected = ready_chunk
                for _ in range(10):
                    line = resp1.readline().decode("utf-8")
                    if not line:
                        break
                    collected += line
                    if "case.created" in collected and "heartbeat" in collected:
                        break
                self.assertIn("event: case.created", collected)
                self.assertIn(": heartbeat", collected)
            finally:
                conn1.close()
                server.shutdown()
                server.server_close()

    def test_csp_hashes_real_dist_index_html(self):
        index_path = ROOT_DIR / "dist" / "index.html"
        if not index_path.is_file():
            self.skipTest("dist/index.html not built")
        csp = compute_csp_header(index_path)
        self.assertIn("script-src 'self' 'sha256-", csp)
        self.assertIn("style-src-elem 'self' 'sha256-", csp)
        self.assertIn("worker-src 'self' blob:", csp)
        self.assertIn("connect-src 'self' https://generativelanguage.googleapis.com", csp)


if __name__ == "__main__":
    unittest.main()
