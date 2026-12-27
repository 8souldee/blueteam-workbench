import base64
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from audit_posture import run_posture_audit  # noqa: E402
from parse_logs import parse_text  # noqa: E402
from triage_file import triage_bytes  # noqa: E402


class BackendSuiteTests(unittest.TestCase):
    def test_parse_custom_logs_extracts_c2_and_pid(self):
        sample = (BACKEND_DIR / "sample_data" / "custom_app_logs.txt").read_text(encoding="utf-8")
        events = parse_text(sample)
        self.assertEqual(len(events), 5)
        alert = next(e for e in events if e["severity"] == "CRITICAL")
        self.assertEqual(alert["pid"], 4812)
        self.assertEqual(alert["dst_ip"], "198.51.100.42")
        self.assertEqual(alert["dst_port"], 4443)
        decoded = base64.b64decode(alert["encoded_payload"]).decode("utf-8")
        self.assertIn("sync-edge.cobalt-relay.example", decoded)

    def test_triage_detects_ransomware_and_secrets(self):
        data = b'vssadmin delete shadows /all /quiet\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n'
        report = triage_bytes("sample.txt", data)
        self.assertGreaterEqual(report["risk_score"], 60)
        self.assertIn(report["verdict"], ("HIGH RISK", "MALICIOUS / CRITICAL"))
        self.assertEqual(len(report["sha256"]), 64)

    def test_triage_detects_pe_masquerading(self):
        report = triage_bytes("invoice.pdf", b"MZ\x90\x00" + b"\x00" * 64)
        self.assertTrue(report["magic_mismatch"])
        self.assertTrue(any(f["id"] == "MAGIC-001" for f in report["findings"]))

    def test_posture_audit_structure(self):
        res = run_posture_audit()
        self.assertIn("checks", res)
        self.assertIn("installed_tools", res)
        self.assertGreaterEqual(len(res["checks"]), 2)

    def test_ai_interaction_parser_and_guardrail(self):
        from server import DEFENSIVE_SYSTEM_PROMPT, extract_interaction_text

        sample_resp = {
            "steps": [
                {"type": "user_input", "content": [{"type": "text", "text": "analyze"}]},
                {"type": "thought", "summary": [{"type": "text", "text": "thinking"}]},
                {"type": "model_output", "content": [{"type": "text", "text": "PID 4812 confirmed."}]},
            ]
        }
        self.assertEqual(extract_interaction_text(sample_resp), "PID 4812 confirmed.")
        self.assertIn("Defensive", DEFENSIVE_SYSTEM_PROMPT)
        self.assertIn("Refuse requests", DEFENSIVE_SYSTEM_PROMPT)

    def test_fim_diff_detects_tampering(self):
        from fim_diff import diff_manifests

        res = diff_manifests(
            {"sshd_config": "aaa", "old.conf": "bbb"},
            {"sshd_config": "ccc", "backdoor.sh": "ddd"},
        )
        self.assertFalse(res["clean"])
        self.assertEqual(res["added"], ["backdoor.sh"])
        self.assertEqual(res["removed"], ["old.conf"])
        self.assertEqual(res["modified"], ["sshd_config"])

    def test_osint_passive_helpers(self):
        import os
        from osint_passive import lookup_hibp_metadata, normalize_domain

        self.assertEqual(normalize_domain("HTTPS://Sub.Example.com:443/login"), "sub.example.com")
        old = os.environ.pop("HIBP_API_KEY", None)
        try:
            meta = lookup_hibp_metadata("security@corp.example")
            self.assertFalse(meta.get("configured", True))
            self.assertIn("metadata", meta.get("note", "").lower())
        finally:
            if old is not None:
                os.environ["HIBP_API_KEY"] = old

    def test_vuln_intel_helpers(self):
        from vuln_intel import check_typosquats, grade_headers, parse_requirements

        alerts = check_typosquats(["requests", "reqeusts", "lodahs"])
        names = [a["package"] for a in alerts]
        self.assertIn("reqeusts", names)
        self.assertIn("lodahs", names)
        self.assertNotIn("requests", names)
        reqs = parse_requirements("# comment\nrequests==2.32.0\nflask>=3.0\n")
        self.assertEqual(len(reqs), 1)
        g = grade_headers({"Access-Control-Allow-Origin": "*"})
        self.assertEqual(g["grade"], "F")

    def test_correlate_iocs_clusters_shared_pivots(self):
        from correlate_iocs import correlate_lines

        clusters = correlate_lines([
            "alert pid=4812 src=10.14.22.105 dst=198.51.100.42",
            "beacon pid=4812 host=FIN-WKS-042 dst=198.51.100.42",
            "info pid=9999 status=ok",
        ])
        pivots = {c["pivot"] for c in clusters}
        self.assertIn("pid:4812", pivots)
        self.assertIn("ip:198.51.100.42", pivots)
        self.assertNotIn("pid:9999", pivots)

    def test_ir_runbook_creates_case_kit(self):
        import tempfile
        from ir_runbook import create_case_kit

        with tempfile.TemporaryDirectory() as tmp:
            res = create_case_kit("INC-TEST-01", Path(tmp))
            case_dir = Path(res["case_dir"])
            self.assertTrue((case_dir / "README.md").exists())
            self.assertTrue((case_dir / "chain_of_custody.json").exists())
            self.assertTrue((case_dir / "regulatory_notice_template.md").exists())
            self.assertTrue((case_dir / "evidence").is_dir())

    def test_case_store_and_specialist_modes(self):
        import tempfile
        from case_store import add_case, list_cases
        from server import SPECIALIST_PROMPTS

        self.assertTrue({"automation", "osint", "reasoning", "rules"}.issubset(SPECIALIST_PROMPTS.keys()))
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite3"
            created = add_case("INC-999", "Test Rat Case", "CRITICAL", ["198.51.100.42"], "note", db_path=db)
            self.assertEqual(created["severity"], "CRITICAL")
            rows = list_cases(db_path=db)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["iocs"], ["198.51.100.42"])


if __name__ == "__main__":
    unittest.main()
