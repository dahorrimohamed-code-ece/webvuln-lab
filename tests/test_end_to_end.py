"""Scan the bundled vulnerable app in-process and confirm each hole is found."""

import threading
import unittest

from targetapp.server import build_server
from webvuln.httpclient import HttpClient
from webvuln.scanner import scan


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = build_server("127.0.0.1", 0)  # port 0 => an free port
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.findings = scan(self.base, client=HttpClient(timeout=5))
        self.names = {f.name for f in self.findings}

    def test_finds_the_core_classes(self):
        for expected in [
            "Reflected XSS",
            "SQL injection (error-based)",
            "Path traversal",
            "Open redirect",
            "Missing security header",
            "Insecure cookie",
            "CORS misconfiguration",
            "Sensitive file exposed",
            "Directory listing enabled",
        ]:
            self.assertIn(expected, self.names, f"did not find {expected}")

    def test_findings_are_deduplicated(self):
        keys = [f.dedupe_key() for f in self.findings]
        self.assertEqual(len(keys), len(set(keys)))

    def test_sorted_by_severity(self):
        from webvuln.findings import SEVERITY_ORDER
        ranks = [SEVERITY_ORDER.index(f.severity) for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))


if __name__ == "__main__":
    unittest.main()
