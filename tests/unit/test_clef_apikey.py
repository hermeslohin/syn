"""Decision-model API key (clef.set_config api_key / clear_key): sent as a Bearer header on every request, never
returned by config(), rejected when it could break the header, and scrubbed from error messages."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

import clef  # noqa: E402
import corr_llm  # noqa: E402

SEEN = []  # Authorization header of each request
KEY = "-".join(("fixture", "not", "a", "secret", "WXYZ"))  # built at run time: no secret-looking literal


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        SEEN.append(self.headers.get("Authorization"))
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"status":"ok"}')

    def do_POST(self):
        SEEN.append(self.headers.get("Authorization"))
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        out = json.dumps({"answers": {k: {"type": "noul", "noul": 0.8} for k in body["questions"]}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)


class ClefApiKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        SEEN.clear()
        self._orig = corr_llm._raw_config()
        raw = dict(self._orig)
        raw["clef"] = {"url": self.url, "model": "cloudflare_clef"}
        corr_llm._save_config(raw)

    def tearDown(self):
        corr_llm._save_config(self._orig)

    def test_no_key_no_header(self):
        """REQ: LLM-03"""
        self.assertFalse(clef.config()["key_set"])
        clef.ask("s", {"q": "related?"})
        self.assertTrue(clef.healthy())
        self.assertEqual(SEEN, [None, None])

    def test_key_sent_and_masked(self):
        """REQ: LLM-03"""
        c = clef.set_config("admin", api_key=KEY)
        self.assertTrue(c["key_set"])
        self.assertEqual(c["key_hint"], "…WXYZ")
        self.assertNotIn(KEY, json.dumps(c))
        clef.ask("s", {"q": "related?"})
        self.assertTrue(clef.healthy())
        self.assertEqual(SEEN, ["Bearer " + KEY] * 2)

    def test_empty_keeps_and_clear_removes(self):
        """REQ: LLM-03"""
        clef.set_config("admin", api_key=KEY)
        self.assertTrue(clef.set_config("admin", related_min=0.6, api_key="")["key_set"])
        self.assertFalse(clef.set_config("admin", clear_key=True)["key_set"])

    def test_header_injection_rejected(self):
        """REQ: LLM-03"""
        for bad in ("a b", "abc\r\nX-Evil: 1", "x" * 600, "ключ"):
            with self.assertRaises(ValueError):
                clef.set_config("admin", api_key=bad)
        self.assertFalse(clef.config()["key_set"])

    def test_scrub(self):
        """REQ: LLM-03"""
        clef.set_config("admin", api_key=KEY)
        self.assertNotIn(KEY, clef._scrub(f"error {KEY} here"))


if __name__ == "__main__":
    unittest.main()
