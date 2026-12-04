"""Syn's distilled models: syn-correlation-flash as the decision model (OpenAI-compatible chat, one A/B token, p(yes)
from the logprobs) and the event reviewer's no-note rule."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import math  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402
from unittest import mock  # noqa: E402

import clef  # noqa: E402
import corr_llm  # noqa: E402

SEEN = []  # (path, body) of each request
REPLY = {}  # what the fake server answers


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append((self.path, body))
        out = json.dumps(REPLY["d"]).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)


def _lp(a, b, extra=()):
    top = [{"token": "A", "logprob": a}, {"token": "B", "logprob": b}, *extra]
    return {"choices": [{"logprobs": {"content": [{"token": "B", "top_logprobs": top}]}}], "usage": {"prompt_tokens": 900, "completion_tokens": 1}}


class SynCorrelationFlash(unittest.TestCase):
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
        self.cfg = mock.patch.object(clef, "config", lambda: {"url": self.url, "model": "syn-correlation-flash", "enabled": True})
        self.cfg.start()

    def tearDown(self):
        self.cfg.stop()

    def test_probability_from_ab_logprobs(self):
        """p(yes) = softmax of the B vs A logprobs, one chat call per question with the trained prompt, 1 token, temperature 0.
        REQ: LLM-06"""
        REPLY["d"] = _lp(math.log(0.2), math.log(0.6), [{"token": " B", "logprob": math.log(0.1)}])
        p, ms = clef.ask('{"EVENT A": {}}', {"related": clef.Q_RELATED})
        self.assertAlmostEqual(p["related"], 0.75, places=6)
        path, body = SEEN[-1]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual((body["model"], body["max_tokens"], body["temperature"], body["logprobs"]), ("syn-correlation-flash", 1, 0, True))
        self.assertEqual(body["messages"][0]["content"], clef.SO_SYSTEM)
        self.assertIn("Question:\n" + clef.Q_RELATED, body["messages"][1]["content"])
        self.assertTrue(body["messages"][1]["content"].endswith("Return only the letter code of the best option."))
        self.assertGreaterEqual(ms, 0)

    def test_missing_answer_token_and_bad_reply(self):
        """A missing option counts as very unlikely; a reply without logprobs raises instead of storing a verdict.
        REQ: LLM-06"""
        REPLY["d"] = _lp(-0.01, -60.0)
        p, _ = clef.ask("{}", {"related": "q"})
        self.assertLess(p["related"], 1e-6)
        REPLY["d"] = {"choices": [{"message": {"content": "B"}}]}
        with self.assertRaises(RuntimeError):
            clef.ask("{}", {"related": "q"})

    def test_default_server_is_loopback_flash(self):
        """With nothing configured the decision model is syn-correlation-flash on a loopback port; non-loopback URLs never
        reach it.
        REQ: LLM-06"""
        self.assertTrue(clef.PATAPSCO_URL.startswith("http://127.0.0.1:"))
        self.assertEqual(clef.PATAPSCO_MODEL, "syn-correlation-flash")
        self.assertEqual(clef._loopback("http://10.1.2.3:30893", ""), clef.PATAPSCO_URL)
        self.assertTrue(clef._is_flash("syn-correlation-flash") and not clef._is_flash("Cloudflare/clef"))


class NoNoteRule(unittest.TestCase):
    def test_unexplained_attack_activity_is_suspicious(self):
        """The event reviewer prompt calls unexplained attack-like activity suspicious and never lets a missing note make
        it benign; benign / expected best guesses are kept for harmless oddities only.
        REQ: LLM-07"""
        s = " ".join(corr_llm.EVENT_SYSTEM.split())
        self.assertIn("A missing note never makes such activity benign", s)
        for w in ("scanning or probing", "password guessing", "exploit attempts", "web shells", "exfiltration"):
            self.assertIn(w, s)
        self.assertIn("only for odd-but-harmless activity", s)
        self.assertNotIn("not merely because support is missing", s)


if __name__ == "__main__":
    unittest.main()
