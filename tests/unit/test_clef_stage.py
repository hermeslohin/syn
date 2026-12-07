"""Decision-model stage of the correlation review (clef.py + corr_llm.clef_pass / event_pass), against a fake
/v1/systemone server on loopback and a stubbed event reviewer - no model server, no real model."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

import clef  # noqa: E402
import corr_llm  # noqa: E402

CALLS = []  # (question, state) in call order


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"status":"ok"}')

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        q = next(iter(body["questions"]))
        CALLS.append((q, body["state"]))
        st = body["state"]
        p = (0.9 if st.count("nas") >= 2 else 0.1) if q == "related" else 0.7 if q == "suspicious" else 0.2  # related: yes when both events name the same host "nas"
        out = json.dumps({"answers": {k: {"type": "noul", "noul": p} for k in body["questions"]}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)


def _ev(t, label):
    return {"type": t, "label": label, "sev": "medium", "t0": 1_700_000_000, "ips": ["10.0.0.5"]}


BASE = {"events": {"a": _ev("alert", "failed ssh logins to nas"), "b": _ev("ids", "ssh brute force on nas"),
                   "c": _ev("vuln", "printer firmware outdated")},
        "related": {"a": [{"id": "b", "score": 5, "why": ["same host"]}, {"id": "c", "score": 2, "why": ["same hour"]}]}}


class ClefStageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        clef.URL_DEFAULT = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        CALLS.clear()
        with corr_llm._db() as c:
            c.execute("DELETE FROM clef"); c.execute("DELETE FROM verdicts"); c.execute("DELETE FROM event_class"); c.execute("DELETE FROM clef_event"); c.execute("DELETE FROM decision_inputs")

    def test_decision_model_decides_every_link(self):
        """Only related questions are asked; the decision model's answer is the verdict for every link, yes and no.
        REQ: LLM-03"""
        n = corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        self.assertEqual(n, 2)
        self.assertEqual([q for q, _ in CALLS], ["related", "related"])  # links only: event decisions come in event_pass
        v = corr_llm.verdicts({corr_llm.pair("a", "b"), corr_llm.pair("a", "c")})
        self.assertTrue(v[corr_llm.pair("a", "b")]["related"])
        self.assertFalse(v[corr_llm.pair("a", "c")]["related"])
        self.assertTrue(all(x["model"] == clef.config()["model"] for x in v.values()))

    def test_event_pass_one_call_with_all_related_events(self):
        """After every link is decided the event reviewer gets ONE call per event with all its related events, LABELS the
        event (the decision model asks no event question) in one paragraph and gives each link only artifacts (no per-link
        reason); it cannot change a link's verdict.
        REQ: LLM-03"""
        corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        calls = []

        def fake(target, anchor, cands, *a, **kw):
            calls.append(([c[0]["label"] for c in cands], kw.get("system")))
            return ([{"id": "anchor", "label": "benign", "confidence": 0.8, "reason": "brute force then login"},
                     {"id": "c1", "label": "link", "confidence": 0.9, "reason": "same ssh target nas", "artifacts": []}], {"prompt": 10, "completion": 5}, 1.0)
        old, oldt = corr_llm._ask_full, corr_llm._target
        corr_llm._ask_full, corr_llm._target = fake, lambda model=None: {"provider": "lmstudio", "model": "reviewer"}
        oldr = corr_llm.reopen_checked
        corr_llm.reopen_checked = lambda *a, **k: None
        try:
            n = corr_llm.event_pass(BASE)
        finally:
            corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = old, oldt, oldr
        self.assertEqual(n, 1)
        self.assertEqual(len(calls), 2)  # the group's anchor, then the other event's own review (LLM-14)
        self.assertEqual(calls[0][0], ["ssh brute force on nas"])  # only the clef-related event is sent
        self.assertTrue(calls[0][1].startswith(corr_llm.with_trust(corr_llm.EVENT_SYSTEM)))
        self.assertNotIn("DECISION MODEL LABEL", calls[0][1])
        v = corr_llm.verdicts({corr_llm.pair("a", "b")})[corr_llm.pair("a", "b")]
        self.assertTrue(v["related"]); self.assertFalse(v["reason"].startswith("same ssh target nas"))  # no link note written
        self.assertIn("up to two short paragraphs", calls[0][1])
        with corr_llm._db() as c:
            self.assertEqual(c.execute("SELECT label, confidence, model FROM event_class WHERE eid='a'").fetchone(), ("benign", 0.8, "reviewer"))
            self.assertEqual(c.execute("SELECT COUNT(*) FROM clef_event").fetchone()[0], 0)
        self.assertEqual([q for q, _ in CALLS], ["related", "related"])  # the decision model only decides links

    def test_event_kind_switched_off_not_reviewed(self):
        """An event whose kind is switched off (Event review > Event kinds) keeps its links (decided as usual) but is never
        sent to the event reviewer: not as the anchor, not as a group member, not in its own review; open ones get a reason.
        REQ: LLM-03"""
        corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        calls = []

        def fake(target, anchor, cands, *a, **kw):
            calls.append((anchor["label"], [c[0]["label"] for c in cands]))
            return ([{"id": "anchor", "label": "benign", "confidence": 0.8, "reason": "r"}], {"prompt": 1, "completion": 1}, 1.0)
        base = {**BASE, "events": {**BASE["events"], "b": {**BASE["events"]["b"], "kind": "ET SCAN"}}}
        old = (corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked, corr_llm.limits)
        L = {**corr_llm.limits(), "event_kinds": {"ids:ET SCAN": "skip"}}
        corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = fake, (lambda model=None: {"provider": "lmstudio", "model": "reviewer"}), (lambda *a, **k: None)
        corr_llm.limits = lambda: L
        try:
            corr_llm.event_pass(base, open_ids=["a", "b"])
        finally:
            corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked, corr_llm.limits = old
        self.assertEqual(calls, [("failed ssh logins to nas", [])])  # a alone: b neither anchor nor candidate nor own review
        self.assertTrue(corr_llm.verdicts({corr_llm.pair("a", "b")})[corr_llm.pair("a", "b")]["related"])  # the link stays
        with corr_llm._db() as c:
            self.assertIsNone(c.execute("SELECT label FROM event_class WHERE eid='b'").fetchone())
            why = c.execute("SELECT why FROM review_pending WHERE eid='b'").fetchone()[0]
        self.assertEqual(why, "kind off (ET SCAN)")

    def test_hung_group_dropped_from_queue(self):
        """A settled group the event reviewer has not reached STALE_S after it was ready (newer groups go first) is dropped
        from the queue with a Not reviewed reason, and stays dropped until the group changes.
        REQ: LLM-03"""
        corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        calls = []

        def fake(target, anchor, cands, *a, **kw):
            calls.append(anchor["label"])
            return ([{"id": "anchor", "label": "benign", "confidence": 0.8, "reason": "r"}], {"prompt": 1, "completion": 1}, 1.0)
        now = time.time()
        with corr_llm._db() as c:
            c.execute("DELETE FROM review_pending")
            c.executemany("INSERT INTO review_pending (eid, settles, links, rereview, n, ts) VALUES (?,?,0,0,2,?)",
                          [(m, 1_700_000_300, now - corr_llm.STALE_S - 60) for m in ("a", "b")])
        old = (corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked)
        corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = fake, (lambda model=None: {"provider": "lmstudio", "model": "reviewer"}), (lambda *a, **k: None)
        try:
            corr_llm.event_pass(BASE, now=now, open_ids=["a", "b"])
            corr_llm.event_pass(BASE, now=now + 60, open_ids=["a", "b"])  # still the same group: stays dropped
        finally:
            corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = old
        self.assertEqual(calls, [])
        with corr_llm._db() as c:
            why = dict(c.execute("SELECT eid, why FROM review_pending"))
        self.assertEqual((why["a"], why["b"]), ("timed out", "timed out"))

    def test_event_kinds_setting(self):
        """event_kinds saves only switched-off kinds, validates keys and modes, and kind_skipped matches type:kind.
        REQ: LLM-03"""
        cfg = {}
        with mock.patch.object(corr_llm, "_raw_config", side_effect=lambda: json.loads(json.dumps(cfg))), \
                mock.patch.object(corr_llm, "_save_config", side_effect=lambda c: (cfg.clear(), cfg.update(c))):
            L = corr_llm.set_limits("admin", event_kinds={"host:net-new": "skip", "finding:port-spike": "skip"})
            self.assertEqual(L["event_kinds"], {"host:net-new": "skip", "finding:port-spike": "skip"})
            L = corr_llm.set_limits("admin", event_kinds={"host:net-new": "review"})
            self.assertEqual(L["event_kinds"], {"finding:port-spike": "skip"})
            for bad in ({"Host:x": "skip"}, {"host:x": "off"}, ["host:x"], {"host:": "skip"}):
                with self.assertRaises(ValueError):
                    corr_llm.set_limits("admin", event_kinds=bad)
            sk = corr_llm.kind_skipped()
        self.assertTrue(sk("f|port-spike|10.0.0.5|x", {"type": "finding"}))
        self.assertFalse(sk("f|new-port|10.0.0.5|x", {"type": "finding"}))
        self.assertTrue(sk("f|port-spike|10.0.0.5|x", {"type": "finding", "kind": "port-spike"}))

    def test_determination_inputs_recorded(self):
        """Each determination records the events passed in: the event reviewer gets the related ones (with link
        probability); determinations made before recording are rebuilt from the link decisions.
        REQ: LLM-03"""
        corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        fake = lambda target, anchor, cands, *a, **kw: ([{"id": "anchor", "label": "benign", "confidence": 0.8, "reason": "r"}], {"prompt": 1, "completion": 1}, 1.0)
        old = (corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked)
        corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = fake, (lambda model=None: {"provider": "lmstudio", "model": "reviewer"}), (lambda *a, **k: None)
        try:
            corr_llm.event_pass(BASE)
        finally:
            corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = old
        D = corr_llm.decision_inputs_view(["a"])["a"]
        self.assertEqual([d["stage"] for d in D], ["review"])
        rev = D[0]
        self.assertEqual([(x["id"], x["sent"]) for x in rev["inputs"]], [("b", True)])
        self.assertEqual(rev["inputs"][0]["p"], 0.9)
        self.assertEqual(rev["label"], "benign")
        with corr_llm._db() as c:  # determinations made before recording started are rebuilt from the link decisions
            c.execute("DELETE FROM decision_inputs")
        R = corr_llm.decision_inputs_view(["a"])["a"]
        self.assertTrue(all(d.get("reconstructed") for d in R))
        self.assertEqual([(d["stage"], d["label"], [x["id"] for x in d["inputs"]]) for d in R], [("review", "benign", ["b"])])

    def test_event_without_related_links_still_labelled(self):
        """An event whose every link the decision model rejected is still labelled by the event reviewer, which is told the
        empty candidate list is deliberate. A failed answer stores nothing and is retried on later passes, at most
        REVIEW_RETRIES times per signature.
        REQ: LLM-03"""
        nr = {"events": {"d": _ev("vuln", "printer firmware outdated"), "e": _ev("ids", "smart TV DNS quirk")},
              "related": {"d": [{"id": "e", "score": 2, "why": ["same hour"]}]}}
        corr_llm.clef_pass(nr, [("d", r) for r in nr["related"]["d"]])
        self.assertFalse(corr_llm.verdicts({corr_llm.pair("d", "e")})[corr_llm.pair("d", "e")]["related"])
        seen = []

        def prose(target, anchor, cands, *a, **kw):
            seen.append((len(cands), kw.get("system") or ""))
            raise ValueError("event reviewer returned unparseable JSON")

        def ok(target, anchor, cands, *a, **kw):
            seen.append((len(cands), kw.get("system") or ""))
            return ([{"id": "anchor", "label": "expected", "confidence": 0.7, "reason": "routine printer notice", "artifacts": []}], {"prompt": 5, "completion": 3}, 1.0)
        old = (corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked)
        corr_llm._target, corr_llm.reopen_checked = (lambda model=None: {"provider": "lmstudio", "model": "reviewer"}), (lambda *a, **k: None)
        row = lambda: corr_llm._db().execute("SELECT label, sig, reason FROM event_class WHERE eid='d'").fetchone()
        corr_llm._REVIEW_FAILS.clear()
        try:
            corr_llm._ask_full = prose
            self.assertEqual(corr_llm.event_pass(nr), 0)
            self.assertIsNone(row())  # nothing stored on failure
            self.assertEqual(seen[0][0], 0); self.assertIn("NO related events", seen[0][1])
            corr_llm._ask_full = ok
            self.assertEqual(corr_llm.event_pass(nr), 1)  # retried on the next pass
            lab, _s, why = row()
            self.assertEqual((lab, why), ("expected", "routine printer notice"))
            self.assertEqual(corr_llm.event_pass(nr), 0)  # done: not asked again
            corr_llm._ask_full = prose  # a signature that keeps failing stops after REVIEW_RETRIES calls
            with corr_llm._db() as c:
                c.execute("DELETE FROM event_class")
            corr_llm._REVIEW_FAILS.clear()
            calls_before = len(seen)
            for _ in range(corr_llm.REVIEW_RETRIES + 2):
                corr_llm.event_pass(nr)
            self.assertEqual(len(seen) - calls_before, corr_llm.REVIEW_RETRIES)
        finally:
            corr_llm._ask_full, corr_llm._target, corr_llm.reopen_checked = old
            corr_llm._REVIEW_FAILS.clear()

    def test_rereview_clears_decision(self):
        """Asking again removes the decision-model answer so the whole chain runs again.
        REQ: LLM-03"""
        corr_llm.clef_pass(BASE, [("a", r) for r in BASE["related"]["a"]])
        corr_llm.override(corr_llm.pair("a", "c"), None, "tester")
        self.assertNotIn(corr_llm.pair("a", "c"), corr_llm.clef_decisions([corr_llm.pair("a", "c")]))

    def test_config_is_loopback_only(self):
        """A non-loopback URL in the settings is ignored (event data never leaves the host).
        REQ: LLM-03"""
        raw = corr_llm._raw_config()
        corr_llm._save_config({**raw, "clef": {"url": "http://evil.example:8091"}})
        try:
            self.assertTrue(clef.config()["url"].startswith("http://127.0.0.1"))
        finally:
            corr_llm._save_config(raw)


class ClefServerSettingsTest(unittest.TestCase):
    def test_validate(self):
        """Server settings accept only listed model files / runtimes and safe numbers; batch must cover a whole input.
        REQ: LLM-03"""
        import clef_server as CS
        old_m, old_s = CS.models, CS.servers
        CS.models = lambda: [{"path": "/m/Cloudflare_clef-Q4_K_S.gguf", "name": "x", "gb": 1, "flash": False}]
        CS.servers = lambda: ["/b/llama.cpp-cuda-2.65.1/llama-server"]
        try:
            ok = CS.validate({"gguf": "/m/Cloudflare_clef-Q4_K_S.gguf", "parallel": 2, "ctx": 16384, "batch": 8192})
            self.assertEqual((ok["parallel"], ok["ctx"]), (2, 16384))
            for bad in ({"gguf": "/etc/passwd"}, {"server": "/bin/sh"}, {"parallel": 99}, {"batch": 512}, {"port": 22}):
                with self.assertRaises(ValueError):
                    CS.validate(bad)
            CS.save({"parallel": 3}, "tester")
            self.assertIn('CLEF_PARALLEL:=3', CS.shell_env())
        finally:
            CS.models, CS.servers = old_m, old_s

    def test_kubernetes_backend(self):
        """The Kubernetes backend (default) is reached on loopback; only known backends are accepted; start/stop/restart
        drive the syn-correlation-flash ModelDeployment through kubectl (stubbed here) and never the host unit.
        REQ: LLM-03"""
        import clef_server as CS
        calls, old = [], CS._kubectl
        CS._kubectl = lambda *a, timeout=30: (calls.append(a), (0, ""))[1]
        try:
            CS.save({"backend": "patapsco"}, "tester")
            self.assertEqual(CS.url(), "http://127.0.0.1:30893")
            with self.assertRaises(ValueError):
                CS.validate({"backend": "cloud"})
            CS.control("stop"); CS.control("start"); CS.control("restart")
            self.assertEqual(calls[0][:3], ("patch", "modeldeployment", "syn-correlation-flash")); self.assertIn('{"spec": {"replicas": 0}}', calls[0])
            self.assertIn('{"spec": {"replicas": 1}}', calls[1])
            self.assertEqual(calls[2][:3], ("delete", "pod", "netmon-ai-syn-correlation-flash-lws-0"))
            old_url = clef.URL_DEFAULT
            clef.URL_DEFAULT = ""
            try:
                self.assertEqual(clef.config()["url"], clef.PATAPSCO_URL)
                CS.save({"backend": "host", "port": 8091}, "tester")
                self.assertEqual(clef.config()["url"], "http://127.0.0.1:8091")
            finally:
                clef.URL_DEFAULT = old_url
        finally:
            CS._kubectl = old
            CS.save({"backend": "patapsco"}, "tester")

    def test_sglang_health_and_model_field(self):
        """SGLang (Kubernetes backend) answers /health with an empty 200 - that counts as healthy - and needs the served
        model name in every /v1/systemone body (it rejects requests without it with HTTP 422).
        REQ: LLM-03"""
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()

            def do_POST(self):
                b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(b)
                if "model" not in b:
                    self.send_response(422); self.end_headers(); return
                out = json.dumps({"answers": {k: {"type": "noul", "noul": 0.9} for k in b["questions"]}}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}"
            self.assertTrue(clef.healthy(url))
            real = clef.config
            with mock.patch.object(clef, "config", lambda: {**real(), "model": "Cloudflare/clef"}):
                ans, _ = clef.ask("{}", {"related": "related?"}, url=url)
            self.assertEqual(ans, {"related": 0.9})
            self.assertEqual(seen[-1]["model"], "Cloudflare/clef")
        finally:
            srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    unittest.main()
