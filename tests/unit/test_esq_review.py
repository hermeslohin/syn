"""Unit tests for the Elasticsearch planning review (admin page /esqreview): storage, validation of marks and own searches,
admin-only routes. (LLM-12)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import esqreview  # noqa: E402

SERVER = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "dashboard", "app", "server.py")


class Store(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = mock.patch.object(esqreview, "DB", os.path.join(self.d, "esq_review.db"))
        self.p.start()
        plans = [{"source": "gemma26b", "queries": [{"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": "w"}], "results": [{"total": 3}]}]
        with esqreview._db() as c:
            c.execute("INSERT INTO items (id, ord, anchor, label, prompt, plans, hermes) VALUES ('a', 1, 1796256000, 'L', 'PROMPT', ?, 'note')", (json.dumps(plans),))

    def tearDown(self):
        self.p.stop()
        shutil.rmtree(self.d)

    def test_list_and_item(self):
        """REQ: LLM-12"""
        L = esqreview.items()
        self.assertEqual((L["total"], L["done"]), (1, 0))
        self.assertNotIn("prompt", L["items"][0])  # the list stays small; the prompt comes per item
        self.assertEqual(esqreview.item("a")["prompt"], "PROMPT")
        self.assertEqual(oct(os.stat(esqreview.DB).st_mode & 0o777), "0o600")

    def test_save_validates(self):
        """REQ: LLM-12"""
        it = esqreview.save("a", {"gemma26b:0": "up"}, [{"query": {"source": "zeek", "match": {"x": 1}, "why": "mine"}, "total": 5}], "n", "admin")
        self.assertEqual(it["marks"], {"gemma26b:0": "up"})
        self.assertEqual(it["mine"][0]["total"], 5)
        self.assertEqual(esqreview.items()["done"], 1)
        for marks, mine in (({"gemma26b:7": "up"}, []), ({"gemma26b:0": "maybe"}, []), ({}, [{"query": {"source": "zeek"}}]),
                            ({}, [{"query": {"source": "web", "why": "w"}}]), ({}, [{"query": {"source": "zeek", "why": "w"}}] * 11)):
            with self.subTest(marks=marks, n=len(mine)), self.assertRaises(ValueError):
                esqreview.save("a", marks, mine, "", "admin")
        with self.assertRaises(KeyError):
            esqreview.save("nope", {}, [], "", "admin")

    def test_run_uses_broker_at_event_time(self):
        """REQ: LLM-12"""
        import corr_llm
        with mock.patch.object(corr_llm, "broker", return_value={"total": 9, "query": {}}) as b:
            r = esqreview.run("a", {"source": "zeek", "match": {"source_ip": "10.0.0.5"}, "why": "w"})
        self.assertEqual(r["total"], 9)
        path, body = b.call_args[0][:2]
        self.assertEqual((path, body["anchor"]), ("/esquery", 1796256000))
        self.assertEqual(body["query"]["match"], {"source.ip": "10.0.0.5"})  # the same slip fixes as the reviewer


    def test_accept_all(self):
        """REQ: LLM-12"""
        with esqreview._db() as c:
            c.execute("UPDATE items SET suggest=? WHERE id='a'", (json.dumps({"gemma26b:0": "up", "gemma26b:7": "up", "gemma26b:1": "maybe"}),))
        r = esqreview.accept_all("admin")  # only valid suggestions of real searches become marks
        self.assertEqual(r, {"events": 1, "searches": 1})
        self.assertEqual(esqreview.item("a")["marks"], {"gemma26b:0": "up"})
        with esqreview._db() as c:  # the admin's own verdict is never overwritten
            c.execute("UPDATE items SET marks=? WHERE id='a'", (json.dumps({"gemma26b:0": "down"}),))
        self.assertEqual(esqreview.accept_all("admin"), {"events": 0, "searches": 0})
        self.assertEqual(esqreview.item("a")["marks"], {"gemma26b:0": "down"})
        js = open(os.path.join(os.path.dirname(SERVER), "static", "esqreview.js")).read()
        self.assertIn('action: "accept_all"', js)  # the page's top button
        self.assertIn("accept_all", open(SERVER).read())


class Translate(unittest.TestCase):
    def test_translate(self):
        """REQ: LLM-12"""
        import corr_llm
        d = tempfile.mkdtemp()
        with mock.patch.object(esqreview, "DB", os.path.join(d, "e.db")):
            with esqreview._db() as c:
                c.execute("INSERT INTO items (id, ord, anchor, label, prompt, plans, hermes) VALUES ('a', 1, 1, 'L', 'EVENT TEXT', '[]', '')")
            ans = json.dumps({"queries": [{"source": "endpoint", "match": {"host_name": "h"}, "why": "Which process changed it?"}], "web": []})
            with mock.patch.object(corr_llm, "_complete", return_value=(ans, {}, 0.1)) as cm:
                r = esqreview.translate("a", "the process that made this change", "admin")
            self.assertEqual(r["query"]["match"], {"host.name": "h"})
            self.assertIn("EVENT TEXT", cm.call_args[0][2])
            with self.assertRaises(ValueError):
                esqreview.translate("a", "x", "admin")
        shutil.rmtree(d)

    def test_translate_uses_planner_then_reviewer(self):
        """The plain-English request is written by the Elasticsearch planner, else the event reviewer's model; there is no
        separate search writer setting and no Claude app path.
        REQ: LLM-12"""
        import corr_llm
        d = tempfile.mkdtemp()
        with mock.patch.object(esqreview, "DB", os.path.join(d, "e.db")):
            with esqreview._db() as c:
                c.execute("INSERT INTO items (id, ord, anchor, label, prompt, plans, hermes) VALUES ('a', 1, 1, 'L', 'EVENT TEXT', '[]', '')")
            ans = json.dumps({"queries": [{"source": "endpoint", "match": {"host_name": "h"}, "why": "w"}], "web": []})
            planner, reviewer = {"provider": "api:p", "model": "syn-esquery-12b"}, {"provider": "api:r", "model": "qwen"}
            with mock.patch.object(corr_llm, "config", return_value={"correlation": reviewer}), \
                    mock.patch.object(corr_llm, "broker") as br, mock.patch.object(corr_llm, "_complete", return_value=(ans, {}, 0.1)) as cm:
                with mock.patch.object(corr_llm, "es_planner_target", return_value=planner):
                    self.assertEqual(esqreview.translate("a", "the process that made this change")["model"], "syn-esquery-12b")
                self.assertEqual(cm.call_args[0][0], planner)
                with mock.patch.object(corr_llm, "es_planner_target", return_value=None):
                    self.assertEqual(esqreview.translate("a", "the process that made this change")["model"], "qwen")
                self.assertEqual(cm.call_args[0][0], reviewer)
                br.assert_not_called()
        self.assertFalse(hasattr(corr_llm, "set_es_writer"))
        shutil.rmtree(d)


class Ui(unittest.TestCase):
    def test_autosave(self):
        """REQ: LLM-12"""
        js = open(os.path.join(os.path.dirname(SERVER), "static", "esqreview.js")).read()
        for needle in ("schedule();", "schedule(1500)", "NOT saved", 'addEventListener("blur"', "pagehide"):
            self.assertIn(needle, js)  # marks, own searches and notes save as the admin goes; failures are shown


class Routes(unittest.TestCase):
    def test_admin_only(self):
        """REQ: LLM-12"""
        s = open(SERVER).read()
        self.assertIn('"/api/esqreview", ', s)  # ADMIN_POST
        i = s.index('if path == "/api/esqreview":')
        self.assertIn("if not admin:", s[i:i + 200])
        i = s.index('if path in ("/esqreview", "/esqreview/"):')
        self.assertIn("if not admin:", s[i:i + 200])


if __name__ == "__main__":
    unittest.main()
