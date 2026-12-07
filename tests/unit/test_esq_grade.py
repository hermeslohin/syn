"""Unit tests for the weekly grading of the Elasticsearch planner (admin page /esqgrade): weekly pick, answers, KPIs,
replay items, admin-only routes. (LLM-16)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import esqgrade  # noqa: E402

APP = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "dashboard", "app")


class Grade(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        corr, net = os.path.join(self.d, "corr_llm.db"), os.path.join(self.d, "netmon.db")
        now = time.time()
        with sqlite3.connect(corr) as c:
            c.execute("CREATE TABLE es_queries (id INTEGER PRIMARY KEY, ts REAL, anchor TEXT, candidates TEXT, model TEXT, query TEXT, total INTEGER, seconds REAL, error TEXT, source TEXT, writer TEXT)")
            c.execute("CREATE TABLE event_class (eid TEXT PRIMARY KEY, label TEXT, confidence REAL, reason TEXT, model TEXT, sig TEXT, ts REAL, owner TEXT, covered TEXT, indicators TEXT)")
            c.execute("CREATE TABLE es_planner_runs (id INTEGER PRIMARY KEY, ts REAL, anchor TEXT, provider TEXT, model TEXT)")
            for i in range(30):
                e = f"ids|sig {i}"
                c.execute("INSERT INTO es_queries (ts, anchor, query, total, writer) VALUES (?,?,?,?,?)",
                          (now - 3600, e, json.dumps({"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": f"why {i}"}), 0 if i < 6 else 5, "syn-esquery-12b"))
                c.execute("INSERT INTO event_class (eid, label, confidence, reason, model) VALUES (?,?,?,?,?)",
                          (e, "suspicious" if i % 3 == 0 else "benign", 0.8, "r", "qwen4-35b-a3b"))
            c.execute("INSERT INTO es_queries (ts, anchor, query, total, writer) VALUES (?,?,?,?,?)", (now - 60, "ids|reviewer only", "{}", 1, "qwen4-35b-a3b"))
            c.execute("INSERT INTO event_class (eid, label) VALUES ('ids|reviewer only', 'benign')")
        with sqlite3.connect(net) as c:
            c.execute("CREATE TABLE events (eid TEXT PRIMARY KEY, type TEXT, label TEXT, sev TEXT, t0 REAL)")
        self.p = [mock.patch.object(esqgrade, "DB", os.path.join(self.d, "esq_grade.db")), mock.patch.object(esqgrade, "CORR", corr),
                  mock.patch.object(esqgrade, "NETMON", net)]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()
        shutil.rmtree(self.d)

    def test_week_pick_and_kpis(self):
        """REQ: LLM-16"""
        v = esqgrade.view("2026-W49")
        self.assertEqual(len(v["items"]), esqgrade.WEEKLY)
        self.assertNotIn("ids|reviewer only", [i["eid"] for i in v["items"]])  # only events the planner searched for
        whys = [i["why"] for i in v["items"]]
        self.assertEqual(whys.count("suspicious verdict"), 8)  # risky ones first
        self.assertEqual(esqgrade.make_week("2026-W49"), 0)  # idempotent
        self.assertEqual(oct(os.stat(esqgrade.DB).st_mode & 0o777), "0o600")
        a, b = v["items"][:2]
        esqgrade.save(a["id"], "up", "should check dns", "yes", None, "admin")
        esqgrade.save(b["id"], "down", "", "no", None, "admin")
        w = esqgrade.stats()[-1]
        self.assertEqual((w["graded"], w["right_search_pct"], w["same_call_pct"]), (2, 50.0, 50.0))
        for bad in (("x", None, None), (None, "maybe", None), (None, None, "x")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                esqgrade.save(a["id"], bad[0], "", bad[1], bad[2], "admin")
        with self.assertRaises(KeyError):
            esqgrade.save("nope", "up", "", "yes", None, "admin")
        self.assertEqual(len(esqgrade.save(a["id"], "up", "y" * 5000, None, None, "admin")["missed"]), esqgrade.MAX_MISSED)

    def test_replay_items(self):
        """REQ: LLM-16"""
        n = esqgrade.add_replay([{"eid": "ids|x", "with": {"label": "suspicious"}, "without": {"label": "benign"}}], "2026-W49")
        self.assertEqual(n, 1)
        self.assertEqual(esqgrade.add_replay([{"eid": "ids|x"}], "2026-W49"), 0)
        it = [i for i in esqgrade.view("2026-W49")["items"] if i["kind"] == "replay"][0]
        esqgrade.save(it["id"], None, "", None, "with", "admin")
        w = esqgrade.stats()[-1]
        self.assertEqual((w["replay"], w["with"]), (1, 1))
        self.assertEqual(w["graded"], 0)  # replay answers never count toward the live KPIs

    def test_routes_admin_only(self):
        """REQ: LLM-16"""
        with open(os.path.join(APP, "server.py")) as f:
            src = f.read()
        self.assertIn('"/api/esqgrade")', src)  # in ADMIN_POST
        for route in ('if path == "/api/esqgrade":', 'if path in ("/esqgrade", "/esqgrade/"):', 'if path in ("/esqtesting", "/esqtesting/"):'):
            i = src.index(route)
            self.assertIn("if not admin:", src[i:i + 300])
        with open(os.path.join(APP, "static", "esqgrade.js")) as f:
            js = f.read()
        self.assertNotIn("eval(", js)
        self.assertIn("esc(", js)


if __name__ == "__main__":
    unittest.main()
