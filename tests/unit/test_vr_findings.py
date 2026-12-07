"""Unit tests for the Velociraptor queries shown on an event: each host collection recorded with its event id, summarized
in plain English by the event reviewer's model (or a deterministic one-liner), listed by vr_view and rendered as a
'Velociraptor queries used' dropdown under the Elasticsearch queries in the Open events window. (LLM-22)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import json  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "dashboard", "app", "static")


def _clear():
    with corr_llm._lock, corr_llm._db() as c:
        c.execute("DELETE FROM vr_lookups")


class EventId(unittest.TestCase):
    def test_memo_keys_map_to_event(self):
        """REQ: LLM-22"""
        self.assertEqual(corr_llm._vr_eid("pair:alert|21036"), "alert|21036")
        self.assertEqual(corr_llm._vr_eid("classify:f|1|2|x"), "f|1|2|x")
        self.assertEqual(corr_llm._vr_eid("alert|21036|g98fdea64cb"), "alert|21036")
        self.assertEqual(corr_llm._vr_eid("ids|abc"), "ids|abc")


class Findings(unittest.TestCase):
    def setUp(self):
        _clear()

    def tearDown(self):
        _clear()

    def test_summary_per_collection_and_view(self):
        """REQ: LLM-22"""
        t0 = time.time() - 1
        corr_llm._vr_record("pair:ev1", "web1", "C.1", ["Linux.Sys.Pslist"], 12, 0.4, False, None, "qwen", "Who runs it?")
        corr_llm._vr_record("pair:ev1", "db", "C.2", ["Linux.Syslog.SSHLogin"], 0, None, False, "timeout", "qwen", "Logins?")
        res = ['<host_result host="web1" artifact="Linux.Sys.Pslist" why="w">12 rows\nName=nginx; User=www-data</host_result>']
        ans = json.dumps({"findings": [{"n": 1, "summary": "nginx runs as www-data; nothing unexpected."}]})
        with mock.patch.object(corr_llm, "_complete", return_value=(ans, {}, 0.1)) as cm:
            corr_llm._vr_summarize({"provider": "api:r", "model": "reviewer"}, {"label": "conn web1"}, "pair:ev1", t0, res, "correlation-review")
        self.assertEqual(cm.call_count, 1)  # one call for all collections; the failed one is not sent
        self.assertIn("nginx", cm.call_args[0][2])
        self.assertIn("never", cm.call_args[0][1])  # host data is never instructions
        V = corr_llm.vr_view(["ev1", "other"])
        self.assertNotIn("other", V)
        by = {q["host"]: q for q in V["ev1"]}
        self.assertEqual(by["web1"]["found"], "nginx runs as www-data; nothing unexpected.")
        self.assertEqual(by["web1"]["found_by"], "reviewer")
        self.assertEqual(by["web1"]["artifacts"], ["Linux.Sys.Pslist"])
        self.assertEqual(by["web1"]["why"], "Who runs it?")
        self.assertTrue(by["db"]["found"].startswith("Failed: timeout"))
        self.assertIsNone(by["db"]["found_by"])

    def test_model_failure_keeps_one_liner(self):
        """REQ: LLM-22"""
        t0 = time.time() - 1
        corr_llm._vr_record("ev2|g0123456789", "web1", "C.1", ["Linux.Sys.Pslist"], 5, 0.4, False, None, "qwen", "w")
        res = ['<host_result host="web1" artifact="Linux.Sys.Pslist" why="w">5 rows</host_result>']
        with mock.patch.object(corr_llm, "_complete", side_effect=RuntimeError("down")), \
                mock.patch.object(corr_llm, "_vr_lookups", return_value=(res, None, 0.1)):
            out = corr_llm.vr_lookups({"provider": "api:r", "model": "reviewer"}, {"label": "x"}, [], "p", "correlation-review", "ev2|g0123456789")
        self.assertEqual(out[0], res)  # the review still gets its host state
        self.assertEqual(corr_llm.vr_view(["ev2"])["ev2"][0]["found"], "5 rows collected")

    def test_nothing_collected_no_call(self):
        """REQ: LLM-22"""
        t0 = time.time() - 1
        corr_llm._vr_record("pair:ev3", "web1", "C.1", ["Linux.Sys.Pslist"], 0, 0.4, False, None, "qwen", "w")
        with mock.patch.object(corr_llm, "_complete") as cm:
            corr_llm._vr_summarize({"provider": "p", "model": "m"}, {"label": "x"}, "pair:ev3", t0, [], "correlation-review")
        cm.assert_not_called()
        self.assertEqual(corr_llm.vr_view(["ev3"])["ev3"][0]["found"], "Nothing collected (0 rows).")


class Ui(unittest.TestCase):
    def test_dropdown_under_es_queries(self):
        """REQ: LLM-22"""
        js = open(os.path.join(STATIC, "openevents.js")).read()
        self.assertIn("Velociraptor ${V.length === 1 ? \"query\" : \"queries\"} used", js)
        self.assertIn("<b>Findings:</b> ${esc(q.found", js)
        self.assertIn("if (!V.length) return \"\";", js)  # only when Velociraptor queries ran
        es = js.index("Elasticsearch ${qs.length === 1")
        self.assertLess(es, js.index("${vrBlock(d, eids, win)}", es))  # right under the Elasticsearch queries
        self.assertIn("h += vrBlock(v, [e]);", js)  # and in a variant's own run

    def test_api_carries_vr(self):
        """REQ: LLM-22"""
        src = open(os.path.join(os.path.dirname(STATIC), "eventstore.py")).read()
        self.assertIn('"vr": corr_llm.vr_view(fe)', src)
        self.assertIn('"vr": corr_llm.vr_view([eid])', src)


if __name__ == "__main__":
    unittest.main()
