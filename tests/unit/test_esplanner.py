"""Unit tests for dashboard/app/esplanner.py: Elasticsearch planner monitoring (searches, tokens, use in verdicts)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import json  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

import aiusage  # noqa: E402
import corr_llm  # noqa: E402
import esplanner  # noqa: E402


def res(n, body, err=None):
    return f'<es_result n="{n}" query="{{}}"' + (f' error="{err}"' if err else "") + ">" + json.dumps(body) + "</es_result>"


class EsPlanner(unittest.TestCase):
    def setUp(self):
        corr_llm._db().close()
        aiusage.flush()
        with esplanner._db() as c:
            c.execute("DELETE FROM es_planner_runs")
            c.execute("DELETE FROM es_queries")
            c.execute("DELETE FROM ai_usage")

    def test_use_check(self):
        """A value only the results had -> quoted; talk about searches -> mentions; values already in the prompt do not count.
        REQ: LLM-15"""
        prompt = "ANCHOR: host 10.0.0.20 connected to 185.199.109.153"
        R = [res(1, {"total": 42, "top": [{"value": "updates.k0sproject.io", "count": 40}]}), res(2, {"total": 0}), res(3, {}, err="bad field")]
        u = esplanner.use_check(prompt, R, [{"label": "expected", "reason": "Zeek SSL shows SNI updates.k0sproject.io."}])
        self.assertEqual((u["searches"], u["hits"], u["failed"], u["quoted"], u["mentions"]), (3, 1, 1, 1, 0))
        u = esplanner.use_check(prompt, R, [{"label": "benign", "reason": "The searches returned no results for 185.199.109.153."}])
        self.assertEqual((u["quoted"], u["mentions"]), (0, 1))
        u = esplanner.use_check(prompt, R, [{"label": "benign", "reason": "Host 10.0.0.20 is a known server."}])
        self.assertEqual((u["quoted"], u["mentions"]), (0, 0))
        u = esplanner.use_check(prompt, R, [{"label": "benign", "reason": "42 connections, all to the CDN."}])
        self.assertEqual(u["quoted"], 1)  # a count of 10+ from the results

    def test_view_counts(self):
        """Planner searches = writer neither syn nor the reviewer; tokens from ai_usage; used share from the run rows.
        REQ: LLM-15"""
        now = time.time()
        with esplanner._db() as c:
            rows = [("planner-m", "rev-m", 5, None), ("planner-m", "rev-m", 0, None), ("planner-m", "rev-m", None, "boom"),
                    ("syn", "rev-m", 3, None), ("rev-m", "rev-m", 1, None)]
            c.executemany("INSERT INTO es_queries (ts, anchor, model, query, total, error, writer) VALUES (?,?,?,?,?,?,?)",
                          [(now - 60, "a", m, json.dumps({"source": "zeek"}), t, e, w) for w, m, t, e in rows])
        aiusage.record("event-review", "api:p", "planner-m", 1000, 100)
        aiusage.flush()
        r1 = esplanner.record_plan("a", "api:p", "planner-m", True, 3, {"prompt": 1000, "completion": 100}, 2.0)
        esplanner.record_plan("b", "api:p", "planner-m", False, 0, None, 1.0, "timeout")
        esplanner.mark_use(r1, "x", [res(1, {"total": 5, "top": [{"value": "evil.example.com"}]})], [{"label": "suspicious", "reason": "it hit evil.example.com"}])
        v = esplanner.view(1, 0, {"provider": "api:p", "model": "planner-m"})
        h = v["kpi"]["hour"]
        self.assertEqual((h["queries"], h["hits"], h["empty"], h["errors"]), (3, 1, 1, 1))
        self.assertEqual((h["prompt"], h["completion"]), (1000, 100))
        self.assertEqual((h["plans"], h["plan_fail"], h["quoted"], h["used_pct"]), (2, 1, 1, 100.0))
        b = v["buckets"][-1]
        self.assertEqual((b["queries"], b["std"], b["reviewer"], b["searched"]), (3, 1, 1, 1))
        self.assertEqual(v["labels"], {"suspicious": {"reviews": 1, "used": 1}})

    def test_review_records_plan_and_use(self):
        """A real look-ups-first review records the planner call and marks the verdict's use of its results; a failed planner call is recorded too.
        REQ: LLM-15"""
        from unittest import mock

        def run(fail):
            def complete(target, system, user, *a, **k):
                if fail and target["model"] == "planner":
                    raise RuntimeError("down")
                if "STEP 1 of 2" in user:
                    return json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": "scan?"}]}), {"prompt": 10, "completion": 5}, 0.1
                return json.dumps({"decisions": [{"id": "anchor", "label": "suspicious", "confidence": 0.8, "artifacts": [],
                                                  "reason": "Zeek conn logs show 10.0.0.5 reached rare.example.net."}]}), {"prompt": 10, "completion": 5}, 0.1
            with mock.patch.object(corr_llm, "_complete", side_effect=complete), \
                    mock.patch.object(corr_llm, "es_planner_target", return_value={"provider": "p2", "model": "planner"}), \
                    mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                    mock.patch.object(corr_llm, "login_lookups", return_value=[]), \
                    mock.patch.object(corr_llm, "_memo_load", return_value=None), mock.patch.object(corr_llm, "_memo_save"), \
                    mock.patch.object(corr_llm, "broker", side_effect=lambda path, body, timeout=60: {"total": 3, "query": body["query"], "top": [{"value": "rare.example.net", "count": 3}]}):
                corr_llm._ask_full({"provider": "lm", "model": "reviewer"}, {"type": "ids", "label": "host 10.0.0.5", "t0": None}, [], {}, es_max=2,
                                   on_query=lambda *a: None, memo_key="ev1")
        run(False)
        run(True)
        with esplanner._db() as c:
            rows = c.execute("SELECT anchor, model, ok, planned, decided, searches, hits, quoted, label, error FROM es_planner_runs ORDER BY id").fetchall()
        self.assertEqual(rows[0], ("ev1", "planner", 1, 1, 1, 1, 1, 1, "suspicious", None))
        self.assertEqual(rows[1][:3], ("ev1", "planner", 0))
        self.assertIn("down", rows[1][9])

    def test_never_raises(self):
        """Monitoring never breaks a review. REQ: LLM-15"""
        esplanner.mark_use(None, "", [], [])
        esplanner.mark_use(123456, None, ["<es_result garbage"], None)


if __name__ == "__main__":
    unittest.main()
