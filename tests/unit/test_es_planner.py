"""Unit tests for the dedicated Elasticsearch planner (AI pipeline configuration > Models): setting, the look-ups-first
step using it, fallback to the event reviewer, and the plain-English reason shown with each search. (LLM-11)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "dashboard", "app", "static")


class Setting(unittest.TestCase):
    def setUp(self):
        self.cfg = {}
        self.p = [mock.patch.object(corr_llm, "_raw_config", side_effect=lambda: self.cfg),
                  mock.patch.object(corr_llm, "_save_config", side_effect=lambda c: self.cfg.update(c))]
        for x in self.p:
            x.start()

    def tearDown(self):
        for x in self.p:
            x.stop()

    def test_default_none(self):
        """REQ: LLM-11"""
        self.assertEqual(corr_llm.config()["es_planner"]["model"], "")
        self.assertIsNone(corr_llm.es_planner_target())

    def test_set_and_clear(self):
        """REQ: LLM-11"""
        r = corr_llm.set_es_planner("api:abc", "syn-esquery-flash", "admin")
        self.assertEqual((r["provider"], r["model"], r["by"]), ("api:abc", "syn-esquery-flash", "admin"))
        self.assertEqual(corr_llm.es_planner_target(), {"provider": "api:abc", "model": "syn-esquery-flash"})
        corr_llm.set_es_planner("", "ignored", "admin")
        self.assertIsNone(corr_llm.es_planner_target())


class PlanStep(unittest.TestCase):
    def run_review(self, planner, fail=False):
        calls = []

        def complete(target, system, user, *a, **k):
            calls.append((target["model"], system))
            if fail and target["model"] == "planner":
                raise RuntimeError("down")
            if "STEP 1 of 2" in user:
                return json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": "Is the host scanning?"}],
                                   "web": [{"search": "x", "why": "y"}]}), {"prompt": 10, "completion": 5}, 0.1
            return json.dumps({"decisions": [{"id": "anchor", "label": "suspicious", "confidence": 0.8, "artifacts": []}]}), {"prompt": 10, "completion": 5}, 0.1
        ran = []
        with mock.patch.object(corr_llm, "_complete", side_effect=complete), \
                mock.patch.object(corr_llm, "es_planner_target", return_value=planner), \
                mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "broker", side_effect=lambda path, body, timeout=60: ran.append(body["query"]) or {"total": 3, "query": body["query"]}), \
                mock.patch.object(corr_llm, "_web_lookup", return_value="<web_result/>") as web:
            try:
                corr_llm._ask_full({"provider": "lmstudio", "model": "reviewer"}, {"type": "ids", "label": "x", "t0": None}, [], {}, es_max=2,
                                   on_query=lambda *a: None, web_max=1, on_web=None)
            except Exception as e:  # noqa: BLE001 - only the planning step matters here
                self.err = e
        return calls, ran, web

    def test_planner_plans_searches(self):
        """REQ: LLM-11"""
        calls, ran, web = self.run_review({"provider": "p2", "model": "planner"})
        self.assertEqual(calls[0][0], "planner")
        self.assertNotIn("WEB LOOK-UPS", calls[0][1])  # the planner only writes Elasticsearch searches
        self.assertEqual(ran[0]["why"], "Is the host scanning?")
        web.assert_not_called()

    def test_fallback_to_reviewer(self):
        """REQ: LLM-11"""
        calls, ran, _ = self.run_review({"provider": "p2", "model": "planner"}, fail=True)
        self.assertEqual([c[0] for c in calls[:2]], ["planner", "reviewer"])
        self.assertTrue(ran)

    def test_no_planner_reviewer_plans(self):
        """REQ: LLM-11"""
        calls, ran, _ = self.run_review(None)
        self.assertEqual(calls[0][0], "reviewer")


class Findings(unittest.TestCase):
    def test_summary_attached_to_search(self):
        """REQ: LLM-11 - the reviewer summarises what each search found; it rides on the query descriptor."""
        import esk
        def complete(target, system, user, *a, **k):
            if "STEP 1 of 2" in user:
                return json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": "Scanning?"}], "web": []}), {}, 0.1
            if "SEARCHES AND RESULTS" in user:
                return json.dumps({"findings": [{"n": 1, "summary": "3 conns, one-off."}]}), {"prompt": 1, "completion": 1}, 0.1
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.8, "artifacts": []}]}), {}, 0.1
        def logq(norm, res, err):
            if res:
                fd = esk.from_norm(norm, res.get("total"))
                fd["_n"], fd["found"] = res.get("_n"), res.get("_brief") or ""
                logq.found.append(fd)
        logq.found = []
        with mock.patch.object(corr_llm, "_complete", side_effect=complete), \
                mock.patch.object(corr_llm, "es_planner_target", return_value=None), \
                mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "broker", side_effect=lambda p, b, timeout=60: {"total": 3, "query": b["query"]}):
            corr_llm._ask_full({"provider": "lmstudio", "model": "r"}, {"type": "ids", "label": "x", "t0": None}, [], {}, es_max=2, on_query=logq)
        self.assertEqual(logq.found[0]["found"], "3 conns, one-off.")
        self.assertEqual(corr_llm.query_artifacts(logq.found)[0]["meta"].count('"found":"3 conns, one-off."'), 1)


class Ui(unittest.TestCase):
    def test_setting_and_reason_shown(self):
        """REQ: LLM-11"""
        ui = open(os.path.join(STATIC, "aireview.js")).read()
        self.assertIn('"es_planner", "Elasticsearch planner', ui)
        rel = open(os.path.join(STATIC, "related.js")).read()
        self.assertIn('<b>Why:</b> ${esc(a.relation)}', rel)
        self.assertIn('<b>Findings:</b> ${esc(d.found)}', rel)


class Attribution(unittest.TestCase):
    """REQ: LLM-11 - each search records who wrote it (Syn's standard look-ups, the planner, the reviewer) and who wrote its findings."""
    def run_review(self, planner):
        import esk
        def complete(target, system, user, *a, **k):
            if "STEP 1 of 2" in user:
                return json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "why": "Scanning?"}], "web": []}), {}, 0.1
            if "SEARCHES AND RESULTS" in user:
                return json.dumps({"findings": [{"n": i, "summary": f"s{i}"} for i in range(1, 9)]}), {}, 0.1
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.8, "artifacts": []}]}), {}, 0.1
        seen = []
        def logq(norm, res, err, writer=None):
            seen.append(writer)
            if res:
                fd = esk.from_norm(norm, res.get("total"))
                fd["_n"], fd["found"], fd["writer"] = res.get("_n"), "", writer
                logq.found.append(fd)
        logq.found = []
        anchor = {"type": "ids", "label": "x", "t0": 1796400000, "ips": ["10.20.1.5"]}
        with mock.patch.object(corr_llm, "_complete", side_effect=complete), \
                mock.patch.object(corr_llm, "es_planner_target", return_value=planner), \
                mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "_internal", return_value=True), \
                mock.patch.object(corr_llm, "_host_name_for", return_value="box1"), \
                mock.patch.object(corr_llm, "fleet_hosts", return_value={"box1"}), \
                mock.patch.object(corr_llm, "broker", side_effect=lambda p, b, timeout=60: {"total": 3, "query": b["query"]}):
            corr_llm._ask_full({"provider": "lmstudio", "model": "rev"}, anchor, [], {}, es_max=2, on_query=logq)
        return seen, logq.found

    def test_planner_and_standard_writers(self):
        """A planned search records the planner as writer, Syn's standard look-ups record syn, and findings record the reviewer.
        REQ: LLM-11"""
        seen, found = self.run_review({"provider": "p2", "model": "plan-m"})
        self.assertEqual(seen[0], "plan-m")
        self.assertIn("syn", seen)
        self.assertTrue(all(d.get("found_by") == "rev" for d in found))
        art = corr_llm.query_artifacts(found)
        self.assertIn('"writer":"syn"', "".join(a["meta"] for a in art))
        self.assertIn('"found_by":"rev"', art[0]["meta"])

    def test_reviewer_writer_without_planner(self):
        """Without a planner the reviewer is recorded as the search's writer.
        REQ: LLM-11"""
        seen, _ = self.run_review(None)
        self.assertEqual(seen[0], "rev")

    def test_old_logger_without_writer_still_works(self):
        """A query logger that takes no writer argument still gets every search.
        REQ: LLM-11"""
        got = []
        with mock.patch.object(corr_llm, "_complete", side_effect=lambda *a, **k: (json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "1.2.3.4"}, "why": "w"}], "web": []}) if "STEP 1 of 2" in a[2] else json.dumps({"decisions": []}), {}, 0.1)), \
                mock.patch.object(corr_llm, "es_planner_target", return_value=None), \
                mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "broker", side_effect=lambda p, b, timeout=60: {"total": 1, "query": b["query"]}):
            try:
                corr_llm._ask_full({"provider": "lmstudio", "model": "r"}, {"type": "ids", "label": "x", "t0": None}, [], {}, es_max=1, on_query=lambda q, r, e: got.append(q))
            except Exception:  # noqa: BLE001 - empty decisions may end the review; only the logging call matters
                pass
        self.assertTrue(got)

    def test_ui_labels(self):
        """The related-events view labels standard look-ups, the planner and who found the result.
        REQ: LLM-11"""
        rel = open(os.path.join(STATIC, "related.js")).read()
        self.assertIn("Syn standard look-up", rel)
        self.assertIn("planned by ${esc(d.writer)}", rel)
        self.assertIn("· by ${esc(d.found_by)}", rel)


if __name__ == "__main__":
    unittest.main()
