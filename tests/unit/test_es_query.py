"""Unit tests for the event reviewer's richer Elasticsearch look-ups: es_context.build (any / exclude / range / prefix /
exists, two-level group_by, metrics, histogram), field checks against the index mapping, result shaping, the prompt's
playbook and the Kibana link. (LLM-08, LLM-09, LLM-10)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402
import es_context as E  # noqa: E402
import esk  # noqa: E402

ANCHOR = 1796256000.0  # 2026-12-02 22:40 UTC
FIELDS = {  # a small _field_caps answer
    "@timestamp": {"date": {"aggregatable": True}}, "source.ip": {"ip": {"aggregatable": True}},
    "destination.ip": {"ip": {"aggregatable": True}}, "destination.port": {"long": {"aggregatable": True}},
    "client.bytes": {"long": {"aggregatable": True}}, "event.dataset": {"keyword": {"aggregatable": True}},
    "connection.state": {"keyword": {"aggregatable": True}}, "dns.query.name": {"keyword": {"aggregatable": True}},
    "user.name": {"keyword": {"aggregatable": True}}, "message": {"text": {"aggregatable": False}},
    "message.keyword": {"keyword": {"aggregatable": True}}, "rule.description": {"text": {"aggregatable": False}},
    "destination": {"object": {"aggregatable": False}},
}


def caps():
    return E.Caps(FIELDS)


def bq(body):
    return body["query"]["bool"]


class Filters(unittest.TestCase):
    def test_old_requests_unchanged(self):
        """REQ: LLM-08"""
        _, body, norm = E.build({"source": "zeek", "match": {"source.ip": "10.0.0.5"}, "size": 3, "why": "w"}, ANCHOR, caps())
        self.assertEqual(body["size"], 3)
        self.assertIn({"term": {"source.ip": "10.0.0.5"}}, bq(body)["filter"])
        self.assertNotIn("aggs", body)
        self.assertEqual(norm["match"], {"source.ip": "10.0.0.5"})

    def test_any_exclude_range_prefix_exists(self):
        """REQ: LLM-08"""
        _, body, norm = E.build({"source": "zeek", "any": {"source.ip": "10.0.0.5", "destination.ip": "10.0.0.5"},
                                 "exclude": {"destination.port": [443, 53]}, "range": {"client.bytes": {"gte": 1000000}},
                                 "prefix": {"dns.query.name": "update."}, "exists": ["user.name"], "missing": ["dns.query.name"],
                                 "why": "w"}, ANCHOR, caps())
        b = bq(body)
        self.assertEqual(b["minimum_should_match"], 1)
        self.assertEqual(len(b["should"]), 2)
        self.assertIn({"terms": {"destination.port": [443, 53]}}, b["must_not"])
        self.assertIn({"exists": {"field": "dns.query.name"}}, b["must_not"])
        self.assertIn({"range": {"client.bytes": {"gte": 1000000}}}, b["filter"])
        self.assertIn({"prefix": {"dns.query.name": "update."}}, b["filter"])
        self.assertIn({"exists": {"field": "user.name"}}, b["filter"])

    def test_bounds_refused(self):
        """REQ: LLM-08"""
        bad = [{"any": {f"f{i}": 1 for i in range(7)}}, {"range": {"@timestamp": {"gte": 1}}}, {"range": {"client.bytes": {"eq": 1}}},
               {"prefix": {"dns.query.name": "ab"}}, {"prefix": {"dns.query.name": "a*b"}}, {"exists": ["a", "b", "c", "d", "e"]},
               {"histogram": "2m"}, {"histogram": "5m", "group_by": "source.ip"}, {"metrics": {"median": ["client.bytes"]}},
               {"group_by": ["a", "b", "c"]}, {"text": "*evil"}, {"group_by": "message"}]
        for extra in bad:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                E.build({"source": "zeek", "why": "w", **extra}, ANCHOR, caps())

    def test_histogram_bucket_cap(self):
        """REQ: LLM-08"""
        with self.assertRaises(ValueError):
            E.build({"source": "zeek", "histogram": "1m", "start": "2026-11-26T00:00:00Z", "end": "2026-12-02T00:00:00Z", "why": "w"}, ANCHOR, caps())
        _, body, _ = E.build({"source": "zeek", "histogram": "1h", "start": "2026-11-26T00:00:00Z", "end": "2026-12-02T00:00:00Z", "why": "w"}, ANCHOR, caps())
        self.assertEqual(body["aggs"]["hist"]["date_histogram"]["fixed_interval"], "1h")
        self.assertEqual(body["size"], 0)


class Aggregations(unittest.TestCase):
    def test_two_level_group_with_metrics_and_rare(self):
        """REQ: LLM-08"""
        _, body, norm = E.build({"source": "zeek", "group_by": ["source.ip", "destination.ip"], "order": "rare", "top": 50,
                                 "metrics": {"distinct": ["destination.port"], "sum": ["client.bytes"]}, "why": "w"}, ANCHOR, caps())
        top = body["aggs"]["top"]
        self.assertEqual(top["terms"]["size"], 20)  # capped
        self.assertEqual(top["terms"]["order"], {"_count": "asc"})
        self.assertEqual(top["aggs"]["sub"]["terms"], {"field": "destination.ip", "size": 5})
        self.assertEqual(top["aggs"]["distinct:destination.port"]["cardinality"]["field"], "destination.port")
        self.assertIn("sum:client.bytes", body["aggs"])  # overall too
        self.assertEqual(body["size"], 0)

    def test_metric_field_limit(self):
        """REQ: LLM-08"""
        with self.assertRaises(ValueError):
            E.build({"source": "zeek", "metrics": {"distinct": ["source.ip", "destination.ip", "destination.port", "user.name"],
                                                    "max": ["client.bytes", "destination.port", "@timestamp"]}, "why": "w"}, ANCHOR, caps())

    def test_run_shapes_results(self):
        """REQ: LLM-08"""
        ans = {"hits": {"total": {"value": 40}}, "aggregations": {
            "top": {"buckets": [{"key": "10.0.0.5", "doc_count": 30, "distinct:destination.port": {"value": 900},
                                 "sub": {"buckets": [{"key": "10.0.0.9", "doc_count": 20}]}}]},
            "distinct:destination.port": {"value": 950}}}
        with mock.patch.object(E, "caps_for", return_value=caps()), mock.patch.object(E, "_es", return_value=ans):
            r = E.run({"source": "zeek", "group_by": ["source.ip", "destination.ip"], "metrics": {"distinct": ["destination.port"]}, "why": "w"}, ANCHOR)
        self.assertEqual(r["stats"], {"distinct:destination.port": 950})
        self.assertEqual(r["top"][0], {"value": "10.0.0.5", "count": 30, "distinct:destination.port": 900, "sub": [{"value": "10.0.0.9", "count": 20}]})

    def test_histogram_regularity(self):
        """REQ: LLM-08"""
        counts = [3, 0, 3, 0, 3, 0, 3, 0, 3]
        ans = {"hits": {"total": {"value": 15}}, "aggregations": {"hist": {"buckets": [
            {"key_as_string": f"2026-12-02T22:{i * 5:02d}:00.000Z", "doc_count": c} for i, c in enumerate(counts)]}}}
        with mock.patch.object(E, "caps_for", return_value=caps()), mock.patch.object(E, "_es", return_value=ans):
            h = E.run({"source": "zeek", "histogram": "5m", "why": "w"}, ANCHOR)["histogram"]
        self.assertEqual((h["active"], h["median_gap_s"], h["gap_cv"]), (5, 600, 0.0))
        self.assertEqual(len(h["nonzero"]), 5)
        self.assertEqual(E._regularity([4, 5, 6, 4], 300), {"buckets": 4, "active": 4, "max": 6, "mean_active": 4.8, "continuous": True})


class FieldChecks(unittest.TestCase):
    def test_near_miss_corrected(self):
        """REQ: LLM-09"""
        _, body, norm = E.build({"source": "zeek", "match": {"destination_ip": "8.8.8.8"}, "why": "w"}, ANCHOR, caps())
        self.assertIn({"term": {"destination.ip": "8.8.8.8"}}, bq(body)["filter"])
        self.assertEqual(norm["fixed_fields"], {"destination_ip": "destination.ip"})

    def test_unknown_refused_with_suggestion(self):
        """REQ: LLM-09"""
        with self.assertRaises(ValueError) as cm:
            E.build({"source": "zeek", "match": {"dest.ipaddr": "8.8.8.8"}, "why": "w"}, ANCHOR, caps())
        self.assertIn("unknown field", str(cm.exception))
        with self.assertRaises(ValueError):  # object paths are not fields
            E.build({"source": "zeek", "match": {"destination": "x"}, "why": "w"}, ANCHOR, caps())

    def test_types(self):
        """REQ: LLM-09"""
        with self.assertRaises(ValueError):  # range on a keyword
            E.build({"source": "zeek", "range": {"dns.query.name": {"gte": 3}}, "why": "w"}, ANCHOR, caps())
        with self.assertRaises(ValueError):  # free text cannot be grouped and has no .keyword twin
            E.build({"source": "zeek", "group_by": "rule.description", "why": "w"}, ANCHOR, caps())
        _, body, _ = E.build({"source": "zeek", "range": {"destination.ip": {"gte": "10.0.0.0", "lte": "10.0.0.255"}}, "why": "w"}, ANCHOR, caps())
        self.assertIn({"range": {"destination.ip": {"gte": "10.0.0.0", "lte": "10.0.0.255"}}}, bq(body)["filter"])

    def test_no_mapping_shape_checks_only(self):
        """REQ: LLM-09"""
        _, body, norm = E.build({"source": "zeek", "match": {"whatever.field": 1}, "why": "w"}, ANCHOR, None)
        self.assertIn({"term": {"whatever.field": 1}}, bq(body)["filter"])
        self.assertNotIn("fixed_fields", norm)

    def test_caps_cached(self):
        """REQ: LLM-09"""
        E._CAPS.clear()
        with mock.patch.object(E, "_es", return_value={"fields": FIELDS}) as es:
            self.assertIsNotNone(E.caps_for("zeek"))
            self.assertIsNotNone(E.caps_for("zeek"))
        self.assertEqual(es.call_count, 1)
        E._CAPS.clear()
        with mock.patch.object(E, "_es", side_effect=OSError("down")):
            self.assertIsNone(E.caps_for("zeek"))


class PromptAndLinks(unittest.TestCase):
    def test_prompt_and_schema(self):
        """REQ: LLM-10"""
        p = corr_llm.ES_SYSTEM.format(left=3, sources=corr_llm.ES_SOURCES)
        for word in ("PLAYBOOK", "Beacon", "Exfiltration", "Lateral movement", "Scan", "histogram", "\"any\"", "\"exclude\"", "metrics"):
            self.assertIn(word, p)
        props = corr_llm.QSCHEMA["properties"]["queries"]["items"]["properties"]
        for k in ("any", "exclude", "range", "prefix", "metrics", "histogram", "group_by", "order", "sort"):
            self.assertIn(k, props)
        self.assertEqual(corr_llm.PSCHEMA["properties"]["queries"]["items"]["properties"], props)

    def test_fix_query_new_filters(self):
        """REQ: LLM-09"""
        q = corr_llm._fix_query({"source": "zeek", "any": {"source_ip": "1.2.3.4"}, "exclude": {"destination_port": 53}, "why": "w"})
        self.assertEqual(q["any"], {"source.ip": "1.2.3.4"})
        self.assertEqual(q["exclude"], {"destination.port": 53})

    def test_kibana_link(self):
        """REQ: LLM-08"""
        d = esk.from_norm({"source": "zeek", "es_index": "logs-zeek-so", "match": {"event.dataset": "zeek.conn"},
                           "any": {"source.ip": "10.0.0.5", "destination.ip": "10.0.0.5"}, "exclude": {"destination.port": [443, 53]},
                           "range": {"client.bytes": {"gte": 1000000}}, "prefix": {"dns.query.name": "api."},
                           "group_by": ["source.ip", "destination.ip"]})
        self.assertIn('(source.ip:"10.0.0.5" or destination.ip:"10.0.0.5")', d["kql"])
        self.assertIn("not destination.port:(443 or 53)", d["kql"])
        self.assertIn("client.bytes >= 1000000", d["kql"])
        self.assertIn("dns.query.name:api.*", d["kql"])
        self.assertEqual(d["group_by"], "source.ip, destination.ip")


if __name__ == "__main__":
    unittest.main()
