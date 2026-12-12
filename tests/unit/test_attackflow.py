"""Unit tests for attackflow.py and the report builder's Attack Flow wiring (MITRE CTID Attack Flow 2.0 export)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402,F401

import json  # noqa: E402
import re  # noqa: E402
import unittest  # noqa: E402

import attackflow as A  # noqa: E402

SPEC = {"name": "SSH brute force then miner", "description": "Guessed SSH passwords on nas, logged in, ran a miner.", "confidence": "probable",
        "assets": [{"id": "nas", "name": "nas", "ip": "192.0.2.20"}, {"id": "atk", "name": "attacker", "ip": "203.0.113.9"},
                   {"id": "lone", "name": "unused"}],
        "steps": [
            {"id": "a1", "kind": "action", "technique_id": "T1110.001", "description": "4212 failed SSH logins", "start": "2026-12-11T02:10:00Z",
             "end": "2026-12-11T02:50:00Z", "assets": ["nas", "atk"], "next": ["c1"], "confidence": "very-probable"},
            {"id": "c1", "kind": "condition", "description": "attacker holds a valid password", "on_true": ["a2"], "on_false": ["a1"]},
            {"id": "a2", "kind": "action", "technique_id": "T1078", "description": "login as admin", "assets": ["nas"], "next": ["o1"]},
            {"id": "a3", "kind": "action", "technique_id": "T1105", "description": "curl downloads xmrig", "next": ["o1"]},
            {"id": "o1", "kind": "operator", "operator": "AND", "next": ["a4", "nope"]},
            {"id": "a4", "kind": "action", "tactic": "TA0040", "name": "Resource Hijacking", "technique_id": "T1496", "assets": ["nas"]}]}


class CleanTest(unittest.TestCase):
    """clean() turns the model's attack_flow arguments into a safe, consistent flow."""

    def test_good_flow_with_fixes(self):
        """Unknown references and unused assets are dropped with warnings; names and tactics come from the ATT&CK catalog.
        REQ: RPT-01"""
        f, errs, warns = A.clean(SPEC)
        self.assertEqual(errs, [])
        self.assertTrue(any("nope" in w for w in warns))
        self.assertEqual([a["id"] for a in f["assets"]], ["nas", "atk"])
        a1 = f["steps"][0]
        self.assertEqual(a1["tactic_id"], "TA0006")
        self.assertTrue(a1["name"])
        self.assertEqual(a1["start"], "2026-12-11T02:10:00.000Z")
        self.assertEqual(a1["confidence"], 90)
        self.assertEqual(next(s for s in f["steps"] if s["id"] == "o1")["next"], ["a4"])
        self.assertEqual(A.starts(f), ["a3"])  # a1 has an incoming false-edge from c1 (retry loop); a3 has none

    def test_bad_ids_are_reported(self):
        """Unknown ATT&CK ids, bad kinds and empty flows are refused with messages the model can act on.
        REQ: RPT-01"""
        f, errs, _ = A.clean({"steps": [{"id": "x", "kind": "action", "technique_id": "T9999"}, {"id": "y", "kind": "bogus"}]})
        self.assertIsNone(f)
        self.assertTrue(any("T9999" in e for e in errs))
        self.assertTrue(any("kind" in e for e in errs))
        self.assertIsNone(A.clean({"steps": []})[0])
        self.assertIsNone(A.clean("nope")[0])

    def test_unconnected_steps_refused(self):
        """Steps not wired to any other step are refused, so the exported flow is a graph and not a pile of boxes.
        REQ: RPT-01"""
        f, errs, _ = A.clean({"steps": [{"id": "a", "kind": "action", "technique_id": "T1046"},
                                        {"id": "b", "kind": "action", "technique_id": "T1095"}]})
        self.assertIsNone(f)
        self.assertTrue(any("not connected" in e for e in errs))
        self.assertEqual(A.clean({"steps": [{"id": "a", "kind": "action", "technique_id": "T1046"}]})[1], [])

    def test_bad_ip_and_oversize_text(self):
        """A non-IP asset address is dropped; control characters are stripped and text is capped.
        REQ: RPT-01"""
        f, errs, warns = A.clean({"name": "x\x00y" * 200, "assets": [{"id": "h", "name": "h", "ip": "not-an-ip"}],
                                  "steps": [{"id": "a", "kind": "action", "tactic": "discovery", "assets": ["h"], "description": "d" * 5000}]})
        self.assertEqual(errs, [])
        self.assertEqual(f["assets"][0]["ip"], "")
        self.assertNotIn("\x00", f["name"])
        self.assertLessEqual(len(f["steps"][0]["description"]), 1200)
        self.assertEqual(f["steps"][0]["name"], "Discovery")


class StixTest(unittest.TestCase):
    """to_stix() writes an Attack Flow 2.0 bundle that Attack Flow Builder imports."""

    def test_bundle_shape(self):
        """One attack-flow, the extension definition, every step and asset as Attack Flow SDOs with resolvable references.
        REQ: RPT-02"""
        f, _, _ = A.clean(SPEC)
        b = A.to_stix(f, "Report T", "r1")
        self.assertEqual(b["type"], "bundle")
        self.assertTrue(b["id"].startswith("bundle--"))
        objs = {o["id"]: o for o in b["objects"]}
        flows = [o for o in b["objects"] if o["type"] == "attack-flow"]
        self.assertEqual(len(flows), 1)
        self.assertIn(A.EXT_ID, objs)
        self.assertEqual(flows[0]["scope"], "incident")
        ts = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        for o in b["objects"]:
            if o["type"].startswith("attack-"):
                self.assertEqual(o["spec_version"], "2.1")
                self.assertRegex(o["created"], ts)
                self.assertIn(A.EXT_ID, o["extensions"])
            for k, v in o.items():
                if k.endswith("_refs") and k not in ("start_refs",) and o["type"] != "extension-definition":
                    for r in v:
                        self.assertIn(r, objs, f"{o['id']}.{k} -> {r}")
                if k.endswith("_ref") and k != "created_by_ref":
                    self.assertIn(v, objs)
        for r in flows[0]["start_refs"]:
            self.assertIn(r, objs)
        acts = [o for o in b["objects"] if o["type"] == "attack-action"]
        self.assertEqual(len(acts), 4)
        self.assertTrue(all(o.get("name") for o in acts))
        self.assertIn("ipv4-addr", {o["type"] for o in b["objects"]})
        self.assertEqual(json.loads(A.dumps(b)), b)


class DrawTest(unittest.TestCase):
    """svg() and table() draw the flow with every model-written string escaped."""

    def test_escaped(self):
        """Markup in names / descriptions never reaches the page as HTML.
        REQ: RPT-03"""
        spec = {"name": "<script>alert(1)</script>", "assets": [{"id": "h", "name": "<img src=x onerror=1>", "ip": "10.0.0.1"}],
                "steps": [{"id": "a", "kind": "action", "name": "</text><script>x</script>", "description": "\"><svg onload=1>",
                           "assets": ["h"], "next": ["c"]},
                          {"id": "c", "kind": "condition", "description": "<b>owned</b>", "on_true": ["a"]}]}
        f, errs, _ = A.clean(spec)
        self.assertEqual(errs, [])
        out = A.svg(f) + A.table(f)
        self.assertNotIn("<script", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("<svg onload", out)
        self.assertNotIn("<b>owned", out)
        self.assertTrue(out.startswith("<svg"))

    def test_cycle_layout(self):
        """A loop (retry until a condition holds) is laid out without hanging and draws a back edge.
        REQ: RPT-03"""
        f, _, _ = A.clean(SPEC)
        layer, _ = A._layers(f)
        self.assertEqual(set(layer), {s["id"] for s in f["steps"]})
        self.assertIn("af-eb", A.svg(f))


class ReportWiringTest(unittest.TestCase):
    """The report builder offers the tool, keeps the flow, and puts the diagram under its Attack flow heading."""

    def test_tool_and_render(self):
        """attack_flow records a valid flow (and refuses a bad one); the rendered report holds the diagram, the table and
        the builder / download links in the Attack flow section; flow_name is a safe file name.
        REQ: RPT-04"""
        import reportbuilder as R
        self.assertIn("flow", R.SECTIONS)
        used = {}
        R._set = lambda *a, **k: None  # no report row in the test DB
        rec = R._flow_tool("rid1", used)
        self.assertIn("error", rec({"steps": []}))
        self.assertNotIn("flow", used)
        self.assertTrue(rec(SPEC)["ok"])
        md = "## Executive summary\nx\n## Attack flow\n1. brute force\n## Recommendations\n1. y"
        body = R._with_flow(R.md_html(md), used["flow"], "rid1", True, "My <report>")
        i, j, k = body.find("<h2>Attack flow</h2>"), body.find("<svg"), body.find("<h2>Recommendations</h2>")
        self.assertTrue(0 <= i < j < k)
        self.assertIn("/api/report/afb?id=rid1", body)
        self.assertIn("/api/report/flow/rid1/My-report.json?dl=1", body)
        self.assertIn("No attack flow", R._with_flow(R.md_html(md), None, "rid1", True))
        self.assertEqual(R._with_flow("<p>x</p>", None, "rid1", False), "<p>x</p>")
        self.assertEqual(R.flow_name({"title": '../"evil"/..'}), "evil.json")


class IncidentTest(unittest.TestCase):
    """Several queued events become one incident: refs, threads, shared entities, queue, event refs in the flow."""

    @staticmethod
    def _ev(eid, start, ents):
        return {"eid": eid, "start": start, "stop": start + 60, "sev": "high", "label": eid, "ents": ents}

    def test_threads(self):
        """Events sharing an entity, a direct correlation link or a common correlated partner fall in one thread; an
        unrelated event stands alone; refs follow time order.
        REQ: RPT-05"""
        import reportbuilder as R
        focus = [self._ev("c", 300, [("domain", "evil.example")]), self._ev("a", 100, [("device IP", "10.0.0.5"), ("process", "/usr/bin/nc")]),
                 self._ev("b", 200, [("IP", "10.0.0.5")]), self._ev("d", 400, []), self._ev("e", 500, []), self._ev("z", 50, [("domain", "other.example")])]
        links = [{"a": "c", "b": "b", "reason": "same burst"}, {"a": "d", "b": "p1", "reason": "x"}, {"a": "e", "b": "p1", "reason": "y"}]
        inc = R.incident(focus, links)
        self.assertEqual(inc["refs"], {"z": "E1", "a": "E2", "b": "E3", "c": "E4", "d": "E5", "e": "E6"})
        th = [t["events"] for t in inc["threads"]]
        self.assertEqual(th, [["E2", "E3", "E4"], ["E5", "E6"], ["E1"]])
        why = " ".join(w for t in inc["threads"] for x in t["ties"] for w in x["why"])
        self.assertIn("same IP 10.0.0.5", why)
        self.assertIn("correlation: same burst", why)
        self.assertIn("both correlated with p1", why)
        self.assertEqual(inc["shared"], [{"kind": "IP", "value": "10.0.0.5", "events": ["E2", "E3"]}])

    def test_entities_from_doc(self):
        """An event's artifacts and addresses become comparable (kind, value) entities.
        REQ: RPT-05"""
        import reportbuilder as R
        ents = R._entities({"arts": [["process", "/usr/bin/NC", "x"], ["dns", "Evil.Example", "y"], ["weird", "q", ""]],
                            "host_ips": ["192.0.2.2"], "dst_ips": ["1.2.3.4"]})
        self.assertIn(("process", "/usr/bin/nc"), ents)
        self.assertIn(("domain", "evil.example"), ents)
        self.assertIn(("device IP", "192.0.2.2"), ents)
        self.assertIn(("IP", "1.2.3.4"), ents)
        self.assertEqual(len(ents), 4)

    def test_queue(self):
        """The incident queue is per user, refuses unknown events and caps at MAX_QUEUE.
        REQ: RPT-05"""
        import reportbuilder as R
        real = R._event_labels
        R._event_labels = lambda eids: {e: "label " + e for e in eids if e.startswith("ev")}
        try:
            R.queue_edit("u1", "queue_clear")
            R.queue_edit("u2", "queue_clear")
            R.queue_edit("u1", "queue_add", "ev1")
            R.queue_edit("u1", "queue_add", "ev1")
            q = R.queue_edit("u1", "queue_add", "ev2")
            self.assertEqual([x["eid"] for x in q], ["ev1", "ev2"])
            self.assertEqual(R.queue_list("u2"), [])
            with self.assertRaises(ValueError):
                R.queue_edit("u1", "queue_add", "nope")
            with self.assertRaises(ValueError):
                R.queue_edit("u1", "bogus")
            self.assertEqual([x["eid"] for x in R.queue_edit("u1", "queue_remove", "ev1")], ["ev2"])
            for i in range(R.MAX_QUEUE - 1):
                R.queue_edit("u1", "queue_add", f"ev-{i}")
            with self.assertRaises(ValueError):
                R.queue_edit("u1", "queue_add", "ev-last")
            self.assertEqual(R.queue_edit("u1", "queue_clear"), [])
        finally:
            R._event_labels = real

    def test_flow_event_refs_and_incident_map(self):
        """Flow steps cite incident events by ref (unknown refs dropped with a warning; ignored in single-event reports);
        the incident map lands under its heading with every string escaped.
        REQ: RPT-05"""
        import reportbuilder as R
        spec = {"steps": [{"id": "a", "kind": "action", "technique_id": "T1046", "events": ["e1", "E9"], "next": ["b"]},
                          {"id": "b", "kind": "action", "technique_id": "T1095", "events": ["E2"]}]}
        f, errs, warns = A.clean(spec, {"E1", "E2"})
        self.assertEqual(errs, [])
        self.assertEqual(f["steps"][0]["events"], ["E1"])
        self.assertTrue(any("E9" in w for w in warns))
        self.assertEqual(A.clean(spec)[0]["steps"][0]["events"], [])
        self.assertIn("<th>Events</th>", A.table(f))
        b = A.to_stix(f, "t")
        self.assertIn("[Syn events: E1]", [o for o in b["objects"] if o["type"] == "attack-action"][0]["description"])
        focus = [self._ev("<x>", 100, [("IP", "10.0.0.5")]), self._ev("y", 200, [("IP", "10.0.0.5")])]
        data = {"focus": focus, "classes": {}, "incident": R.incident(focus, [])}
        md = "## Executive summary\ns\n## How the events connect\nT1 is ...\n## Recommendations\nr"
        body = R._with_incident(R.md_html(md), data, {})
        i, j, k = body.find("<h2>How the events connect</h2>"), body.find("Thread T1"), body.find("<h2>Recommendations</h2>")
        self.assertTrue(0 <= i < j < k)
        self.assertNotIn("<x>", body)
        self.assertIn("&lt;x&gt;", body)
        self.assertEqual(R._with_incident("<p>q</p>", {"incident": None}, {}), "<p>q</p>")


if __name__ == "__main__":
    unittest.main()
