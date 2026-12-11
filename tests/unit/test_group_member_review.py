"""Group reviews: every event's verdict is about that event - the group label is copied only onto repeats of the anchor,
every other member gets its own review with the group as context; the look-ups-first step is told the group's other
kinds of events; a memo with a failed search is not reused (corr_llm.py)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402
from fixtures import IPS, mac  # noqa: E402

RES = "10.96.0.10"
ANCHOR = "alert|900"


def events():
    E = {ANCHOR: {"type": "alert", "label": f"Admin notice: Kubernetes API {IPS['server']} -> {IPS['laptop']}: 6 refused connections",
                  "sev": "urgent", "t0": 1.0, "t1": 1.0, "arts": [], "ips": [IPS["server"], IPS["laptop"]],
                  "host_ips": [IPS["server"], IPS["laptop"]], "dst_ips": []},
         "alert|901": {"type": "alert", "label": f"Admin notice: Kubernetes API {IPS['camera']} -> {IPS['laptop']}: 4 refused",
                       "sev": "high", "t0": 1.0, "t1": 1.0, "arts": [], "ips": [IPS["camera"]], "host_ips": [IPS["camera"]], "dst_ips": []}}
    for i in (1, 2):
        E[f"f|dns-new-resolver|{mac(i)}|started using resolver {RES}"] = {
            "type": "finding", "label": f"dns-new-resolver: node-{i} - started using resolver {RES}", "sev": "medium",
            "t0": 1.0, "t1": 1.0, "arts": [], "ips": [f"10.0.4.{i}"], "host_ips": [f"10.0.4.{i}"], "dst_ips": []}
    return E


class OwnReview(unittest.TestCase):
    def test_only_repeats_of_the_anchor_share_its_label(self):
        """REQ: LLM-14"""
        E = events()
        E["alert|902"] = dict(E[ANCHOR], label=E[ANCHOR]["label"].replace("6 refused", "6 refused") + " x3")
        got = corr_llm.own_review_members(ANCHOR, list(E), E)
        members = [m for ms in got.values() for m in ms]
        self.assertNotIn("alert|902", members)  # same event again (only a count differs): shares the anchor's label
        self.assertIn("alert|901", members)  # same kind, different event: its own review
        self.assertEqual(sum(1 for m in members if "dns-new-resolver" in m), 2)
        self.assertEqual(len(got), 3)  # 901, and one review per resolver finding (their own devices differ in text)

    def test_plan_hint_names_other_kinds(self):
        """REQ: LLM-14"""
        E = events()
        cands = [(E[m], {"id": m}) for m in E if m != ANCHOR]
        h = corr_llm._group_plan_hint(ANCHOR, E, cands)
        self.assertIn("dns-new-resolver (c2, c3)", h)
        self.assertNotIn("alert", h)
        self.assertEqual(corr_llm._group_plan_hint(ANCHOR, E, cands[:1]), "")


class MemberReview(unittest.TestCase):
    def test_each_member_gets_its_own_verdict(self):
        """REQ: LLM-14"""
        E = events()
        base = {"events": E, "related": {}}
        calls = []

        def ask(target, anchor, cands, notes=None, **kw):
            calls.append((anchor["label"], kw.get("plan_hint"), kw.get("system") or ""))
            lab = "suspicious" if anchor is E[ANCHOR] else "expected"
            return [{"id": "anchor", "label": lab, "confidence": 0.7, "reason": "Why it fired: own-" + anchor["label"][:20] + "\n\nVerdict: y"}], {}, 0
        group = {m: ("g" + str(n), json.dumps({"m": list(E), "t": ""})) for n, m in enumerate(E)}
        with mock.patch.object(corr_llm, "_ask_full", ask), mock.patch.object(corr_llm, "_note_expected"), \
                mock.patch.object(corr_llm, "_note_internet"), mock.patch.object(corr_llm, "_note_dns"):
            self.assertEqual(corr_llm._event_review({"model": "m", "provider": "lmstudio"}, ANCHOR, base,
                                                    [m for m in E if m != ANCHOR], "g", group=group), 1)
        self.assertEqual(len(calls), 4, [c[0] for c in calls])  # the group, then one own review per other event
        self.assertIn("dns-new-resolver", calls[0][1])
        for c in calls[1:]:
            self.assertIn("FOCUS ON THE ANCHOR", c[2])
            self.assertIn("labelled suspicious", c[2])
        with corr_llm._db() as c:
            R = {e: (l, r) for e, l, r in c.execute("SELECT eid, label, reason FROM event_class WHERE eid IN (SELECT value FROM json_each(?))", (json.dumps(list(E)),))}
        self.assertEqual(R[ANCHOR][0], "suspicious")
        for m in E:
            if m != ANCHOR:
                self.assertEqual(R[m][0], "expected", m)
                self.assertIn("own-" + E[m]["label"][:20], R[m][1])  # its own write-up, not the anchor's

    def test_memo_with_failed_search_is_not_reused(self):
        """REQ: LLM-14"""
        corr_llm._memo_save("memo-test", ['<es_result n="1" query="{}" error="broker: bad"></es_result>'], None)
        seen = []

        def fake(target, system, user, max_tokens, purpose="", actor="", queries=False, schemas=None, fmts=None):
            seen.append(user)
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.9, "reason": "r"}], "queries": [], "web": []}), {}, 0
        with mock.patch.object(corr_llm, "_complete", fake), mock.patch.object(corr_llm, "lookup_plan", return_value=True):
            _d, u, _s = corr_llm._ask_full({"provider": "lmstudio", "model": "m"}, {"type": "ids", "label": "x", "t0": None}, [], {},
                                           es_max=2, memo_key="memo-test", base_tokens=50, plan_hint="\nHINT-XYZ")
        self.assertFalse(u.get("memo"))
        self.assertIn("HINT-XYZ", seen[0])


if __name__ == "__main__":
    unittest.main()


class FasterGroups(unittest.TestCase):
    """REQ: LLM-14 - a port sweep is one member review; members reuse the group's look-ups; members run in parallel."""

    def test_sweep_is_one_member(self):
        """REQ: LLM-14"""
        E = {}
        for p in ("VNC", "Telnet", "RDP", "MySQL"):
            E[f"adm|10.0.0.1|10.0.0.2|{p}"] = {"type": "admin", "label": f"{p} a -> 10.0.0.2: 1 refused/unanswered connection(s) to {p}",
                                              "sev": "medium", "t0": 1.0, "arts": [], "ips": ["10.0.0.1", "10.0.0.2"]}
        E["adm|10.0.0.1|10.0.0.2|SSH"] = {"type": "admin", "label": "SSH a -> 10.0.0.2: admin session", "sev": "high", "t0": 1.0, "arts": [], "ips": ["10.0.0.1"]}
        got = corr_llm.own_review_members("adm|10.0.0.1|10.0.0.2|SSH", list(E), E)
        self.assertEqual(len(got), 1)
        self.assertEqual(len(next(iter(got.values()))), 4)

    def test_broker_reuses_group_lookups(self):
        """REQ: LLM-14"""
        calls = []
        corr_llm._es_cache.clear()
        with mock.patch.object(corr_llm, "_broker", side_effect=lambda p, b, t=330: calls.append(b) or {"total": 3, "query": dict(b["query"])}):
            corr_llm._bind_share(corr_llm._new_share())
            try:
                a = corr_llm.broker("/esquery", {"query": {"source": "auth", "match": {"x": 1}, "why": "first"}})
                b = corr_llm.broker("/esquery", {"query": {"source": "auth", "match": {"x": 1}, "why": "second"}})
                corr_llm.broker("/esquery", {"query": {"source": "auth", "match": {"x": 2}, "why": "other"}})
            finally:
                corr_llm._bind_share(None)
            corr_llm.broker("/esquery", {"query": {"source": "auth", "match": {"x": 1}, "why": "related event"}})
            corr_llm._es_cache.clear()
            corr_llm.broker("/esquery", {"query": {"source": "auth", "match": {"x": 1}, "why": "after expiry"}})
        # the repeat inside the group and the same search for a related event were not sent again; after the cache expires it is
        self.assertEqual(len(calls), 3)
        self.assertEqual((a["total"], b["total"], b["query"]["why"]), (3, 3, "second"))

    def test_members_run_in_parallel(self):
        """REQ: LLM-14"""
        import threading
        import time as _t
        E = events()
        base = {"events": E, "related": {}}
        live, peak, lock = [0], [0], threading.Lock()
        orig = corr_llm._event_review_run

        def run(model, eid, *a, **k):
            meta = (a[5] if len(a) > 5 else k.get("meta")) or {}
            if meta.get("kind") == "member":
                with lock:
                    live[0] += 1
                    peak[0] = max(peak[0], live[0])
                _t.sleep(0.2)
                with lock:
                    live[0] -= 1
                return 1
            return orig(model, eid, *a, **k)
        self.assertGreaterEqual(corr_llm.MEMBER_WORKERS, 2)

        def ask(target, anchor, cands, notes=None, **kw):
            return [{"id": "anchor", "label": "benign", "confidence": 0.9, "reason": "Why it fired: x\n\nVerdict: y"}], {}, 0
        group = {m: ("g" + str(n), json.dumps({"m": list(E), "t": ""})) for n, m in enumerate(E)}
        with mock.patch.object(corr_llm, "_event_review_run", side_effect=run), mock.patch.object(corr_llm, "_ask_full", side_effect=ask), \
                mock.patch.object(corr_llm, "_note_expected"), mock.patch.object(corr_llm, "_note_internet"), mock.patch.object(corr_llm, "_note_dns"):
            corr_llm._event_review({"provider": "lmstudio", "model": "m"}, ANCHOR, base, [m for m in E if m != ANCHOR], "g", group=group)
        self.assertGreaterEqual(peak[0], 2)


class HubLinks(unittest.TestCase):
    """REQ: EVW-04 - a link resting on one shared internal device does not join two events into one group."""

    def test_link_joins(self):
        """REQ: EVW-04"""
        J = corr_llm.link_joins
        self.assertFalse(J({"why": ["host minecraft", "within 15 min"], "hosts": 1, "host_only": True}))
        self.assertTrue(J({"why": ["host a", "host b"], "hosts": 2, "host_only": True}))  # the same pair of devices
        self.assertTrue(J({"why": ["same problem: segmentation", "host a"], "hosts": 1, "host_only": True}))
        self.assertTrue(J({"why": ["external IP 1.2.3.4", "host a"], "hosts": 1, "host_only": False}))
        # older snapshots (no host_only field): read from the why list
        self.assertFalse(J({"why": ["host minecraft", "within 15 min"]}))
        self.assertTrue(J({"why": ["domain x.top", "host minecraft"]}))
        self.assertTrue(J({"why": ["host a", "host b", "within 1 h"]}))

    def test_hub_does_not_chain(self):
        """REQ: EVW-04"""
        E = {k: {"type": "finding", "label": k, "t0": 1.0, "t1": 1.0} for k in ("seg", "sweep", "java-in", "dns")}
        L = lambda b, why, h, ho: {"id": b, "score": 4, "why": why, "hosts": h, "host_only": ho}  # noqa: E731
        rel = {"seg": [L("sweep", ["host srv-a", "host minecraft"], 2, True), L("java-in", ["host minecraft", "within 15 min"], 1, True),
                       L("dns", ["host minecraft", "within 15 min"], 1, True)]}
        V = {corr_llm.pair("seg", b): {"related": True} for b in ("sweep", "java-in", "dns")}
        G = corr_llm.groups_of({"events": E, "related": rel}, V, singles=set(E))
        self.assertIn(["seg", "sweep"], [g["members"] for g in G])
        self.assertIn(["java-in"], [g["members"] for g in G])  # its own group (open event), not pulled into the segmentation review


class LightMembers(unittest.TestCase):
    """REQ: LLM-14 - a member whose artifacts the main review's look-ups already cover is decided in one call on that evidence."""

    def test_light_member_rule(self):
        """REQ: LLM-14"""
        E = {"a": {"type": "host", "label": "x", "arts": [("domain", "evil.top")], "host_ips": ["10.0.0.5"]}}
        with mock.patch.object(corr_llm, "_own_values", side_effect=lambda ev: {"evil.top"} if ev else set()):
            self.assertTrue(corr_llm.light_member(["a"], E, {"ev": ['<es_result n="1">dns.question.name evil.top x2</es_result>']}))
            self.assertFalse(corr_llm.light_member(["a"], E, {"ev": ['<es_result n="1">nothing</es_result>']}))
            self.assertFalse(corr_llm.light_member(["a"], E, {"ev": None}))  # no main evidence: full review

    def test_member_gets_main_evidence_and_own_searches(self):
        """REQ: LLM-14"""
        E = events()
        base = {"events": E, "related": {}}
        calls = []

        def ask(target, anchor, cands, notes=None, **kw):
            calls.append((anchor is E[ANCHOR], kw.get("es_max"), kw.get("web_max"), kw.get("given"), kw.get("system") or ""))
            if anchor is E[ANCHOR]:
                corr_llm._share_evidence([f'<es_result n="1">resolver {RES} seen</es_result>'])
            return [{"id": "anchor", "label": "benign", "confidence": 0.9, "reason": "Why it fired: x\n\nVerdict: y"}], {}, 0
        group = {m: ("g" + str(n), json.dumps({"m": list(E), "t": ""})) for n, m in enumerate(E)}
        own = lambda ev: {RES} if "resolver" in str((ev or {}).get("label")) else {"10.9.9.9"}  # noqa: E731
        with mock.patch.object(corr_llm, "_ask_full", side_effect=ask), mock.patch.object(corr_llm, "_own_values", side_effect=own), \
                mock.patch.object(corr_llm, "config", return_value={"es_queries": {"enabled": True, "max": 4}, "web_search": {"enabled": False, "max": 0}}), \
                mock.patch.object(corr_llm, "_note_expected"), mock.patch.object(corr_llm, "_note_internet"), mock.patch.object(corr_llm, "_note_dns"):
            corr_llm._event_review({"provider": "lmstudio", "model": "m"}, ANCHOR, base, [m for m in E if m != ANCHOR], "g", group=group)
        with corr_llm._db() as c:  # other tests review the same events: leave no stored verdicts behind
            c.execute("DELETE FROM event_class WHERE eid IN (SELECT value FROM json_each(?))", (json.dumps(list(E)),))
        main = [c for c in calls if c[0]]
        mem = [c for c in calls if not c[0]]
        self.assertEqual((len(main), main[0][1], main[0][3]), (1, 4, None))
        light = [c for c in mem if c[3]]
        full = [c for c in mem if not c[3]]
        self.assertEqual(len(light), 2)  # the two resolver findings: covered by the main review's search
        for c in light:  # its own Elasticsearch searches still run (Daniel 2026-12-11); no web / host look-ups
            self.assertEqual((c[1], c[2]), (4, 0))
            self.assertIn("EVIDENCE FROM THE GROUP REVIEW", c[4])
        self.assertEqual(len(full), 1)  # alert|901 shows 10.9.9.9, which the main review never looked at
        self.assertEqual(full[0][1], 4)


class SearchSafetyNets(unittest.TestCase):
    """REQ: LLM-14 - a one-sided search with 0 hits is retried reversed; a 10,000+ document search becomes a grouped count."""

    def test_reversed_on_zero(self):
        """REQ: LLM-14"""
        sent = []

        def br(p, b, timeout=60):
            sent.append(b["query"])
            return {"total": 7 if b["query"]["match"].get("destination.ip") == "1.2.3.4" else 0, "query": b["query"]}
        q = {"source": "zeek", "match": {"source.ip": "1.2.3.4", "destination.port": 8081}, "why": "w"}
        with mock.patch.object(corr_llm, "broker", side_effect=br):
            r = corr_llm._es_adjust(q, {"total": 0, "query": q}, {"t0": 1000.0})
        self.assertEqual(sent[0]["match"], {"destination.ip": "1.2.3.4", "source.port": 8081})
        self.assertEqual(r["total"], 7)
        self.assertIn("swapped", r["note"])

    def test_two_sided_not_reversed(self):
        """REQ: LLM-14"""
        q = {"source": "zeek", "match": {"source.ip": "1.2.3.4", "destination.ip": "5.6.7.8"}}
        with mock.patch.object(corr_llm, "broker") as br:
            corr_llm._es_adjust(q, {"total": 0, "query": q}, {"t0": 1000.0})
        br.assert_not_called()

    def test_big_becomes_grouped(self):
        """REQ: LLM-14"""
        sent = []
        q = {"source": "zeek", "match": {"source.ip": "1.2.3.4"}, "size": 10}
        with mock.patch.object(corr_llm, "broker", side_effect=lambda p, b, timeout=60: sent.append(b["query"]) or {"total": 50000, "top": []}):
            r = corr_llm._es_adjust(q, {"total": 100000, "query": q}, {"t0": 10800.0})
        self.assertEqual(sent[0]["group_by"], ["destination.ip", "destination.port"])
        self.assertEqual((sent[0]["start"], sent[0]["end"]), ("1970-01-01T00:00:00Z", "1970-01-01T06:00:00Z"))
        self.assertNotIn("size", sent[0])
        self.assertIn("100,000", r["note"])

    def test_grouped_big_left_alone(self):
        """REQ: LLM-14"""
        q = {"source": "zeek", "match": {}, "group_by": "destination.ip"}
        with mock.patch.object(corr_llm, "broker") as br:
            corr_llm._es_adjust(q, {"total": 100000, "query": q}, {"t0": 1.0})
        br.assert_not_called()


class CrossEventCache(unittest.TestCase):
    """REQ: LLM-14 - the same Elasticsearch search for related events within ES_CACHE_S is answered from memory."""

    def test_window_matters(self):
        """REQ: LLM-14"""
        corr_llm._es_cache.clear()
        calls = []
        with mock.patch.object(corr_llm, "_broker", side_effect=lambda p, b, t=330: calls.append(b) or {"total": 1}):
            q = {"source": "zeek", "match": {"source.ip": "1.2.3.4"}}
            corr_llm.broker("/esquery", {"query": dict(q, why="a"), "anchor": 100.0})
            corr_llm.broker("/esquery", {"query": dict(q, why="b"), "anchor": 100.0})  # same event time: reused
            corr_llm.broker("/esquery", {"query": dict(q, why="c"), "anchor": 9000.0})  # no explicit window, other event time: new
            w = dict(q, start="2026-01-01T00:00:00Z", end="2026-01-01T01:00:00Z")
            corr_llm.broker("/esquery", {"query": w, "anchor": 1.0})
            corr_llm.broker("/esquery", {"query": w, "anchor": 2.0})  # explicit window: event time does not matter
        self.assertEqual(len(calls), 3)
