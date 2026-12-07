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
