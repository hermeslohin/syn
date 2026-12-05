"""Unit tests for the standard "who is on this system?" look-ups run with every review of an event about an internal system. (LLM-13)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402

T0 = 1764763200.0  # 2025-12-03 12:00 UTC


class Lookups(unittest.TestCase):
    def test_host_event(self):
        """REQ: LLM-13"""
        qs = corr_llm.login_lookups({"t0": T0, "label": "server-a.example: /usr/bin/x contacted new destinations", "ips": ["192.0.2.10"]}, resolve=lambda ip: "server-a.example", fleet={"server-a"})
        self.assertEqual([q["source"] for q in qs], ["zeek", "auth", "auth", "endpoint"])
        self.assertEqual(qs[0]["match"]["destination.ip"], "192.0.2.10")
        self.assertEqual(qs[0]["any"]["destination.port"][:3], [22, 23, 3389])
        self.assertEqual(qs[1]["match"], {"host.name": "server-a.example", "event.action": "ssh_login"})
        self.assertEqual(qs[2]["any"]["event.action"], ["logged-on", "logged-off"])
        self.assertIn("user.name", qs[3]["exclude"])
        for q in qs:
            self.assertGreaterEqual(len(q["why"].split()), 8)
            self.assertLessEqual(len(q["group_by"]), 2)

    def test_no_internal_system(self):
        """REQ: LLM-13"""
        self.assertEqual(corr_llm.login_lookups({"t0": T0, "label": "IDS: ET CINS", "ips": ["8.8.8.8", "1.2.3.4"]}, resolve=lambda ip: "", fleet={"server-a"}), [])
        self.assertEqual(corr_llm.login_lookups({"label": "x", "ips": ["10.0.0.5"]}, fleet={"server-a"}), [])

    def test_unknown_host_name_only_network_search(self):
        """REQ: LLM-13 - a system without a known name cannot be matched to a Fleet endpoint: only the admin-connections search"""
        qs = corr_llm.login_lookups({"t0": T0, "label": "Apple Laptop: upload spike", "ips": ["192.0.2.87"]}, resolve=lambda ip: "", fleet={"server-a"})
        self.assertEqual([q["source"] for q in qs], ["zeek"])

    def test_only_fleet_endpoints(self):
        """REQ: LLM-13 - systems without a Fleet endpoint (Elastic Agent) get only the admin-connections search; unknown Fleet list -> same"""
        ev = {"t0": T0, "label": "server-a.example: /usr/bin/x contacted new destinations", "ips": ["192.0.2.10"]}
        self.assertEqual([q["source"] for q in corr_llm.login_lookups(ev, resolve=lambda ip: "server-a.example", fleet={"server-b"})], ["zeek"])
        self.assertEqual(len(corr_llm.login_lookups(ev, resolve=lambda ip: "SERVER-A", fleet={"server-a"})), 4)
        with mock.patch.object(corr_llm, "fleet_hosts", return_value=None):
            self.assertEqual([q["source"] for q in corr_llm.login_lookups(ev, resolve=lambda ip: "server-a.example")], ["zeek"])

    def test_added_to_review_without_using_planner_budget(self):
        """REQ: LLM-13"""
        ran = []

        def brk(path, body=None, timeout=0):
            ran.append(body["query"])
            return {"total": 1, "top": [], "query": body["query"]}

        def complete(target, system, user, *a, **k):
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.5, "indicators": [], "reason": "x"}]}), {"prompt": 1, "completion": 1}, 0.1

        anchor = {"t0": T0, "type": "host", "sev": "low", "label": "server-a.example: new destinations", "ips": ["192.0.2.10"], "arts": []}
        with mock.patch.object(corr_llm, "broker", side_effect=brk), mock.patch.object(corr_llm, "_complete", side_effect=complete), \
                mock.patch.object(corr_llm, "lookup_plan", return_value=False), mock.patch.dict(corr_llm._HOSTNAME_CACHE, {"192.0.2.10": (9e12, "server-a.example")}), \
                mock.patch.object(corr_llm, "fleet_hosts", return_value={"server-a"}):
            corr_llm._ask_full({"provider": "p", "model": "m"}, anchor, [], es_max=1)
        self.assertEqual([q["source"] for q in ran].count("auth"), 2)
        self.assertEqual(len(ran), 4)


if __name__ == "__main__":
    unittest.main()
