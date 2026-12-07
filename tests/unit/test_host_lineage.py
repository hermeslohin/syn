"""New-listener host findings name the program behind them from Elastic Defend process events (hosts.lineage). (LLM-17)"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import hosts  # noqa: E402

CID = "2dacef692f76e4419aaf5c865e5f9040a9392caee54fdfe89d2657e2b2a45066"
DOCS = {"srv": [{"event": {"action": ["fork"]}, "process": {"command_line": f"runc --root /var/run/docker/runtime-runc/moby --log /run/containerd/io.containerd.runtime.v2.task/moby/{CID}/log.json create"}},
                {"event": {"action": ["exec"]}, "process": {"command_line": "python /app/app.py --no-browser", "working_directory": "/app", "parent": {"entity_id": "p1"}}}],
        "host": [{"event": {"action": ["exec"]}, "process": {"command_line": "/usr/sbin/sshd -D", "working_directory": "/", "parent": {"entity_id": "init"}}}],
        "init": [{"event": {"action": ["exec"]}, "process": {"command_line": "/sbin/init"}}]}


def fake_q(index, body):
    return {"hits": {"hits": [{"_source": d} for d in DOCS.get(body["query"]["term"]["process.entity_id"], [])]}}


class Lineage(unittest.TestCase):
    def setUp(self):
        hosts._LINEAGE.clear()

    def test_container_process_named(self):
        """REQ: LLM-17"""
        with mock.patch.object(hosts, "q", fake_q):
            self.assertEqual(hosts.lineage("srv"), "python /app/app.py --no-browser (cwd /app) in container 2dacef692f76")
            self.assertEqual(hosts.lineage(None), "")
            self.assertEqual(hosts.lineage("unknown"), "")

    def test_host_process_and_finding_text(self):
        """REQ: LLM-17"""
        with mock.patch.object(hosts, "q", fake_q):
            self.assertEqual(hosts.lineage("host"), "/usr/sbin/sshd -D (cwd /)")
            net = {"hosts": {"box": {"/usr/sbin/sshd": {"events": 1, "dst": [], "dns": [], "ports": [], "flows": {}, "user": "root",
                                                        "inbound": {"k": {"src": "10.0.0.5", "port": 2222, "n": 1, "last": "", "ent": "host"}}}}}}
            base = {"_meta": {"x": 1}, "box": {"listen": {"sshd:22": 1}}}
            with mock.patch.object(hosts, "seasoned", return_value=True):
                F = hosts.net_findings(net, base)
        t = [f[2] for f in F if f[0].startswith("hnet-newlisten")]
        self.assertEqual(len(t), 1, F)
        self.assertIn("started as /usr/sbin/sshd -D (cwd /)", t[0])


class TraceLookups(unittest.TestCase):
    def test_program_event_gets_trace_searches(self):
        """REQ: LLM-17"""
        import corr_llm
        ev = {"t0": 1_800_000_000, "type": "host", "label": "web1.example.lan: /usr/local/bin/python3.15 accepted connections on port 8649 for the first time (from 172.17.0.1)"}
        q = corr_llm.trace_lookups(ev, fleet={"web1"})
        self.assertEqual(len(q), 2)
        self.assertEqual(q[0]["match"]["process.executable"], "/usr/local/bin/python3.15")
        self.assertIn("process.parent.command_line", q[0]["group_by"])
        self.assertEqual(q[1]["match"]["event.dataset"], "endpoint.events.network")
        self.assertEqual(corr_llm.trace_lookups(ev, fleet={"other"}), [])  # no endpoint logs for that system
        self.assertEqual(corr_llm.trace_lookups({"t0": 1, "label": "ET SCAN something"}, fleet={"web1"}), [])
        self.assertIn("PURPOSE", corr_llm.PLAN_SYSTEM)


if __name__ == "__main__":
    unittest.main()
