#!/usr/bin/env python3
"""Host telemetry: garbled host names (macOS agents report mojibake) are named from Fleet or dropped."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import hosts  # noqa: E402

BAD = "z/\x7f\u00ef\u00bf\u00bdu"


def _agg(rows):
    return {"aggregations": {"h": {"buckets": [
        {"key": k, "doc_count": prev + now, "last": {"value_as_string": last}, "now": {"doc_count": now},
         "a": {"buckets": [{"key": aid}] if aid else []}} for k, aid, now, prev, last in rows]}}}


class TestGarbledTelemetry(unittest.TestCase):
    def run_tel(self, rows, fleet):
        def q(ix, body):
            return {"hits": {"hits": [{"_id": a, "_source": {"local_metadata": {"host": {"hostname": n}}}} for a, n in fleet.items()]}} \
                if ix == ".fleet-agents" else (_agg(rows) if ix == "logs-system.syslog-default" else _agg([]))
        with mock.patch.object(hosts, "q", side_effect=q):
            return hosts.telemetry(15)

    def test_garbled_name_takes_fleet_name_and_merges(self):
        """A garbled host.name is replaced by the Fleet name of the same agent and merged with that host's own row.
        REQ: POS-21"""
        out = self.run_tel([("galaxy-mac", "A1", 5, 10, "2026-11-20T00:00:00Z"), (BAD, "A1", 0, 4251, "2026-11-18T22:23:51Z")],
                           {"A1": "Galaxy-Mac"})
        self.assertEqual(list(out), ["galaxy-mac"])
        self.assertEqual(out["galaxy-mac"]["system.syslog"], {"last": "2026-11-20T00:00:00Z", "count": 5, "prev_window": 4261})

    def test_unresolvable_garbled_name_is_dropped(self):
        """A garbled host.name with no usable Fleet name never becomes a host (no 'stopped sending syslog' for junk).
        REQ: POS-21"""
        out = self.run_tel([(BAD, "A9", 0, 4251, "x"), ("ok-host", None, 1, 1, "y")], {})
        self.assertEqual(list(out), ["ok-host"])
        self.assertTrue(hosts.garbled(BAD))
        self.assertFalse(hosts.garbled("galaxy-mac.local"))


if __name__ == "__main__":
    unittest.main()
