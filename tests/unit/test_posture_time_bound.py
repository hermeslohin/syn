"""Posture is time bound: every box lists only what happened inside the selected time range. The software inventory
is queried for the window only (not widened to 24 h) and carries first/last times; the page drops rows whose own
times miss the range and events whose record-time answer says nothing happened in it.
REQ: POS-25"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E702,E402

import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import extras  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NODE_FALLBACK = os.path.expanduser(os.environ.get("NETMON_NODE", "~/.hermes/tools/node-26.7.0-linux-arm64/bin/node"))
NODE = shutil.which("node") or (NODE_FALLBACK if os.path.exists(NODE_FALLBACK) else None)
WIN = {"range": {"@timestamp": {"gte": "2026-12-10T21:00:00Z", "lte": "2026-12-10T22:00:00Z"}}}


class SoftwareWindow(unittest.TestCase):
    def test_software_uses_the_window_and_keeps_times(self):
        """REQ: POS-25"""
        bodies = []

        def q(index, body):
            bodies.append(body)
            if body.get("size") == 0:
                return {"aggregations": {"n": {"value": 0}}}
            if "zeek.software" in json.dumps(body):
                hit = lambda t: {"_source": {"@timestamp": t, "source": {"ip": "10.0.0.5"},  # noqa: E731
                                             "software": {"name": "Chrome", "type": "HTTP::BROWSER", "version": {"major": 52}}}}
                return {"hits": {"hits": [hit("2026-12-10T21:10:00Z"), hit("2026-12-10T21:50:00Z")]}}
            return {"hits": {"hits": []}}

        with mock.patch.object(extras, "_ctx", return_value=(q, lambda n: {"term": {"event.dataset": n}}, lambda a: [])), \
             mock.patch.object(extras, "rng", side_effect=lambda hours=None, minutes=None: dict(WIN, h=hours)), \
             mock.patch.object(extras, "mhr_many", return_value={}):
            out = extras.files_software(1)
        sw_q = [b for b in bodies if "zeek.software" in json.dumps(b)][0]
        self.assertEqual(sw_q["query"]["bool"]["filter"][0]["h"], 1, "software query must use the range, not max(hours, 24)")
        self.assertEqual(out["software"], [{"ip": "10.0.0.5", "name": "Chrome", "type": "HTTP::BROWSER", "version": "52", "unparsed": "",
                                            "first": "2026-12-10T21:10:00Z", "last": "2026-12-10T21:50:00Z"}])


@unittest.skipUnless(NODE, "node not available")
class PageFilters(unittest.TestCase):
    def _run(self, expr):
        with open(os.path.join(REPO, "dashboard", "app", "static", "app.js")) as f:
            src = f.read()
        parts = [re.search(r"^const %s = .*$" % n, src, re.M).group(0) for n in ("rangeMs", "inRangeT", "evIn", "happenedInRange")]
        js = ("const S = {range: {start: '2026-12-10T21:00:00Z', end: '2026-12-10T22:00:00Z'}, snap: {id: 'r1'},"
              " evTimes: {sid: 'r1', pending: 0, times: {a: [1, 2], b: [null, null]}}};\n" + "\n".join(parts) +
              f"\nconsole.log(JSON.stringify({expr}));")
        return json.loads(subprocess.run([NODE, "-e", js], capture_output=True, text=True, check=True).stdout)  # noqa: S603 - node on repo code

    def test_rows_outside_the_range_are_dropped(self):
        """REQ: POS-25"""
        self.assertEqual(self._run("[happenedInRange('2026-12-10T20:00:00Z', '2026-12-10T20:30:00Z'),"
                                   " happenedInRange('2026-12-10T20:00:00Z', '2026-12-10T21:30:00Z'),"
                                   " happenedInRange('2026-12-10T21:30:00Z', '2026-12-10T21:30:00Z'),"
                                   " happenedInRange('2026-12-10T23:00:00Z', ''),"
                                   " happenedInRange(undefined, undefined), happenedInRange(undefined, undefined, true)]"),
                         [False, True, True, False, True, False])

    def test_events_with_no_record_in_the_range_are_dropped(self):
        """REQ: POS-25"""
        self.assertEqual(self._run("[evIn('a'), evIn('b'), evIn('not-asked-yet'), (S.evTimes.pending = 1, evIn('b'))]"),
                         [True, False, True, True])


if __name__ == "__main__":
    unittest.main()
