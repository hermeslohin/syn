"""server.correlation_recent: AI pipeline monitoring never waits on a correlation rebuild."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import server  # noqa: E402


class CorrelationRecentTest(unittest.TestCase):
    def setUp(self):
        self._saved = dict(server._CORR)
        server._CORR.clear()

    def tearDown(self):
        server._CORR.clear()
        server._CORR.update(self._saved)

    def test_stale_map_returned_at_once_and_refreshed_in_background(self):
        """A cached (stale) map, or an earlier run's map, is returned without waiting; one rebuild starts behind it.
        REQ: AIR-02"""
        server._CORR["2026-12-10T2235Z"] = ("old", {"events": {"a": {}}})
        gate, calls = threading.Event(), []

        def slow(sid):
            calls.append(sid)
            gate.wait(5)
            return {"events": {}}
        with mock.patch.object(server, "correlation", slow):
            t = time.time()
            v, used = server.correlation_recent("2026-12-10T2240Z")
            v2, _ = server.correlation_recent("2026-12-10T2240Z")
            self.assertLess(time.time() - t, 1)
            self.assertEqual(used, "2026-12-10T2235Z")
            self.assertEqual(v, {"events": {"a": {}}})
            self.assertIs(v2, v)
            time.sleep(0.2)
            self.assertEqual(calls, ["2026-12-10T2240Z"])  # one background rebuild, not one per request
            gate.set()
            for _ in range(50):
                if server._CORR_BG.acquire(blocking=False):
                    server._CORR_BG.release()
                    break
                time.sleep(0.05)

    def test_builds_when_nothing_cached(self):
        """First request after a restart builds in the foreground.
        REQ: AIR-02"""
        with mock.patch.object(server, "correlation", lambda sid: {"events": {"x": {}}}):
            v, used = server.correlation_recent("2026-12-10T2240Z")
        self.assertEqual(v, {"events": {"x": {}}})
        self.assertEqual(used, "2026-12-10T2240Z")


class QueueCacheTest(unittest.TestCase):
    def test_expired_queue_list_served_at_once(self):
        """enrich._events_cached returns the expired work list immediately and rebuilds it once in the background.
        REQ: AIR-02"""
        import enrich
        gate, calls = threading.Event(), []

        def slow(**kw):
            calls.append(kw)
            gate.wait(5)
            return {"events": ["new"]}
        saved = dict(enrich._QCACHE)
        enrich._QCACHE.clear()
        enrich._QCACHE.update(ev={"events": ["old"]}, ev_t=0)
        try:
            with mock.patch.object(enrich, "_events", slow):
                t = time.time()
                self.assertEqual(enrich._events_cached(), {"events": ["old"]})
                self.assertEqual(enrich._events_cached(), {"events": ["old"]})
                self.assertLess(time.time() - t, 1)
                time.sleep(0.2)
                self.assertEqual(len(calls), 1)
                gate.set()
                for _ in range(50):
                    if enrich._QCACHE.get("ev") == {"events": ["new"]}:
                        break
                    time.sleep(0.05)
                self.assertEqual(enrich._QCACHE.get("ev"), {"events": ["new"]})
        finally:
            gate.set()
            enrich._QCACHE.clear()
            enrich._QCACHE.update(saved)


if __name__ == "__main__":
    unittest.main()
