"""Unit tests for the dashboard's in-memory document cache (server.load_json)."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402

import fixtures  # noqa: E402
import server  # noqa: E402


class CacheBound(unittest.TestCase):
    def setUp(self):
        _env.fresh_db()
        server._cache.clear()

    def test_cache_is_lru_bounded(self):
        """Inserting more than _CACHE_MAX entries evicts the least recently used; a read refreshes an entry.
        REQ: OPS-05"""
        n = server._CACHE_MAX
        for i in range(n):
            server._cache_put(f"p{i}", 1, i)
        self.assertIsNotNone(server._cache_get("p0"))  # p0 is now most recent
        for i in range(n, n + 5):
            server._cache_put(f"p{i}", 1, i)
        self.assertEqual(len(server._cache), n)
        self.assertIsNotNone(server._cache_get("p0"))
        self.assertIsNone(server._cache_get("p1"))

    def test_snapshot_loads_stay_bounded(self):
        """Loading many snapshot docs through load_json never keeps more than _CACHE_MAX parsed docs.
        REQ: OPS-05, DASH-02"""
        for i in range(server._CACHE_MAX + 8):
            sid = "2026-01-%02dT%02d00Z" % (1 + i // 24, i % 24)
            fixtures.seed_snapshot(sid)
            self.assertIsNotNone(server.load_json(os.path.join(server.DATA, sid + ".json")))
        self.assertLessEqual(len(server._cache), server._CACHE_MAX)


class AcksBodyCache(unittest.TestCase):
    """GET /api/acks is served from one serialized + gzipped copy that is rebuilt whenever a check-off changes."""
    def setUp(self):
        _env.fresh_db()
        server._ACKS_BODY.update(sig=None, raw=None, gz=None)

    def test_acks_body_follows_every_change(self):
        """Adding, re-noting and removing a check-off each change the served body; an unchanged store reuses the bytes.
        REQ: OPS-07"""
        import gzip
        import json
        import store
        a1, _ = server.acks_body()
        self.assertIs(server.acks_body()[0], a1)  # nothing changed: same cached object
        store.ack_set("finding", "k1", True, "first")
        a2, g2 = server.acks_body()
        self.assertEqual(json.loads(a2)["finding"]["k1"]["note"], "first")
        self.assertEqual(gzip.decompress(g2), a2)
        store.ack_set("finding", "k1", True, "second note")  # same key, same second: the note length changes the signature
        self.assertEqual(json.loads(server.acks_body()[0])["finding"]["k1"]["note"], "second note")
        store.ack_set("finding", "k1", False)
        self.assertNotIn("k1", json.loads(server.acks_body()[0]).get("finding", {}))
        self.assertEqual(json.loads(server.acks_body()[0]), store.acks_load())


class OpenCountCache(unittest.TestCase):
    def test_post_drops_cached_open_count(self):
        """The menu's open-events count is cached briefly; any state-changing POST drops it at once.
        REQ: OPS-07"""
        server._OPEN_COUNT.update(val={"total": 7}, at=10**12, gen=3)

        class _H:  # just enough of the request handler for do_POST's bookkeeping
            path = "/api/acks"
            headers = {}
            def _do_post(self):
                pass
            def _audit(self, *a, **k):
                pass
        server.H.do_POST(_H())
        self.assertIsNone(server._OPEN_COUNT["val"])
        self.assertGreater(server._OPEN_COUNT["gen"], 3)


if __name__ == "__main__":
    unittest.main()
