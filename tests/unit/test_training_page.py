"""Model training status: /api/training and the old /training address are admin-only; the API reads state/training.db
read-only and never exposes host log paths."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402
import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import server  # noqa: E402


def get(path, role, user="trainer"):
    h = server.H.__new__(server.H)
    h.path = path
    h.headers = {}
    h._aud = {"path": path}
    out = {"hdr": {}}
    h._send = lambda code, body, ctype, cache="no-store": out.update(code=code, body=body, ctype=ctype, cache=cache)
    h._deny = lambda p: out.update(code=302)
    h._json = lambda obj, code=200: out.update(code=code, obj=obj)
    h.send_response = lambda code: out.update(code=code)
    h.send_header = lambda k, v: out["hdr"].update({k: v})
    h.end_headers = lambda: None
    with mock.patch.object(server.H, "_user", lambda self: user), mock.patch.object(server.auth, "role_of", lambda u: role), \
            contextlib.redirect_stderr(io.StringIO()):
        h._do_get()
    return out


class TrainingPage(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = mock.patch.object(server, "STATE", self.d)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def _db(self):
        c = sqlite3.connect(os.path.join(self.d, "training.db"))
        c.executescript("""CREATE TABLE runs (id TEXT PRIMARY KEY, model TEXT, job TEXT, base TEXT, state TEXT, started REAL, finished REAL,
            step INTEGER, total INTEGER, sec REAL, eta REAL, loss TEXT, evals TEXT, data TEXT, result TEXT, where_ TEXT, serves TEXT, seen REAL, log TEXT);
            CREATE TABLE plan (id TEXT PRIMARY KEY, ord INTEGER, title TEXT, model TEXT, job TEXT, unit TEXT, est_min INTEGER, note TEXT, added REAL);
            CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);""")
        c.execute("INSERT INTO runs VALUES ('a','m','job','base','running',1,NULL,5,10,2.0,100,'[1.0,0.5]','[0.9]','d','r','pod x','m',1,'/home/secret/x.log')")
        c.execute("INSERT INTO runs VALUES ('b','old','job','base','done',0,1,10,10,NULL,NULL,'[]','[]','d','r','pod y','',1,'')")
        c.execute("INSERT INTO meta VALUES ('updated', '123')")
        c.commit()

    def test_admin_only(self):
        """Admins get the training status; defenders and Users get 403; signed out goes to login. /training now sends
        admins to the dashboard view.
        REQ: AC-11"""
        self._db()
        r = get("/api/training", "admin")
        self.assertEqual(r["code"], 200)
        self.assertTrue(r["obj"]["ok"])
        self.assertEqual(sorted(x["id"] for x in r["obj"]["runs"]), ["a", "b"])
        for role in ("defender", "user"):
            with self.subTest(role=role):
                self.assertEqual(get("/api/training", role)["code"], 403)
                self.assertEqual(get("/training", role)["code"], 403)
        self.assertEqual(get("/api/training", None, user=None)["code"], 302)
        t = get("/training/", "admin")
        self.assertEqual((t["code"], t["hdr"].get("Location")), (302, "/#/training"))

    def test_api_contents(self):
        """Runs come with parsed losses and the snapshot; the host log path is never sent.
        REQ: AC-11"""
        self._db()
        o = get("/api/training", "admin")["obj"]
        a = next(x for x in o["runs"] if x["id"] == "a")
        self.assertEqual((a["loss"], a["evals"], a["state"]), ([1.0, 0.5], [0.9], "running"))
        self.assertNotIn("log", a)
        self.assertNotIn("/home/secret", json.dumps(o))
        self.assertEqual(o["updated"], 123)

    def test_missing_db(self):
        """No status database yet -> ok false with a message, never an error page or another file.
        REQ: AC-11"""
        o = get("/api/training", "admin")["obj"]
        self.assertFalse(o["ok"])
        self.assertEqual(get("/training/../users.json", "admin")["code"], 404)


if __name__ == "__main__":
    unittest.main()
