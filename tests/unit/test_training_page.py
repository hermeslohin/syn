"""/training: the model-training status page is admin-only."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402
import contextlib  # noqa: E402
import io  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import server  # noqa: E402


def get(path, role, user="trainer"):
    h = server.H.__new__(server.H)
    h.path = path
    h.headers = {}
    h._aud = {"path": path}
    out = {}
    h._send = lambda code, body, ctype, cache="no-store": out.update(code=code, body=body, ctype=ctype, cache=cache)
    h._deny = lambda p: out.update(code=302)
    h._json = lambda obj, code=200: out.update(code=code, obj=obj)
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

    def test_admin_only(self):
        """Admins get the status page (no-store HTML); defenders and Users get 403; signed out goes to login.
        REQ: AC-11"""
        with open(os.path.join(self.d, "training_status.html"), "w") as f:
            f.write("<p>training</p>")
        r = get("/training", "admin")
        self.assertEqual((r["code"], r["body"], r["cache"]), (200, b"<p>training</p>", "no-store"))
        self.assertIn("text/html", r["ctype"])
        self.assertEqual(get("/training/", "admin")["code"], 200)  # phones / autocomplete add a trailing slash
        for role in ("defender", "user"):
            with self.subTest(role=role):
                self.assertEqual(get("/training", role)["code"], 403)
        self.assertEqual(get("/training", None, user=None)["code"], 302)

    def test_missing_file_is_404(self):
        """No status file yet -> 404, never another file.
        REQ: AC-11"""
        self.assertEqual(get("/training", "admin")["code"], 404)
        self.assertEqual(get("/training/../users.json", "admin")["code"], 404)
