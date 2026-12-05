"""Unit tests for the host-only verdict guard: an expected / benign verdict scoped to nothing but a device or an internal IP
would whitelist every event on that host, so it is refused, and one saved before the guard no longer matches other events."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402

import kb  # noqa: E402
from fixtures import mac  # noqa: E402

M1, M2 = mac(51), mac(52)  # generated at run time: no literal MAC in the repo


class HostOnlyVerdict(unittest.TestCase):
    def setUp(self):
        with kb._db() as c:
            c.execute("DELETE FROM event_notes")

    def test_host_only_detection(self):
        """Device and internal-IP keys alone are host-only; adding a finding kind, external IP, domain, process or port is not.
        REQ: STO-20
        """
        for sc in (["ip:10.20.30.2"], ["dev:mac"], ["dev:" + M2, "ip:10.20.30.5"], ["ip:10.0.0.0/8"]):
            self.assertTrue(kb.host_only(sc), sc)
        for sc in ([], ["ip:10.20.30.2", "find:ti-ip-out-reputation"], ["ip:185.199.109.153"], ["dev:mac", "find:agent-off"],
                   ["ip:10.20.40.2", "port:25565"], ["dns:*.github.io"], ["ip:10.20.30.2", "proc:helm"]):
            self.assertFalse(kb.host_only(sc), sc)

    def test_add_and_edit_refuse_host_only_scope(self):
        """add_event_note and update_event_note refuse a benign / expected verdict whose scope is host-only.
        REQ: STO-20
        """
        with self.assertRaises(ValueError):
            kb.add_event_note("f|port-spike|" + M1 + "|x", "fine", "user:dan", verdict="benign", scope=["ip:10.20.30.2"])
        nid = kb.add_event_note("f|port-spike|" + M1 + "|x", "fine", "user:dan", verdict="benign", scope=["ip:10.20.30.2", "port:443"])
        with self.assertRaises(ValueError):
            kb.update_event_note(nid, "fine", "user:dan", scope=["dev:" + M1])
        self.assertTrue(kb.update_event_note(nid, "fine", "user:dan", scope=[]))  # this event and its repeats only

    def test_legacy_host_only_verdict_is_not_scoped(self):
        """A host-only verdict saved before the guard is left out of scoped_verdicts, so it covers only its own event.
        REQ: STO-20
        """
        nid = kb.add_event_note("ti|in|20.84.147.70", "scanning", "user:dan", verdict="benign", scope=["ip:10.20.40.2", "port:25565"])
        with kb._db() as c:
            c.execute("UPDATE event_notes SET scope=? WHERE id=?", ('["ip:10.20.40.2"]', nid))
        self.assertEqual([n["id"] for n in kb.scoped_verdicts()], [])


if __name__ == "__main__":
    unittest.main()
