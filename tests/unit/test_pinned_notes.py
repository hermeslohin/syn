import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402
"""Pinned notes: notes kept for good (no expiry, no consolidation, AI may not change them), AI proposals a person accepts,
and pinned notes that mark an IDS signature benign on one device only (replaced Known benign > signatures)."""
import time  # noqa: E402
import unittest  # noqa: E402

import benignsig  # noqa: E402
import corr_llm  # noqa: E402
import kb  # noqa: E402
import notes_consolidate  # noqa: E402
import streamchecks  # noqa: E402

DAY = 86400
A, B = "192.0.2.10", "192.0.2.11"


def rules():
    return benignsig.rules(reg={}, ttl=0)


class PinnedNotesTest(unittest.TestCase):

    def setUp(self):
        corr_llm._save_config({})
        with kb._db() as c:
            c.execute("DELETE FROM note_artifacts")
            c.execute("DELETE FROM host_notes")
            c.execute("DELETE FROM event_notes")

    def _age(self, nid, days):
        with kb._db() as c:
            c.execute("UPDATE host_notes SET last_used=?, updated=?, ts=? WHERE id=?", (time.time() - days * DAY,) * 3 + (nid,))

    def test_person_note_is_pinned_and_never_expires(self):
        """A person's host note is pinned at once: it shows no expiry and the expiry sweep keeps it; an AI note expires.
        REQ: STO-22"""
        p = kb.add_host_note({"ip": A}, "nightly backup target", "role", author="user:alice")
        a = kb.add_host_note({"ip": A}, "ROLE: file server", "role", author="ai")
        n = {x["id"]: x for x in kb.host_notes(["ip:" + A])}
        self.assertTrue(n[p]["pinned"])
        self.assertEqual(n[p]["pinned_by"], "alice")
        self.assertIsNone(n[p]["expires"])
        self.assertIsNone(n[a]["pinned"])
        self._age(p, 400)
        self._age(a, 400)
        kb.purge_expired()
        left = {x["id"] for x in kb.host_notes(["ip:" + A])}
        self.assertEqual(left, {p})

    def test_ai_suggests_person_accepts(self):
        """The AI may propose pinning its own note (reason kept); Accept pins and approves it, after which the AI may not
        change it and the expiry sweep keeps it; Dismiss rejects it. Proposals are listed on the Pinned notes page.
        REQ: STO-22"""
        r = kb.put({"model": "m", "host_notes": [{"ip": A, "category": "role", "text": "ROLE: NAS", "pin": "stable role for months"}]})
        self.assertEqual(r["host_notes_added"], 1)
        nid = kb.host_notes(["ip:" + A])[0]["id"]
        v = kb.pinned_view()
        self.assertEqual([x["id"] for x in v["suggested"]], [nid])
        self.assertEqual(v["suggested"][0]["suggest"], "stable role for months")
        self.assertEqual(kb.pin_host_note(nid, "bob"), 1)
        n = kb.host_notes(["ip:" + A])[0]
        self.assertTrue(n["pinned"])
        self.assertEqual(n["status"], "approved")
        self.assertEqual(n["suggest"], "")
        with self.assertRaises(ValueError):
            kb.add_host_note({"ip": A}, "changed", "role", author="ai", note_id=nid)
        self._age(nid, 400)
        kb.purge_expired()
        self.assertEqual(len(kb.host_notes(["ip:" + A])), 1)
        x = kb.add_host_note({"ip": B}, "ROLE: printer", "role", author="ai", suggest="stable")
        kb.dismiss_suggestion(x, "bob")
        self.assertEqual(kb.host_notes(["ip:" + B])[0]["status"], "rejected")
        self.assertFalse(kb.pinned_view()["suggested"])
        self.assertFalse(kb.suggest_pin(kb.add_host_note({"ip": B}, "mine", "role", author="user:alice"), "x"))

    def test_consolidation_leaves_pinned_notes_alone(self):
        """Pinned AI notes are not editable by the nightly consolidation (never merged or rewritten).
        REQ: STO-22"""
        n = {"author": "ai", "status": "", "text": "ROLE: x", "pinned": None}
        self.assertTrue(notes_consolidate.editable(n))
        self.assertFalse(notes_consolidate.editable({**n, "pinned": time.time()}))

    def test_benign_signature_is_per_device(self):
        """A pinned note with a benign IDS signature mutes it only from that note's device; other devices still alert;
        an unpinned (proposed) one mutes nothing; a note on the signature itself (sig:) covers every device. The AI may not
        write a network-wide one.
        REQ: STO-22"""
        kb.add_host_note({"ip": A}, "apt updates", "baseline", author="user:alice", benign_sig="APT User-Agent")
        sig = "ET POLICY APT User-Agent Outbound"
        self.assertTrue(benignsig.all_benign(sig, [A], rules()))
        self.assertFalse(benignsig.all_benign(sig, [B], rules()))
        self.assertFalse(benignsig.all_benign(sig, [A, B], rules()))
        self.assertFalse(benignsig.all_benign(sig, [], rules()))
        kb.add_host_note({"ip": B}, "ROLE: x", "role", author="ai", benign_sig="APT User-Agent", suggest="seen for weeks")
        self.assertFalse(benignsig.all_benign(sig, [B], rules()))
        with self.assertRaises(ValueError):
            kb.add_host_note({"subject": "sig:GPL ICMP"}, "x", "other", author="ai", benign_sig="GPL ICMP")
        with self.assertRaises(ValueError):
            kb.add_host_note({"dom": "example.com"}, "x", "other", author="user:alice", benign_sig="GPL ICMP")
        kb.add_host_note({"subject": "sig:STUN Binding"}, "WebRTC everywhere", "baseline", author="user:alice")
        self.assertTrue(benignsig.all_benign("ET INFO STUN Binding Request", [A, B], rules()))
        self.assertTrue(benignsig.all_benign("ET INFO STUN Binding Request", [], rules()))
        net = kb.add_host_note({"subject": "net:198.51.100.0/24"}, "lab range", "baseline", author="user:alice", benign_sig="GPL ICMP PING")
        self.assertTrue(benignsig.all_benign("GPL ICMP PING *NIX", ["198.51.100.7"], rules()))
        kb.pin_host_note(net, "alice", pin=False)
        self.assertFalse(benignsig.all_benign("GPL ICMP PING *NIX", ["198.51.100.7"], rules()))

    def test_stream_ids_check_uses_sources(self):
        """The watcher / stream IDS check passes each signature's source IPs, so one benign device does not hide another's alert.
        REQ: STO-22"""
        kb.add_host_note({"ip": A}, "apt updates", "baseline", author="user:alice", benign_sig="APT User-Agent")
        rs = rules()
        def q(_i, _b):
            mk = lambda ips: {"buckets": [{"key": i, "doc_count": 1} for i in ips]}  # noqa: E731
            return {"aggregations": {"s": {"buckets": [
                {"key": "ET POLICY APT User-Agent", "doc_count": 3, "src": mk([A]), "dst": mk(["203.0.113.5"]), "mt": mk([]), "t0": {"value": None}, "in": {"value": None}},
                {"key": "ET POLICY APT User-Agent ", "doc_count": 2, "src": mk([B]), "dst": mk(["203.0.113.5"]), "mt": mk([]), "t0": {"value": None}, "in": {"value": None}}]}}}
        got = []
        streamchecks.ids(q, {}, lambda k, t, **kw: got.append(k), lambda s, src=(): benignsig.all_benign(s, src, rs))
        self.assertEqual(len(got), 1)
        self.assertIn(B, got[0])

    def test_event_notes_pinned_unless_they_expire(self):
        """A person's approved event note is pinned; one given an expiry is not until pinned, which clears the expiry.
        REQ: STO-22"""
        a = kb.add_event_note("ids|ET X", "fine", "alice", verdict="benign", scope=["sig:ET X"])
        b = kb.add_event_note("ids|ET Y", "fine for now", "alice", verdict="benign", scope=["sig:ET Y"], expires_days=7)
        ev = {n["id"]: n for n in kb.pinned_view()["events"]}
        self.assertIn(a, ev)
        self.assertNotIn(b, ev)
        kb.pin_event_note(b, "bob")
        ev = {n["id"]: n for n in kb.pinned_view()["events"]}
        self.assertIn(b, ev)
        self.assertIsNone(ev[b]["expires_at"])


    def test_domains_cleared_per_device_or_everywhere(self):
        """A pinned device note with benign_beacon / benign_dns clears that domain (and subdomains) for that device only;
        a pinned note on the domain itself clears it for every device; the AI may only clear for one device.
        REQ: STO-23"""
        kb.add_host_note({"ip": A}, "uses the vendor cloud", "baseline", author="user:alice", benign_beacon="vendor.example")
        kb.add_host_note({"dom": "cdn.example"}, "CDN", "baseline", author="user:alice", benign_beacon=True, benign_dns=True)
        rb, rd = benignsig.rules(reg={}, ttl=0, kind="beacon"), benignsig.rules(reg={}, ttl=0, kind="dns")
        self.assertTrue(benignsig.dom_benign("api.vendor.example", A, rb))
        self.assertIsNone(benignsig.dom_benign("api.vendor.example", B, rb))
        self.assertTrue(benignsig.dom_benign("x.cdn.example", B, rb))
        self.assertTrue(benignsig.dom_all_benign("cdn.example", [A, B], rd))
        self.assertFalse(benignsig.dom_all_benign("vendor.example", [A], rd))
        with self.assertRaises(ValueError):
            kb.add_host_note({"dom": "evil.example"}, "x", "other", author="ai", benign_beacon=True)
        with self.assertRaises(ValueError):
            kb.add_host_note({"dom": "a.example"}, "x", "other", author="user:alice", benign_dns="b.example")

    def test_flags_labels_and_rule_lists(self):
        """Flagged pinned notes replace settings lists: IP labels, honeypots, crown jewels, game ports and the endpoint rule
        lists (exe / path / cmd / port subjects); only a person may flag, and a flag must fit its subject kind; an empty
        list falls back to the default. Template lists are moved into notes by seed_settings.
        REQ: STO-23"""
        kb.add_host_note({"subject": "ip:" + A}, "Core router", "role", author="user:alice", flag="label")
        kb.add_host_note({"subject": "ip:" + B}, "decoy", "role", author="user:alice", flag="honeypot")
        kb.add_host_note({"subject": "port:25565"}, "minecraft", "role", author="user:alice", flag="game")
        kb.add_host_note({"subject": "exe:/opt/browser/"}, "JIT", "config", author="user:alice", flag="memfd_allow")
        kb.add_host_note({"subject": "port:4444"}, "metasploit default", "config", author="user:alice", flag="net_suspicious_ports")
        kb.add_host_note({"subject": "cmd:\\bbash -i\\b"}, "reverse shell", "config", author="user:alice", flag="suspicious_cmdline")
        self.assertEqual(benignsig.labels(reg={}), {A: "Core router"})
        self.assertEqual(list(benignsig.flags("honeypot", reg={})), [B])
        self.assertEqual(list(benignsig.flags("game")), ["25565/tcp"])
        self.assertEqual(benignsig.policy_list("memfd_allow"), ["/opt/browser/"])
        self.assertEqual(benignsig.policy_list("net_suspicious_ports"), [4444])
        self.assertEqual(benignsig.policy_list("suspicious_cmdline"), ["\\bbash -i\\b"])
        self.assertEqual(benignsig.policy_list("sensitive_paths", ["/etc/x"]), ["/etc/x"])
        with self.assertRaises(ValueError):
            kb.add_host_note({"subject": "exe:/x"}, "x", "config", author="ai", flag="memfd_allow")
        with self.assertRaises(ValueError):
            kb.add_host_note({"subject": "exe:/x"}, "x", "config", author="user:alice", flag="honeypot")
        with self.assertRaises(ValueError):
            kb.add_host_note({"subject": "cmd:(unclosed"}, "x", "config", author="user:alice", flag="suspicious_cmdline")
        import store
        store.cfg_save("host_policy", {"sensitive_paths": ["/etc/sudoers"], "memfd_allow": ["/ignored/"], "ack_days": 14})
        store.cfg_save("site", {"crown_jewels": {A: "file server"}, "site_name": "t"})
        kb.seed_settings()
        self.assertEqual(benignsig.policy_list("sensitive_paths"), ["/etc/sudoers"])
        self.assertEqual(benignsig.policy_list("memfd_allow"), ["/opt/browser/"])  # a list that already has notes is left as it is
        self.assertEqual(store.cfg_load("host_policy"), {"ack_days": 14})
        self.assertEqual(store.cfg_load("site"), {"site_name": "t"})
        self.assertIn(A, benignsig.flags("crown_jewel", reg={}))


if __name__ == "__main__":
    unittest.main()
