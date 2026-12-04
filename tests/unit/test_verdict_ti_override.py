"""A person's Expected / Benign verdict stops a recurring alert: whole-domain scope (dns:*.<domain>), a verdict that covers the
listed domain overrides threat intel unless the intel grew, verdict expiry, disputing the AI's notes that call a cleared domain
bad, and IOC extraction that skips code, resolvers, threat-intel services and victim sites."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import time  # noqa: E402
import unittest  # noqa: E402

import corr_llm  # noqa: E402
import intelmatch  # noqa: E402
import iocs  # noqa: E402
import kb  # noqa: E402


def _hits(*hs):
    return lambda e: [dict(h) for h in hs]


DNS_HIT = {"kind": "dns", "value": "a48.cdn.optimizely.com", "matched": "cdn.optimizely.com", "feeds": ["opencti_hosts"], "score": 50}


class WildScope(unittest.TestCase):
    def setUp(self):
        with kb._db() as c:
            c.execute("DELETE FROM event_notes")
            c.execute("DELETE FROM host_notes")

    tearDown = setUp

    def test_wildcard_scope_clean_and_match(self):
        """dns:*.<domain> survives clean_scope for a registrable domain or deeper, never a bare suffix, and matches the name
        itself and every name under it, not look-alikes.
        REQ: STO-18
        """
        self.assertEqual(kb.clean_scope(["dns:*.CDN.Optimizely.com.", "dns:*.com", "dns:*.co.uk", "dns:*.example.co.uk"]),
                         ["dns:*.cdn.optimizely.com", "dns:*.example.co.uk"])
        sc = ["dns:*.cdn.optimizely.com"]
        self.assertTrue(kb.covers_dns(sc, "cdn.optimizely.com"))
        self.assertTrue(kb.covers_dns(sc, "a4806508815319040.cdn.optimizely.com"))
        self.assertFalse(kb.covers_dns(sc, "evilcdn.optimizely.com"))
        self.assertFalse(kb.covers_dns(sc, "cdn.optimizely.com.evil.net"))
        self.assertEqual(kb.dns_wild_keys(["a1.cdn.optimizely.com"]),
                         ["dns:*.a1.cdn.optimizely.com", "dns:*.cdn.optimizely.com", "dns:*.optimizely.com"])
        kb.add_event_note("e1", "vendor CDN", "user:dan", verdict="benign", scope=sc)
        self.assertEqual(len(kb.scope_matches({"dns:a26334390584.cdn.optimizely.com", "dev:x"}, kb.scoped_verdicts())), 1)
        self.assertEqual(kb.scope_matches({"dns:optimizely.com"}, kb.scoped_verdicts()), [])

    def test_expiry(self):
        """A verdict with an expiry stops counting afterwards: AI reads, scoped verdicts and person_verdicts leave it out; screens
        still show it, marked expired. Only the offered day counts are accepted.
        REQ: STO-18
        """
        nid = kb.add_event_note("e2", "", "user:dan", verdict="benign", scope=["dns:*.example.com"], expires_days=30)
        n = kb.event_notes(["e2"], ai=True)["e2"][0]
        self.assertAlmostEqual(n["expires_at"], time.time() + 30 * 86400, delta=60)
        self.assertFalse(n["expired"])
        with kb._db() as c:
            c.execute("UPDATE event_notes SET expires_at=? WHERE id=?", (time.time() - 1, nid))
        self.assertEqual(kb.event_notes(["e2"], ai=True), {})
        self.assertEqual(kb.scoped_verdicts(), [])
        self.assertEqual(kb.person_verdicts(["e2"]), {})
        self.assertTrue(kb.event_notes(["e2"])["e2"][0]["expired"])
        with self.assertRaises(ValueError):
            kb.add_event_note("e3", "", "user:dan", verdict="benign", expires_days=12)
        self.assertIsNone(kb.event_note(kb.add_event_note("e4", "", "user:dan", verdict="suspicious", expires_days=30))["expires_at"])
        n = kb.update_event_note(nid, "renewed", "user:dan", expires_days=7)
        self.assertFalse(n["expired"])
        self.assertEqual(kb.update_event_note(nid, "same", "user:dan")["expires_at"], n["expires_at"])  # None keeps it

    def test_dispute_and_no_new_ioc_notes(self):
        """Clearing a domain marks the AI's 'malicious' indicator notes and suspicious reviewer notes for it (and its
        subdomains with a *. scope) rejected; agreeing reviewer notes and other domains are left alone, and no new indicator
        note is written for a cleared domain.
        REQ: STO-18
        """
        a = kb.add_host_note({"subject": "art:dns:cdn.optimizely.com"}, "[ioc:dns:cdn.optimizely.com] MALICIOUS: x", "risk", author="ai")
        b = kb.add_host_note({"dom": "a1.cdn.optimizely.com"}, "[reviewer:dns:a1.cdn.optimizely.com] bad (suspicious; seen in x)", "risk", author="ai")
        ok = kb.add_host_note({"dom": "cdn.optimizely.com"}, "[reviewer:dns:cdn.optimizely.com] Expected dns: vendor CDN", "behavior", author="ai")
        other = kb.add_host_note({"subject": "art:dns:evil.cc"}, "[ioc:dns:evil.cc] MALICIOUS: y", "risk", author="ai")
        got = kb.dispute_dns_notes(["dns:*.cdn.optimizely.com"], "user:dan")
        self.assertEqual(sorted(got), sorted([a, b]))
        st = {n["id"]: n.get("status") for n in kb.host_notes(["art:dns:cdn.optimizely.com", "dom:a1.cdn.optimizely.com", "dom:cdn.optimizely.com", "art:dns:evil.cc"])}
        self.assertEqual((st[a], st[b], st.get(ok) or "", st.get(other) or ""), ("rejected", "rejected", "", ""))
        kb.add_event_note("e5", "", "user:dan", verdict="benign", scope=["dns:*.optimizely.com"])
        self.assertEqual(kb.add_ioc_notes([{"kind": "dns", "value": "login.optimizely.com", "src_url": "https://r.example/x"},
                                           {"kind": "dns", "value": "bad.cc", "src_url": "https://r.example/x"}]), 1)
        kb.add_event_note("e6", "", "user:dan", verdict="benign", scope=["dns:*.foo.net", "dev:host1"])
        self.assertIsNone(kb.dns_cleared("a.foo.net"))  # limited to a device: does not clear the domain everywhere


class TiOverride(unittest.TestCase):
    def setUp(self):
        self.old = intelmatch.hits

    def tearDown(self):
        intelmatch.hits = self.old

    def ov(self, kind="artifacts", match=("dns:*.cdn.optimizely.com",), ti_seen=None):
        return {"verdict": "benign", "kind": kind, "weight": corr_llm.OWNER_WEIGHT[kind], "note": 1, "match": list(match), "ti_seen": ti_seen}

    def test_ti_hold(self):
        """A verdict covering the listed domain (scoped to it or its parent, or written on the event) is applied over threat
        intel; one scoped to something else is held; new feeds or a higher score since the verdict hold it again.
        REQ: STO-18
        """
        intelmatch.hits = _hits(DNS_HIT)
        e = {"arts": []}
        self.assertEqual(corr_llm.ti_hold(e, self.ov()), "")
        self.assertEqual(corr_llm.ti_hold(e, self.ov(match=["dns:cdn.optimizely.com"])), "")  # the matched feed entry
        self.assertIn("not covered", corr_llm.ti_hold(e, self.ov(match=["dev:x"])))
        self.assertEqual(corr_llm.ti_hold(e, self.ov(kind="event", match=[])), "")
        self.assertEqual(corr_llm.ti_hold(e, self.ov(ti_seen={"feeds": ["opencti_hosts"], "score": 50})), "")
        self.assertIn("new threat intel", corr_llm.ti_hold(e, self.ov(ti_seen={"feeds": ["tweetfeed"], "score": 50})))
        self.assertIn("score rose", corr_llm.ti_hold(e, self.ov(ti_seen={"feeds": ["opencti_hosts"], "score": 20})))
        lab, _c, rec = corr_llm.apply_owner("suspicious", 0.8, self.ov(), ti=corr_llm.ti_hold(e, self.ov()))
        self.assertEqual((lab, rec["applied"]), ("benign", True))
        lab, _c, rec = corr_llm.apply_owner("suspicious", 0.8, self.ov(match=["dev:x"]), ti=corr_llm.ti_hold(e, self.ov(match=["dev:x"])))
        self.assertEqual(lab, "suspicious")
        self.assertTrue(rec["held"].startswith("threat intel"))
        intelmatch.hits = _hits({"kind": "hash", "value": "ab" * 32, "matched": "ab" * 32, "feeds": ["mb"], "score": None})
        self.assertIn("not covered", corr_llm.ti_hold(e, self.ov()))  # a hash only by a verdict on the event itself
        intelmatch.hits = _hits()
        self.assertEqual(corr_llm.ti_hold(e, self.ov(match=["dev:x"])), "")

    def test_snapshot(self):
        """The intel snapshot saved with a verdict lists the strong hits' feeds and top score; IP-only hits give none.
        REQ: STO-18
        """
        intelmatch.hits = _hits(DNS_HIT, {"kind": "ip", "value": "1.2.3.9", "matched": "1.2.3.9", "feeds": ["x"], "score": 90})
        self.assertEqual(intelmatch.snapshot({"arts": []}), {"feeds": ["opencti_hosts"], "score": 50})
        intelmatch.hits = _hits({"kind": "ip", "value": "1.2.3.9", "matched": "1.2.3.9", "feeds": ["x"], "score": 90})
        self.assertIsNone(intelmatch.snapshot({"arts": []}))


class IocExtract(unittest.TestCase):
    def test_skips_code_resolvers_services_victims(self):
        """JavaScript names, public resolvers, threat-intel services and sites named as victims are not indicators; an
        attacker domain is.
        REQ: STO-18
        """
        text = ("The skimmer calls `window.open` and `Function.prototype.call`. It exfiltrates to `linkforge.cc`, the attacker "
                "domain. Affected brands such as bbc.com, foxsports.com and www.ae.com served the script. Resolved via 8.8.8.8 "
                "per `threatfox.abuse.ch`. More at linkforge.cc and bbc.com.")
        got = {a["value"] for a in iocs.extract(text, "https://blog.example.org/optimjack")}
        self.assertIn("linkforge.cc", got)
        for bad in ("window.open", "function.prototype.call", "bbc.com", "foxsports.com", "8.8.8.8", "threatfox.abuse.ch"):
            self.assertNotIn(bad, got)


if __name__ == "__main__":
    unittest.main()
