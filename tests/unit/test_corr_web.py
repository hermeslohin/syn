"""Unit tests for the event reviewer's web look-ups (corr_llm.py): private-detail filter, cited-source checking, logging + overview."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E402

import json  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import corr_llm  # noqa: E402
from fixtures import mac  # noqa: E402


class WebPrivate(unittest.TestCase):
    def test_refuses_lan_details(self):
        """REQ: WEB-07"""
        for q in ("10.1.2.3 owner", "192.168.0.4", mac(7) + " vendor", "printer.lan", "fd12:3456::1 host"):
            self.assertTrue(corr_llm._web_private(q), q)

    def test_allows_public_indicators(self):
        """REQ: WEB-07"""
        for q in ("ET POLICY curl User-Agent Outbound", "who owns 142.250.80.46", "CVE-2024-3094 xz backdoor", "svchost.exe network"):
            self.assertFalse(corr_llm._web_private(q), q)


class AutoWeb(unittest.TestCase):
    AN = {"label": "contacted domains outside its learned allowlist: b-cdn.net, mrfarts.tv",
          "arts": [["sni", "assets.mrfarts.tv"], ["file", "libc.so"], ["host", "nas.lan"], ["host", "box.local"]],
          "ips": ["10.20.2.150", "104.26.0.74"]}

    def test_picks_public_unexplained_indicators(self):
        """public domains (parents before subdomains, never LAN names or file names), then public IPs.
        REQ: WEB-10"""
        got = [w["search"] for w in corr_llm._auto_web(self.AN, "")]
        self.assertEqual(got, ["b-cdn.net what is this domain", "mrfarts.tv what is this domain", "104.26.0.74"])

    def test_skips_indicators_a_note_explains(self):
        """a note naming a domain also covers its subdomains.
        REQ: WEB-10"""
        got = [w["search"] for w in corr_llm._auto_web(self.AN, "<owner_note>mrfarts.tv = kids Alexa skill</owner_note>")]
        self.assertEqual(got, ["b-cdn.net what is this domain", "104.26.0.74"])


class AnchorWebNotes(unittest.TestCase):
    EV = {"label": "contacted domains outside its learned allowlist: b-cdn.net, mrfarts.tv", "arts": [["sni", "assets.mrfarts.tv"]], "ips": ["104.26.0.74"]}
    SRC = [{"url": "https://www.mrfarts.tv/about", "title": "Mr Farts"}]

    def _run(self, arts, srcs=None, logw=None):
        added = []
        kbm = mock.MagicMock()
        kbm.external_ips.return_value = ["104.26.0.74"]
        kbm.dns_names.return_value = ["assets.mrfarts.tv"]
        kbm.is_external.return_value = True
        kbm.dns_cleared.return_value = False
        kbm.tagged_slot.return_value = ("add", None)
        kbm.add_host_note.side_effect = lambda subj, text, *a, **k: added.append((subj, text))
        with mock.patch.dict(sys.modules, {"kb": kbm}), mock.patch.object(corr_llm, "HOST_NOTES", True), \
                mock.patch.object(corr_llm, "clean_artifacts", side_effect=lambda x: x):
            corr_llm._note_anchor("m", "e1", {"e1": self.EV}, {"artifacts": arts}, self.SRC if srcs is None else srcs, logw)
        return added

    def test_web_researched_domain_gets_a_note(self):
        """an IDENTITY note on the parent of a name the event carries is stored, with the web source.
        REQ: WEB-11"""
        got = self._run([{"kind": "dns", "value": "mrfarts.tv", "decision": "benign", "relation": "",
                          "note": "IDENTITY: Mr Farts kids' comedy music brand (YouTube, Alexa skill), served via Cloudflare"}])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][0], {"dom": "mrfarts.tv"})
        self.assertIn("https://www.mrfarts.tv/about", got[0][1])
        self.assertIn("[reviewer:dns:mrfarts.tv]", got[0][1])

    def test_no_note_without_web_source_or_foreign_value(self):
        """no cited web source, a value the event does not carry, or an untyped note -> nothing stored.
        REQ: WEB-11"""
        good = {"kind": "dns", "value": "mrfarts.tv", "decision": "benign", "relation": "", "note": "IDENTITY: Mr Farts kids comedy music brand"}
        self.assertEqual(self._run([good], srcs=[]), [])
        self.assertEqual(self._run([{**good, "value": "evil.example"}]), [])
        self.assertEqual(self._run([{**good, "note": "it is fine"}]), [])
        self.assertEqual(self._run([{**good, "kind": "ip", "value": "8.8.8.8"}]), [])


    def test_source_must_be_about_that_exact_domain(self):
        """a page about a look-alike name (mrfarts.com) never becomes a note on mrfarts.tv; a page that names the domain does;
        a parent domain is allowed when the source names it, a bare suffix never.
        REQ: WEB-11"""
        art = {"kind": "dns", "value": "mrfarts.tv", "decision": "suspicious", "relation": "", "note": "IDENTITY: parked domain for sale"}
        godaddy = [{"url": "https://www.godaddy.com/whois", "title": "mrfarts.com is for sale"}]
        self.assertEqual(self._run([art], srcs=godaddy), [])
        lw = mock.Mock(rows=[("https://hypestat.com/x", "Mr Farts", "mrfarts.tv - kids comedy music brand")], pages={})
        self.assertEqual(len(self._run([{**art, "note": "IDENTITY: kids comedy music brand"}], srcs=[{"url": "https://hypestat.com/x", "title": ""}], logw=lw)), 1)
        self.assertEqual(self._run([{**art, "value": "tv"}]), [])


class WebLookup(unittest.TestCase):
    def test_search_logs_and_only_returned_urls_are_cited(self):
        """REQ: WEB-08"""
        rows = [{"url": "https://a.example/sig", "title": "Sig A", "snippet": "s"}, {"url": "https://b.example/x", "title": "B", "snippet": "t"}]
        rounds = []

        def fake(target, system, user, max_tokens, purpose="", actor="", queries=False, schemas=None, fmts=None):
            rounds.append(user)
            if len(rounds) == 1:
                return json.dumps({"decisions": [], "queries": [], "web": [{"search": "ET INFO test sig", "why": "meaning"}]}), {}, 0
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.9, "reason": "r",
                                              "sources": ["https://a.example/sig", "https://invented.example/"]}]}), {}, 0
        with mock.patch.object(corr_llm, "_complete", fake), mock.patch("webtools.search", return_value=rows):
            logw = corr_llm._web_logger("ids|t", [], "m", "unit-test")
            dec, _u, _s = corr_llm._ask_full({"provider": "lmstudio", "model": "m"}, {"type": "ids", "label": "x", "t0": None}, [], {},
                                             web_max=2, on_web=logw, base_tokens=50)
        self.assertIn("<web_result", rounds[1])
        self.assertEqual(logw.n, 1)
        self.assertEqual(corr_llm._sources(dec[0], logw), [{"url": "https://a.example/sig", "title": "Sig A", "id": "W1"}])
        ov = corr_llm.web_overview({})
        self.assertGreaterEqual(ov["total"], 1)
        self.assertEqual(ov["recent"][0]["query"], "ET INFO test sig")

    def test_private_search_refused_and_reported(self):
        """REQ: WEB-07"""
        logw = corr_llm._web_logger("ids|t", [], "m", "unit-test")
        with mock.patch("webtools.search") as s:
            out = corr_llm._web_lookup(1, {"search": "10.0.0.9 who", "why": "w"}, logw)
        s.assert_not_called()
        self.assertIn("refused", out)

    def test_lookups_first_runs_planned_searches_before_deciding(self):
        """REQ: WEB-08"""
        systems = []

        def fake(target, system, user, max_tokens, purpose="", actor="", queries=False, schemas=None, fmts=None):
            systems.append((system, user, schemas))
            if "PLANNING STEP" in system:
                return json.dumps({"queries": [{"source": "zeek", "match": {"source.ip": "198.51.100.7"}, "why": "w"}], "web": []}), {"prompt": 5}, 0
            return json.dumps({"decisions": [{"id": "c1", "related": False, "confidence": 0.5, "reason": "r", "artifacts": []}], "queries": []}), {"prompt": 5}, 0
        logq = mock.Mock()
        with mock.patch.object(corr_llm, "_complete", fake), mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "broker", return_value={"total": 3, "docs": [], "query": {"source": "zeek"}}):
            dec, usage, _s = corr_llm._ask_full({"provider": "lmstudio", "model": "m"}, {"type": "ids", "label": "x", "t0": None}, [], {},
                                                es_max=3, on_query=logq)
        self.assertIn("PLANNING STEP", systems[0][0])
        self.assertIs(systems[0][2][1], corr_llm.PSCHEMA)
        self.assertIn("<es_result", systems[1][1])
        self.assertEqual((usage["es"], usage["planned"]), (1, True))
        logq.assert_called_once()

    def test_planned_query_slips_are_fixed(self):
        """REQ: WEB-08"""
        q = corr_llm._fix_query({"source": "zeek", "match": {"destination_port": 161, "rule.name": "GPL SNMP public access udp x357"},
                                 "start": "2026-11-05 00:00 UTC", "end": "soon"})
        self.assertEqual(q["match"], {"destination.port": 161, "rule.name": "GPL SNMP public access udp"})
        self.assertEqual(q["start"], "2026-11-05T00:00:00+00:00")
        self.assertNotIn("end", q)

    def test_sources_by_id_and_in_reason(self):
        """REQ: WEB-08"""
        logw = corr_llm._web_logger("ids|t", [], "m", "unit-test")
        logw.seen.update({"https://a.example/1": "A", "https://b.example/2": "B"})
        self.assertEqual(corr_llm._web_id(logw, "https://a.example/1"), "W1")
        self.assertEqual(corr_llm._web_id(logw, "https://b.example/2"), "W2")
        self.assertEqual(corr_llm._web_id(logw, "https://a.example/1"), "W1")
        got = corr_llm._sources({"sources": ["W1", "W9"], "reason": "owned by B [W2]"}, logw)
        self.assertEqual([s["url"] for s in got], ["https://a.example/1", "https://b.example/2"])

    def test_grouped_citations_in_reason(self):
        """REQ: WEB-08 - models cite several pages as [W1, W2] with no "sources" list; those pages must still be kept."""
        self.assertEqual(corr_llm.cited_wids("attack [W1, W4, W5] seen [W2] and [W3 and W6]; list [1, 2]"),
                         ["W1", "W4", "W5", "W2", "W3", "W6"])
        logw = corr_llm._web_logger("ids|t", [], "m", "unit-test")
        logw.seen.update({"https://a.example/1": "A", "https://b.example/2": "B", "https://c.example/3": "C"})
        for u in logw.seen:
            corr_llm._web_id(logw, u)
        got = corr_llm._sources({"reason": "hijacked [W1, W3]."}, logw)
        self.assertEqual([(s["id"], s["url"]) for s in got], [("W1", "https://a.example/1"), ("W3", "https://c.example/3")])

    def test_broken_plan_json_keeps_good_lookups(self):
        """REQ: WEB-08"""
        t = '{"queries": [{"source": "zeek", "why": "a"}, {"source": "suricata", "why": "b" true}], "web": [{"search": "x", "why": "y"}]}'
        d = corr_llm._plan_json(t)
        self.assertEqual([q["why"] for q in d["queries"]], ["a"])
        self.assertEqual(d["web"][0]["search"], "x")

    def test_rereview_reuses_earlier_lookups_and_web_cache(self):
        """REQ: WEB-08"""
        calls = {"plan": 0, "broker": 0}

        def fake(target, system, user, max_tokens, purpose="", actor="", queries=False, schemas=None, fmts=None):
            if "PLANNING STEP" in system:
                calls["plan"] += 1
                return json.dumps({"queries": [{"source": "zeek", "why": "w"}], "web": [{"search": "203.0.113.9", "why": "owner"}]}), {}, 0
            return json.dumps({"decisions": [{"id": "anchor", "label": "benign", "confidence": 0.9, "reason": "AWS [W1]", "sources": ["W1"]}]}), {}, 0

        def brk(*a, **k):
            calls["broker"] += 1
            return {"total": 2, "docs": [], "query": {"source": "zeek"}}
        page = {"url": "https://ipinfo.io/203.0.113.9", "title": "AS16509 Amazon", "text": "Amazon"}
        anchor = {"type": "ids", "label": "x", "t0": None}
        with mock.patch.object(corr_llm, "_complete", fake), mock.patch.object(corr_llm, "lookup_plan", return_value=True), \
                mock.patch.object(corr_llm, "broker", brk), mock.patch.object(corr_llm, "_public_ip", return_value=True), \
                mock.patch("webtools.fetch", return_value=page) as fetch:
            out = []
            for _ in range(2):
                logw = corr_llm._web_logger("ids|memo", [], "m", "unit-test")
                dec, usage, _s = corr_llm._ask_full({"provider": "lmstudio", "model": "m"}, anchor, [], {}, es_max=3, on_query=lambda *a: None,
                                                    web_max=2, on_web=logw, memo_key="ids|memo-test")
                out.append((usage, corr_llm._sources(dec[0], logw)))
        self.assertEqual((calls["plan"], calls["broker"], fetch.call_count), (1, 1, 1))  # second review: no new plan, search or fetch
        self.assertTrue(out[1][0]["memo"])
        self.assertEqual(out[1][1][0]["url"], "https://ipinfo.io/203.0.113.9")  # [W1] still resolves on the re-review
        logw2 = corr_llm._web_logger("ids|other", [], "m", "unit-test")
        with mock.patch("webtools.fetch") as f2, mock.patch.object(corr_llm, "_public_ip", return_value=True):
            corr_llm._web_lookup(1, {"search": "203.0.113.9", "why": "w"}, logw2)  # another event, same IP: cache
        f2.assert_not_called()

    def test_web_cache_setting_off_and_clear(self):
        """REQ: WEB-08"""
        page = {"url": "https://ipinfo.io/198.51.100.20", "title": "T", "text": "x"}
        logw = corr_llm._web_logger("ids|c", [], "m", "unit-test")
        with mock.patch.object(corr_llm, "_public_ip", return_value=True), mock.patch("webtools.fetch", return_value=page) as f:
            corr_llm.set_web_cache(True, 3, "t")
            corr_llm._web_lookup(1, {"search": "198.51.100.20", "why": "w"}, logw)
            corr_llm._web_lookup(2, {"search": "198.51.100.20", "why": "w"}, logw)
            self.assertEqual(f.call_count, 1)  # second from the cache
            self.assertGreaterEqual(corr_llm.web_cache_stats()["entries"], 1)
            corr_llm.set_web_cache(False, 3, "t")
            corr_llm._web_lookup(3, {"search": "198.51.100.20", "why": "w"}, logw)
            self.assertEqual(f.call_count, 2)  # off: goes to the web again
            self.assertEqual(corr_llm.clear_web_cache("t")["entries"], 0)
            corr_llm.set_web_cache(True, 7, "t")
        with self.assertRaises(ValueError):
            corr_llm.set_web_cache(True, 99, "t")

    def test_web_artifacts(self):
        """REQ: WEB-08"""
        self.assertEqual(corr_llm.web_artifacts([{"url": "https://a/", "title": "A"}])[0]["kind"], "web")


if __name__ == "__main__":
    unittest.main()
