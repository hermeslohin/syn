"""Open events page backend (eventstore: upsert, vuln lifecycle, grouping, filters, check-offs, display merges, extras,
related / detail / decision inputs) and the page script openevents.js (cards per type, columns, empty state) under node."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import unittest  # noqa: E402

import fixtures  # noqa: E402
import store  # noqa: E402
import eventstore  # noqa: E402
import corr_llm  # noqa: E402

IP = fixtures.IPS
EXT = fixtures.EXT
DEV = fixtures.mac(9)
SEG_DEV = IP["dmz"]
IDS = "ids|ET POLICY Example signature 7"
BEACON_1 = f"f|beacon|{DEV}|beacon to {EXT['bad']} every ~60s, 145 conns"
BEACON_2 = f"f|beacon|{DEV}|beacon to {EXT['bad']} every ~62s, 3,983 conns"
GW = "gw|THREAT_BLOCKED|1792700000|x|y"
ADM = f"adm|{IP['laptop']}|{IP['server']}|22"
SEG_A = f"f|segmentation|{SEG_DEV}|DMZ Game Box -> Lab Server ({IP['server']}) 22/tcp"
SEG_B = f"f|segmentation|{SEG_DEV}|DMZ Game Box -> Yard Camera ({IP['camera']}) 22/tcp"
HF_A = f"hf|hnet-proc|host-a|tool.exe|{EXT['bad']}"
HF_B = f"hf|hnet-proc|host-a|tool.exe|{EXT['cdn']}"
NODE_FALLBACK = os.path.expanduser(os.environ.get("NETMON_NODE", "~/.hermes/tools/node-26.7.0-linux-arm64/bin/node"))
NODE = shutil.which("node") or (NODE_FALLBACK if os.path.exists(NODE_FALLBACK) else None)
OE_JS = os.path.join(_env.APP, "static", "openevents.js")


def ev(typ, label, sev="medium", t0=None, t1=None, **kw):
    """One correlation event in the shape correlate.build() returns (what eventstore.upsert stores)."""
    return {"type": typ, "label": label, "sev": sev, "t0": t0, "t1": t1, **kw}


def seg_item(eid, name="DMZ Game Box"):
    p = eid.split("|")
    return {"kind": "segmentation", "device": p[2], "detail": "|".join(p[3:]), "name": name, "severity": "high"}


def row(eid):
    return eventstore._c().execute("SELECT * FROM events WHERE eid=?", (eid,)).fetchone()


def open_ids(**kw):
    return [e["eid"] for e in eventstore.open_events(**kw)["events"]]


def ack(ref, checked=True):
    store.ack_set(ref[0], ref[1], checked, c=eventstore._c())


class _Fresh(unittest.TestCase):
    """Base: empty store and empty AI verdict tables."""

    def setUp(self):
        _env.fresh_db()
        c = eventstore._c()
        c.execute("DELETE FROM events")
        c.execute("DELETE FROM event_fires")
        with corr_llm._db() as k:
            for sql in ("DELETE FROM verdicts", "DELETE FROM clef", "DELETE FROM pair_artifacts", "DELETE FROM clef_event",
                        "DELETE FROM event_class", "DELETE FROM decision_inputs"):
                k.execute(sql)


class GroupingKeyTest(unittest.TestCase):
    """_norm / gkey: the logical identity that collapses repeats of one condition."""

    def test_norm_masks_counts_keeps_ips_ports_macs(self):
        """Volatile numbers become #, while IPs, 'port N', N/tcp and MAC addresses are kept verbatim.
        REQ: OE-03
        """
        t = f"{EXT['bad']} port 443 22/tcp {DEV} 145 conns, 3,983 queries every ~180s"
        self.assertEqual(eventstore._norm(t), f"{EXT['bad']} port 443 22/tcp {DEV} # conns, # queries every ~#s")

    def test_findings_differing_only_in_numbers_share_a_key(self):
        """Two baseline findings that differ only in counts group together; a different IP, device or kind does not.
        REQ: OE-03
        """
        self.assertEqual(eventstore.gkey(BEACON_1), eventstore.gkey(BEACON_2))
        self.assertNotEqual(eventstore.gkey(BEACON_1), eventstore.gkey(BEACON_1.replace(EXT["bad"], EXT["cdn"])))
        self.assertNotEqual(eventstore.gkey(BEACON_1), eventstore.gkey(BEACON_1.replace(DEV, fixtures.mac(8))))
        self.assertNotEqual(eventstore.gkey(BEACON_1), eventstore.gkey(BEACON_1.replace("|beacon|", "|upload-spike|")))

    def test_non_findings_are_their_own_key(self):
        """IDS, gateway, host, admin and malformed finding ids are their own logical key.
        REQ: OE-03
        """
        for e in (IDS, HF_A, ADM, "f|beacon|x", "gw|x|y"):
            self.assertEqual(eventstore.gkey(e), e)

    def test_gateway_repeats_group_by_type_src_dst(self):
        """Gateway events (gw|<time>|<key>|<src>|<dst>) group by UniFi event type + source + destination: the same
        intrusion attempt repeating is one Open events row; another source, destination or type is its own group.
        REQ: OE-03"""
        a = "gw|2026-11-13T18:12:31Z|THREAT_BLOCKED_V3|51.159.64.158|10.0.99.2"
        b = "gw|2026-11-13T16:46:39Z|THREAT_BLOCKED_V3|51.159.64.158|10.0.99.2"
        self.assertEqual(eventstore.gkey(a), "gw|THREAT_BLOCKED_V3|51.159.64.158|10.0.99.2")
        self.assertEqual(eventstore.gkey(a), eventstore.gkey(b))
        self.assertNotEqual(eventstore.gkey(a), eventstore.gkey(b.replace("51.159.64.158", "2.59.21.51")))
        self.assertNotEqual(eventstore.gkey(a), eventstore.gkey(b.replace("THREAT_BLOCKED_V3", "THREAT_DETECTED_V3")))
        eventstore.upsert({a: ev("gw", "Gateway THREAT_BLOCKED_V3: attempt", "high", t1=10),
                           b: ev("gw", "Gateway THREAT_BLOCKED_V3: attempt", "high", t1=5)}, "s1")
        r = eventstore.open_events(types={"gw"})
        self.assertEqual(r["counts"], {"gw": 1})
        (row,) = r["events"]
        self.assertEqual((row["eid"], row["repeats"]), (a, 2))
        self.assertIn({"type": "event", "key": "grp|gw|THREAT_BLOCKED_V3|51.159.64.158|10.0.99.2"}, row["acks"])

    def test_list_findings_group_regardless_of_list_order(self):
        """A list finding (new-tls-server etc.) naming the same servers in another order is the same condition (a Posture
        time range orders the list differently from the 5-minute run); another set of names, or a non-list kind, is not.
        REQ: OE-03
        """
        a = f"f|new-tls-server|{DEV}|TLS to server names (certificates) outside its learned list: b1.example.net, a.example.com, c.example.org"
        b = f"f|new-tls-server|{DEV}|TLS to server names (certificates) outside its learned list: c.example.org, b1.example.net, a.example.com"
        self.assertEqual(eventstore.gkey(a), eventstore.gkey(b))
        self.assertTrue(eventstore.gkey(a).endswith(": a.example.com, b#example.net, c.example.org"))
        self.assertNotEqual(eventstore.gkey(a), eventstore.gkey(b.replace("c.example.org, ", "")))
        x = f"f|beacon|{DEV}|beacon to x: every ~60s, 5 conns"
        y = f"f|beacon|{DEV}|beacon to x: 5 conns, every ~60s"
        self.assertNotEqual(eventstore.gkey(x), eventstore.gkey(y))  # only list kinds are reordered

    def test_group_checkoff_keys_migrate_to_sorted_form(self):
        """Stored group check-offs of list findings (acks, autoclose_log.refs) move to the sorted-list key once, so a
        Posture row of the same names in another order shows checked off; other keys are untouched; a rerun is a no-op.
        REQ: OE-03
        """
        c = store._dc()
        old = f"grp|f|new-tls-server|{DEV}|TLS to server names (certificates) outside its learned list: z.example.net, a.example.com"
        new = f"grp|f|new-tls-server|{DEV}|TLS to server names (certificates) outside its learned list: a.example.com, z.example.net"
        other = f"grp|f|beacon|{DEV}|beacon to x: every ~#s, # conns"
        store.ack_set("event", old, True, note="auto-closed: AI verdict expected (reviewer, m)")
        store.ack_set("event", other, True)
        c.execute("CREATE TABLE IF NOT EXISTS autoclose_log (type TEXT, key TEXT, eid TEXT, verdict TEXT, model TEXT, at TEXT, "
                  "state TEXT, source TEXT, refs TEXT, closed_at TEXT)")
        c.execute("INSERT INTO autoclose_log (type, key, refs, state) VALUES ('finding', 'k1', ?, 'closed')", (json.dumps([["event", old]]),))
        c.execute("DELETE FROM meta WHERE k='grp_canon_v1'")
        self.assertGreaterEqual(eventstore.migrate_grp_keys(c), 2)
        A = store.acks_load()["event"]
        self.assertIn(new, A)
        self.assertNotIn(old, A)
        self.assertIn(other, A)
        self.assertTrue(A[new]["note"].startswith("auto-closed"))
        self.assertEqual(json.loads(c.execute("SELECT refs FROM autoclose_log WHERE key='k1'").fetchone()[0]), [["event", new]])
        self.assertEqual(eventstore.migrate_grp_keys(c), 0)

    @unittest.skipUnless(NODE, "node not found")
    def test_posture_group_ref_matches_server_key(self):
        """app.js grpRef (Posture check-off lookup) sorts the list exactly like eventstore.gkey.
        REQ: OE-03
        """
        src = open(os.path.join(_env.APP, "static", "app.js"), encoding="utf-8").read()
        lines = [ln for ln in src.splitlines() if ln.startswith(("const EV_KEEP", "function evNorm", "const EV_LIST_KINDS", "function evCanon", "  return d.slice(0, i + 2)"))]
        d = "TLS to server names (certificates) outside its learned list: c.example.org, b1.example.net, a.example.com, a.example.com"
        js = "\n".join(lines) + f"\nprocess.stdout.write(evCanon('new-tls-server', evNorm({json.dumps(d)})));"
        out = subprocess.run([NODE, "-e", js], capture_output=True, text=True, timeout=30, check=True).stdout  # noqa: S603 - node on repo code
        self.assertEqual("grp|" + eventstore.gkey(f"f|new-tls-server|{DEV}|{d}"), f"grp|f|new-tls-server|{DEV}|{out}")

    def test_segmentation_groups_by_flow_key(self):
        """A segmentation finding groups under seg|<device>|<dst ip>|<port> (the key a cleared flow uses).
        REQ: OE-03
        """
        self.assertEqual(eventstore.gkey(SEG_A), f"seg|{SEG_DEV}|{IP['server']}|22")
        self.assertEqual(eventstore.gkey(SEG_A + " 12 conns"), eventstore.gkey(SEG_A + " 99 conns"))


class UpsertTest(_Fresh):
    """upsert(): one row per event id, counted once per snapshot, newest data wins."""

    def test_empty_input_stores_nothing(self):
        """No events or no snapshot id stores nothing and returns 0.
        REQ: OE-01
        """
        self.assertEqual(eventstore.upsert({}, "s1"), 0)
        self.assertEqual(eventstore.upsert({IDS: ev("ids", "x")}, ""), 0)
        self.assertEqual(eventstore._c().execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)

    def test_seen_once_per_snapshot_and_times_widen(self):
        """n counts distinct snapshots (same snapshot twice counts once); first/last seen and t0/t1 only ever widen.
        REQ: OE-01
        """
        eventstore.upsert({IDS: ev("ids", "x", t0=100, t1=200)}, "s1", "2026-01-02T00:00:00Z")
        eventstore.upsert({IDS: ev("ids", "x", t0=100, t1=200)}, "s1", "2026-01-02T00:00:00Z")
        self.assertEqual(row(IDS)["n"], 1)
        eventstore.upsert({IDS: ev("ids", "x", t0=50, t1=300)}, "s2", "2026-01-03T00:00:00Z")
        eventstore.upsert({IDS: ev("ids", "x", t0=150, t1=250)}, "s0", "2026-01-01T00:00:00Z")
        r = row(IDS)
        self.assertEqual((r["n"], r["t0"], r["t1"]), (3, 50, 300))
        self.assertEqual((r["first_seen"], r["last_seen"]), ("2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"))

    def test_older_snapshot_does_not_overwrite_newer_data(self):
        """Label, severity, link and stored doc come from the event with the latest t1; replaying an older snapshot keeps them.
        REQ: OE-01
        """
        eventstore.upsert({IDS: ev("ids", "new label", "high", t1=500, link="#/new", ips=[IP["laptop"]])}, "s2")
        eventstore.upsert({IDS: ev("ids", "old label", "low", t1=100, link="#/old", ips=[IP["phone"]])}, "s1")
        r = row(IDS)
        self.assertEqual((r["label"], r["sev"], r["link"]), ("new label", "high", "#/new"))
        self.assertEqual(json.loads(r["doc"])["ips"], [IP["laptop"]])

    def test_doc_keeps_ips_and_capped_source_item(self):
        """The stored doc keeps ips/host_ips/dst_ips/arts and the source row, with long strings and lists capped.
        REQ: OE-01
        """
        item = {"name": "sig", "text": "a" * 5000, "list": list(range(100))}
        eventstore.upsert({IDS: ev("ids", "L" * 400, ips=[IP["laptop"]], host_ips=[IP["laptop"]], dst_ips=[EXT["bad"]])},
                          "s1", items={IDS: item})
        r = row(IDS)
        d = json.loads(r["doc"])
        self.assertEqual(len(r["label"]), 300)
        self.assertEqual((d["ips"], d["host_ips"], d["dst_ips"]), ([IP["laptop"]], [IP["laptop"]], [EXT["bad"]]))
        self.assertEqual(len(d["item"]["text"]), 1500)
        self.assertEqual(len(d["item"]["list"]), 25)


class VulnLifecycleTest(_Fresh):
    """sync_vulns(): Fix-list items close when the newest snapshot no longer lists them."""

    def test_latest_snapshot_closes_unlisted_vulns_only(self):
        """The latest snapshot resolves vulnerabilities it no longer lists; listed ones and other types stay open.
        REQ: OE-02
        """
        E = {"iss|a": ev("vuln", "A"), "iss|b": ev("vuln", "B"), IDS: ev("ids", "x", t1=1)}
        eventstore.upsert(E, "s1")
        eventstore.sync_vulns({"iss|a": E["iss|a"], IDS: E[IDS]}, latest=True)
        self.assertEqual((row("iss|a")["resolved"], row("iss|b")["resolved"], row(IDS)["resolved"]), (0, 1, 0))
        self.assertEqual(set(open_ids()), {"iss|a", IDS})

    def test_older_snapshot_never_closes_vulns(self):
        """sync_vulns on a non-latest snapshot changes nothing.
        REQ: OE-02
        """
        eventstore.upsert({"iss|a": ev("vuln", "A")}, "s1")
        eventstore.sync_vulns({}, latest=False)
        self.assertEqual(row("iss|a")["resolved"], 0)

    def test_vuln_listed_again_reopens(self):
        """A resolved Fix-list item that a later snapshot lists again is open again.
        REQ: OE-02
        """
        eventstore.upsert({"iss|a": ev("vuln", "A")}, "s1")
        eventstore.sync_vulns({}, latest=True)
        self.assertNotIn("iss|a", open_ids())
        eventstore.upsert({"iss|a": ev("vuln", "A")}, "s2")
        self.assertIn("iss|a", open_ids())


class OpenEventsListTest(_Fresh):
    """open_events(): order, filters, limit, counts and collapsing of repeats."""

    def setUp(self):
        super().setUp()
        eventstore.upsert({IDS: ev("ids", "IDS: Example signature x3", "medium", t1=300),
                           GW: ev("gw", "Gateway blocked threat", "High", t1=100),
                           "iss|a": ev("vuln", "Telnet open - server", "low"),
                           "ti|out|" + EXT["bad"]: ev("ti", "Outbound to listed IP", "high", t1=200)}, "s1")

    def test_most_severe_then_newest_first(self):
        """Rows are ordered by severity (high before medium before low), then newest event time first.
        REQ: OE-04
        """
        self.assertEqual(open_ids(), ["ti|out|" + EXT["bad"], GW, IDS, "iss|a"])

    def test_type_severity_and_text_filters(self):
        """type= keeps only those types, sev= matches severity case-insensitively, q= is a case-insensitive label search.
        REQ: OE-05
        """
        self.assertEqual(open_ids(types={"ids", "vuln"}), [IDS, "iss|a"])
        self.assertEqual(open_ids(sev="high"), ["ti|out|" + EXT["bad"], GW])
        self.assertEqual(open_ids(q="TELNET"), ["iss|a"])
        self.assertEqual(open_ids(types={"ids"}, q="telnet"), [])

    def test_counts_and_total_ignore_filters(self):
        """total and per-type counts describe everything open, whatever filter or limit the request used.
        REQ: OE-05
        """
        r = eventstore.open_events(types={"ids"}, sev="low", limit=1)
        self.assertEqual(r["total"], 4)
        self.assertEqual(r["counts"], {"ids": 1, "gw": 1, "vuln": 1, "ti": 1})
        self.assertEqual(r["shown"], 0)

    def test_exclude_drops_type_from_rows_counts_and_total(self):
        """exclude= leaves a type out entirely: no rows, no per-type count and not in the total (the page's Fix-list
        items live on the Fix list page).
        REQ: OE-19
        """
        r = eventstore.open_events(exclude={"vuln"})
        self.assertNotIn("iss|a", [e["eid"] for e in r["events"]])
        self.assertEqual(r["counts"], {"ids": 1, "gw": 1, "ti": 1})
        self.assertEqual(r["total"], 3)
        self.assertEqual(eventstore.open_events(types={"vuln"}, exclude={"vuln"})["events"], [])

    def test_limit_and_count_only_request(self):
        """limit caps the rows returned (shown); limit=0 (the nav badge) returns the total with no rows and no extras.
        REQ: OE-05
        """
        r = eventstore.open_events(limit=2)
        self.assertEqual((r["shown"], len(r["events"]), r["total"]), (2, 2, 4))
        r = eventstore.open_events(limit=0)
        self.assertEqual((r["events"], r["extra"], r["total"]), ([], {}, 4))

    def test_repeats_collapse_into_one_row(self):
        """Two variants of one finding are one row: the newest variant's id and label, summed seen count, both members,
        the earliest first-seen and repeats=2.
        REQ: OE-03, OE-04
        """
        eventstore.upsert({BEACON_1: ev("finding", "beacon 145", t0=0, t1=100)}, "s1", "2026-01-01T00:00:00Z")
        eventstore.upsert({BEACON_2: ev("finding", "beacon 3983", t0=200, t1=300)}, "s2", "2026-01-02T00:00:00Z")
        r = next(e for e in eventstore.open_events()["events"] if e["type"] == "finding")
        self.assertEqual((r["eid"], r["label"], r["repeats"], r["n"]), (BEACON_2, "beacon 3983", 2, 2))
        self.assertEqual(r["members"], [BEACON_1, BEACON_2])
        self.assertEqual(r["first_seen"], "2026-01-01T00:00:00Z")
        self.assertEqual(eventstore.open_events(types={"finding"})["counts"]["finding"], 1)

    def test_row_carries_item_and_ips(self):
        """A row returns the stored source item (Ask AI / Kibana pivot) and the event's IPs.
        REQ: OE-04
        """
        eventstore.upsert({ADM: ev("admin", "admin session", ips=[IP["laptop"], IP["server"]])}, "s1",
                          items={ADM: {"src": IP["laptop"], "dst": IP["server"]}})
        r = next(e for e in eventstore.open_events()["events"] if e["eid"] == ADM)
        self.assertEqual(r["item"], {"src": IP["laptop"], "dst": IP["server"]})
        self.assertEqual(r["ips"], [IP["laptop"], IP["server"]])


class ScanCacheTest(_Fresh):
    """open_events reuses its grouped scan of stored events until the events table changes (events_ver triggers)."""

    def setUp(self):
        super().setUp()
        eventstore.upsert({IDS: ev("ids", "IDS: Example signature", "medium", t1=300),
                           BEACON_1: ev("finding", "beacon", "high", t1=100)}, "s1")

    def test_scan_reused_until_events_change(self):
        """A second call without writes reuses the cached scan; an upsert or a direct UPDATE (evtime.py) bumps
        events_ver and the next call sees the change; the result always equals a fresh scan.
        REQ: OE-24
        """
        c = eventstore._c()
        v0 = c.execute("SELECT v FROM events_ver").fetchone()[0]
        g1 = eventstore._groups(c, {"vuln"})
        self.assertIs(eventstore._groups(c, {"vuln"}), g1)  # nothing changed: same object, no rescan
        eventstore.upsert({BEACON_2: ev("finding", "beacon again", "high", t1=200)}, "s2")
        self.assertNotEqual(c.execute("SELECT v FROM events_ver").fetchone()[0], v0)
        g2 = eventstore._groups(c, {"vuln"})
        self.assertIsNot(g2, g1)
        self.assertEqual(len(g2[eventstore.gkey(BEACON_1)]["members"]), 2)  # both beacon variants, one group
        with store.tx(c):
            c.execute("UPDATE events SET sev='low' WHERE eid=?", (IDS,))
        r = eventstore.open_events()
        self.assertEqual({e["eid"]: e["sev"] for e in r["events"]}[IDS], "low")
        eventstore._GROUPS.clear()
        self.assertEqual(eventstore.open_events(), r)  # cached == fresh

    def test_identical_rewrites_keep_the_scan(self):
        """Re-upserting the same snapshot, sync_vulns and doc-only updates change nothing the scan holds: no bump.
        REQ: OE-24
        """
        c = eventstore._c()
        gen = "2026-12-11T13:00:00Z"  # the snapshot's generated time (server.py passes it): the same run stores the same last_seen
        eventstore.upsert({GW: ev("gw", "Gateway blocked threat", "high", t1=300),
                           "iss|a": ev("vuln", "Telnet open - server", "low")}, "s2", gen)
        v0 = c.execute("SELECT v FROM events_ver").fetchone()[0]
        eventstore.upsert({GW: ev("gw", "Gateway blocked threat", "high", t1=300)}, "s2", gen)
        eventstore.sync_vulns({"iss|a": ev("vuln", "Telnet open - server", "low")}, True)
        with store.tx(c):
            c.execute("UPDATE events SET doc='{}', et_upto=1 WHERE eid=?", (GW,))
        self.assertEqual(c.execute("SELECT v FROM events_ver").fetchone()[0], v0)
        eventstore.sync_vulns({}, True)  # the vuln closes: a real change
        self.assertNotEqual(c.execute("SELECT v FROM events_ver").fetchone()[0], v0)

    def test_check_off_applies_without_a_rescan(self):
        """A check-off hides its row on the very next call even though the cached scan is reused.
        REQ: OE-24
        """
        eventstore.open_events()
        ack(eventstore.ack_refs(IDS)[0])
        self.assertNotIn(IDS, open_ids())
        ack(eventstore.ack_refs(IDS)[0], False)
        self.assertIn(IDS, open_ids())


class CheckOffTest(_Fresh):
    """ack_refs / k_in: which check-off hides an event, and what a check-off of a row writes."""

    def test_ack_refs_per_event_kind(self):
        """Each event kind maps to the check-off list the other pages use; kinds without one use ('event', eid).
        REQ: OE-06
        """
        self.assertEqual(eventstore.ack_refs(ADM), [("admin", ADM[4:])])
        self.assertEqual(eventstore.ack_refs(HF_A), [("host", HF_A[3:])])
        self.assertEqual(eventstore.ack_refs("iss|seg|" + SEG_DEV + "|x"), [("issue", "seg|" + SEG_DEV + "|x"), ("seg", SEG_DEV + "|x")])
        self.assertEqual(eventstore.ack_refs("alarm|abc"), [("alarm", "abc")])
        self.assertEqual(eventstore.ack_refs(GW), [("gw", GW)])
        self.assertEqual(eventstore.ack_refs(BEACON_1)[0][0], "finding")
        for e in (IDS, "ti|out|" + EXT["bad"], "alert|5"):
            self.assertEqual(eventstore.ack_refs(e), [("event", e)])

    def test_k_in(self):
        """k_in is true only when the key is stored under that ack type.
        REQ: OE-06
        """
        acks = {"event": {IDS: {}}, "host": {}}
        self.assertTrue(eventstore.k_in(acks, ("event", IDS)))
        self.assertFalse(eventstore.k_in(acks, ("host", IDS)))
        self.assertFalse(eventstore.k_in(acks, ("finding", IDS)))

    def test_checked_off_event_leaves_and_unchecking_restores(self):
        """Checking an IDS signature off (type 'event') removes it from the list and the counts; unchecking restores it.
        REQ: OE-07
        """
        eventstore.upsert({IDS: ev("ids", "x", t1=1), GW: ev("gw", "g", t1=1)}, "s1")
        ack(("event", IDS))
        r = eventstore.open_events()
        self.assertEqual(([e["eid"] for e in r["events"]], r["total"]), ([GW], 1))
        ack(("event", IDS), False)
        self.assertIn(IDS, open_ids())

    def test_row_acks_cover_every_variant(self):
        """A collapsed finding row's check-off list is its newest variant's ack, the group ack, then each variant's ack.
        REQ: OE-07
        """
        eventstore.upsert({BEACON_1: ev("finding", "b1", t0=0, t1=100)}, "s1")
        eventstore.upsert({BEACON_2: ev("finding", "b2", t0=200, t1=300)}, "s2")
        r = eventstore.open_events()["events"][0]
        refs = [(a["type"], a["key"]) for a in r["acks"]]
        self.assertEqual(refs[0], eventstore.ack_refs(BEACON_2)[0])
        self.assertEqual(refs[1], ("event", "grp|" + eventstore.gkey(BEACON_2)))
        self.assertIn(eventstore.ack_refs(BEACON_1)[0], refs)
        self.assertEqual(len(refs), len(set(refs)))

    def test_group_check_off_also_hides_future_variants(self):
        """Checking off a collapsed row (group ack) hides it, and a new variant next night with other numbers stays hidden.
        REQ: OE-07
        """
        eventstore.upsert({BEACON_1: ev("finding", "b1", t0=0, t1=100)}, "s1")
        for a in eventstore.open_events()["events"][0]["acks"]:
            ack((a["type"], a["key"]))
        self.assertEqual(open_ids(), [])
        eventstore.upsert({BEACON_2: ev("finding", "b2", t0=200, t1=300)}, "s2")
        self.assertEqual(open_ids(), [])

    def test_posture_check_off_of_newest_variant_hides_row(self):
        """Checking the newest variant off on Posture (its finding ack) hides the collapsed row on Open events too.
        REQ: OE-07
        """
        eventstore.upsert({BEACON_1: ev("finding", "b1", t0=0, t1=100)}, "s1")
        eventstore.upsert({BEACON_2: ev("finding", "b2", t0=200, t1=300)}, "s2")
        ack(eventstore.ack_refs(BEACON_2)[0])
        self.assertEqual(open_ids(), [])

    def test_cleared_segmentation_flow_hides_its_findings(self):
        """A segmentation finding is hidden when its flow key is checked off under 'seg' (cleared / suppressed flow).
        REQ: OE-07
        """
        eventstore.upsert({SEG_A + " 3 conns": ev("finding", "seg", "high", t0=0, t1=10)}, "s1")
        self.assertEqual(len(open_ids()), 1)
        ack(("seg", f"{SEG_DEV}|{IP['server']}|22"))
        self.assertEqual(open_ids(), [])

    def test_alert_events_follow_the_alert_feed(self):
        """alert|<id> events are listed only while the alert is live: cleared, held (detection) or review alerts are not.
        REQ: OE-08
        """
        store.alerts_add([("k|1", "live alert", "high")], source="manual")
        store.alerts_add([("k|2", "held detection", "high")], source="watcher")
        store.alerts_add([("k|3", "review alarm", "high")], source="review")
        ids = {r[1]: r[0] for r in eventstore._c().execute("SELECT id, key FROM alerts")}
        E = {f"alert|{ids[k]}": ev("alert", k, "high", t1=1) for k in ids}
        E["alert|notanumber"] = ev("alert", "bad id", "high", t1=1)
        eventstore.upsert(E, "s1")
        self.assertEqual(open_ids(), [f"alert|{ids['k|1']}"])
        eventstore._c().execute("UPDATE alerts SET cleared=1 WHERE key='k|1'")
        self.assertEqual(open_ids(), [])


class MergeTest(_Fresh):
    """merge_flows / _merge_variants: display merges on the Open events page (merge=True)."""

    def test_process_variants_become_one_row(self):
        """Host findings of one process on one host that differ only in the remote side are one row 'N variants' with
        every instance in children, summed counts and the union of IPs and check-offs.
        REQ: OE-09
        """
        eventstore.upsert({HF_A: ev("host", "tool to bad", "high", t1=100, ips=[EXT["bad"]])}, "s1")
        eventstore.upsert({HF_B: ev("host", "tool to cdn", "high", t1=200, ips=[EXT["cdn"]])}, "s2")
        self.assertEqual(len(eventstore.open_events()["events"]), 2)
        r = eventstore.open_events(merge=True)
        self.assertEqual(len(r["events"]), 1)
        x = r["events"][0]
        self.assertEqual((x["eid"], x["label"], x["n"], x["repeats"]), (HF_B, "host-a: tool.exe - hnet-proc - 2 variants", 2, 2))
        self.assertEqual([k["eid"] for k in x["children"]], [HF_B, HF_A])
        self.assertEqual(x["ips"], [EXT["cdn"], EXT["bad"]])
        self.assertEqual({(a["type"], a["key"]) for a in x["acks"]}, {("host", HF_A[3:]), ("host", HF_B[3:])})
        self.assertEqual(r["total"], 2)  # total counts conditions, not display rows
        for a in x["acks"]:
            ack((a["type"], a["key"]))
        self.assertEqual(open_ids(merge=True), [])

    def test_other_host_kinds_and_single_variant_not_merged(self):
        """A lone variant keeps its own label; kinds outside hnet-proc/hnet-in/net-new are never merged.
        REQ: OE-09
        """
        other = [{"eid": f"hf|edr-alert|host-a|tool.exe|{i}", "type": "host", "t1": i, "last_seen": "", "label": str(i)} for i in (1, 2)]
        lone = {"eid": HF_A, "type": "host", "t1": 1, "last_seen": "", "label": "lone"}
        out = eventstore._merge_variants(other + [lone])
        self.assertEqual([r["label"] for r in out], ["1", "2", "lone"])
        self.assertFalse(any(r.get("children") for r in out))

    def test_segmentation_toward_many_devices_is_one_row(self):
        """Segmentation findings of one device and one rule toward several devices become '-> multiple devices (N)'.
        REQ: OE-09
        """
        eventstore.upsert({SEG_A: ev("finding", "seg a", "high", t0=0, t1=10, ips=[SEG_DEV, IP["server"]])}, "s1", items={SEG_A: seg_item(SEG_A)})
        eventstore.upsert({SEG_B: ev("finding", "seg b", "high", t0=20, t1=30, ips=[SEG_DEV, IP["camera"]])}, "s2", items={SEG_B: seg_item(SEG_B)})
        r = eventstore.open_events(merge=True)
        self.assertEqual(len(r["events"]), 1)
        x = r["events"][0]
        self.assertEqual(x["label"], "segmentation: DMZ Game Box - DMZ Game Box -> multiple devices (2)")
        self.assertEqual(x["item"]["detail"], "DMZ Game Box -> multiple devices (2)")
        self.assertEqual([(k["dst"], k["ip"]) for k in x["children"]], [("Yard Camera", IP["camera"]), ("Lab Server", IP["server"])])
        self.assertEqual(x["ips"], [SEG_DEV, IP["camera"], IP["server"]])
        refs = {(a["type"], a["key"]) for a in x["acks"]}
        self.assertTrue({("seg", f"{SEG_DEV}|{IP['server']}|22"), ("seg", f"{SEG_DEV}|{IP['camera']}|22")} <= refs)

    def test_rows_without_flow_text_pass_through(self):
        """Non-segmentation rows and segmentation rows whose detail is not a flow are returned unchanged.
        REQ: OE-09
        """
        rows = [{"eid": IDS, "type": "ids", "item": None},
                {"eid": "f|segmentation|d|odd", "type": "finding", "item": {"kind": "segmentation", "detail": "odd text"}}]
        self.assertEqual(eventstore.merge_flows(rows), rows)


class ExtrasTest(_Fresh):
    """extras(): AI verdicts, classifications, notes, related counts and decision model per displayed row."""

    def setUp(self):
        super().setUp()
        import enrich, kb
        self.mods = (enrich, kb)
        self._saved = (enrich.load, corr_llm.classes, kb.event_notes)

    def tearDown(self):
        enrich, kb = self.mods
        enrich.load, corr_llm.classes, kb.event_notes = self._saved

    def test_newest_member_with_data_wins_and_seen_is_set(self):
        """A collapsed row takes the newest variant that has a note / person note, but the event reviewer label only from
        the newest variant itself (no variant borrows an earlier variant's verdict); 'seen' carries n and times.
        REQ: OE-10
        """
        enrich, kb = self.mods
        enrich.load = lambda ids: {BEACON_1: {"verdict": "old"}, BEACON_2: {"verdict": "new"}}
        corr_llm.classes = lambda ids, pending=False: {BEACON_1: {"label": "benign"}}
        kb.event_notes = lambda ids: {}
        rows = [{"eid": BEACON_2, "members": [BEACON_1, BEACON_2], "n": 3, "first_seen": "a", "last_seen": "b"}]
        X = eventstore.extras(rows)
        self.assertEqual(X["notes"][BEACON_2], {"verdict": "new"})
        self.assertNotIn(BEACON_2, X["classes"])  # BEACON_1's label is not reused for BEACON_2
        corr_llm.classes = lambda ids, pending=False: {BEACON_1: {"label": "benign"}, BEACON_2: {"label": "suspicious"}}
        self.assertEqual(eventstore.extras(rows)["classes"][BEACON_2], {"label": "suspicious"})
        self.assertEqual(X["unotes"], {})
        self.assertEqual(X["seen"][BEACON_2], {"n": 3, "first": "a", "last": "b"})

    def test_failing_sources_do_not_break_the_page(self):
        """If the notes sources raise, extras still returns empty maps and the seen counts.
        REQ: OE-10
        """
        enrich, _ = self.mods

        def boom(ids):
            raise RuntimeError("down")
        enrich.load = boom
        X = eventstore.extras([{"eid": IDS, "members": [IDS], "n": 1, "first_seen": "a", "last_seen": "a"}])
        self.assertEqual((X["notes"], X["classes"], X["unotes"]), ({}, {}, {}))
        self.assertIn(IDS, X["seen"])

    def test_related_count_and_decision_model_from_stored_verdicts(self):
        """Rows get their related count from stored verdicts (any member); the decision model labels links only, so no event label.
        REQ: OE-10, OE-11
        """
        P = corr_llm.pair
        with corr_llm._db() as c:
            c.execute("INSERT INTO verdicts (pair, related, confidence, reason, model, ts) VALUES (?,?,?,?,?,?)", (P(BEACON_1, IDS), 1, 0.9, "same host", "m", 10))
            c.execute("INSERT INTO verdicts (pair, related, confidence, reason, model, ts) VALUES (?,?,?,?,?,?)", (P(BEACON_2, GW), 1, 0.8, "same host", "m", 11))
            c.execute("INSERT INTO verdicts (pair, related, confidence, reason, model, ts) VALUES (?,?,?,?,?,?)", (P(BEACON_2, "ti|x"), 0, 0.1, "no", "m", 11))
        X = eventstore.extras([{"eid": BEACON_2, "members": [BEACON_1, BEACON_2], "n": 2, "first_seen": "a", "last_seen": "b"}])
        self.assertEqual(X["related_n"][BEACON_2], 2)
        self.assertNotIn("clef_ev", X)

    def test_open_events_attaches_extras_for_shown_rows(self):
        """open_events returns extras keyed by the shown rows' ids.
        REQ: OE-10
        """
        enrich, kb = self.mods
        enrich.load = lambda ids: {}
        corr_llm.classes = lambda ids, pending=False: {IDS: {"label": "expected"}}
        kb.event_notes = lambda ids: {}
        eventstore.upsert({IDS: ev("ids", "x", t1=1)}, "s1")
        self.assertEqual(eventstore.open_events()["extra"]["classes"], {IDS: {"label": "expected"}})


class RelatedDetailTest(_Fresh):
    """related(), detail() and decision_inputs(): the Related popover, the event window and the AI-inputs pop-up."""

    def setUp(self):
        super().setUp()
        self._saved = (corr_llm.decision_inputs_view, corr_llm.decision_inputs_since)

    def tearDown(self):
        corr_llm.decision_inputs_view, corr_llm.decision_inputs_since = self._saved

    def test_related_lists_links_of_all_members_with_event_records(self):
        """related() returns links of every member (not links between its own members), records for partners (a pruned
        partner by id); no decision-model event label.
        REQ: OE-11
        """
        eventstore.upsert({GW: ev("gw", "gateway", "high", t1=5, ips=[IP["laptop"]])}, "s1")
        P = corr_llm.pair
        with corr_llm._db() as c:
            c.executemany("INSERT INTO verdicts (pair, related, confidence, reason, model, ts) VALUES (?,?,?,?,?,?)", [
                (P(BEACON_1, GW), 1, 0.9, "same host", "m", 10), (P(BEACON_2, "ti|gone"), 1, 0.6, "dst", "m", 11),
                (P(BEACON_1, BEACON_2), 1, 0.9, "repeat", "m", 12)])
        r = eventstore.related(BEACON_2, [BEACON_1])
        self.assertEqual([x["id"] for x in r["related"]], [GW, "ti|gone"])
        self.assertEqual(r["events"][GW]["host_ips"], [IP["laptop"]])
        self.assertEqual(r["events"]["ti|gone"], {"type": "ti", "label": "ti|gone", "link": "", "t0": None, "t1": None})
        self.assertNotIn("clef_ev", r)
        self.assertEqual(eventstore.related(IDS, [])["related"], [])

    def test_detail_lists_every_open_variant_newest_first(self):
        """detail() lists all open variants of the condition newest first with their firings; unrelated ids are excluded.
        REQ: OE-12
        """
        corr_llm.decision_inputs_since = lambda: None
        eventstore.upsert({BEACON_1: ev("finding", "b1", t0=0, t1=100)}, "s1")
        eventstore.upsert({BEACON_2: ev("finding", "b2", t0=200, t1=300)}, "s2")
        eventstore.upsert({f"f|beacon|{DEV}|beacon to {EXT['cdn']} 5 conns": ev("finding", "other", t0=0, t1=50)}, "s2")
        d = eventstore.detail(BEACON_1)
        self.assertEqual([o["eid"] for o in d["occurrences"]], [BEACON_2, BEACON_1])
        self.assertEqual(d["n_occurrences"], 2)
        self.assertEqual({f["eid"] for f in d["fires"]}, {BEACON_1, BEACON_2})
        for k in ("by_event", "events", "decisions", "fires_since", "inputs_since"):
            self.assertIn(k, d)

    def test_detail_related_rows_carry_their_time_span(self):
        """Each related event in the event window carries when it happened (first..last over its merged variants).
        REQ: OE-12
        """
        corr_llm.decision_inputs_since = lambda: None
        eventstore.upsert({BEACON_1: ev("finding", "b1", t0=0, t1=100), GW: ev("gw", "gateway", "high", t0=500, t1=900)}, "s1")
        with corr_llm._db() as c:
            c.execute("INSERT INTO verdicts (pair, related, confidence, reason, model, ts) VALUES (?,?,?,?,?,?)",
                      (corr_llm.pair(BEACON_1, GW), 1, 0.9, "same host", "m", 10))
        d = eventstore.detail(BEACON_1)
        row = d["by_event"][BEACON_1][0]
        self.assertEqual(row["id"], GW)
        self.assertEqual(row["span"], [500, 900])
        self.assertNotIn("vids", row)
        self.assertIn("et0", d["events"][GW])

    def test_detail_of_unknown_event_is_empty(self):
        """An event id that is not stored gives an empty detail, not an error.
        REQ: OE-12
        """
        self.assertEqual(eventstore.detail("ids|nothing here"), {"occurrences": [], "related": [], "events": {}})

    def test_detail_of_resolved_vuln_shows_only_itself(self):
        """A resolved Fix-list item still opens (its own row) even though it is no longer open.
        REQ: OE-12, OE-02
        """
        corr_llm.decision_inputs_since = lambda: None
        eventstore.upsert({"iss|a": ev("vuln", "A")}, "s1")
        eventstore.sync_vulns({}, latest=True)
        d = eventstore.detail("iss|a")
        self.assertEqual([o["eid"] for o in d["occurrences"]], ["iss|a"])
        self.assertEqual(d["fires"], [])

    def test_decision_inputs_returns_input_event_records(self):
        """decision_inputs() returns the event's determinations and a record for every event passed in to them.
        REQ: OE-13
        """
        eventstore.upsert({GW: ev("gw", "gateway", "high", t1=5)}, "s1")
        D = [{"stage": "review", "at": 1, "inputs": [{"id": GW, "sent": True}, {"id": "ids|gone", "sent": False}]}]
        corr_llm.decision_inputs_view = lambda eids: {IDS: D} if IDS in eids else {}
        r = eventstore.decision_inputs(IDS)
        self.assertEqual(r["decisions"], D)
        self.assertEqual(r["events"][GW]["label"], "gateway")
        self.assertEqual(r["events"]["ids|gone"]["label"], "ids|gone")
        self.assertEqual(eventstore.decision_inputs(GW), {"decisions": [], "events": {}})


class ApiRoutingTest(unittest.TestCase):
    """server.py: the Open events GET endpoints are not open to the User role."""

    def test_user_role_allow_list_excludes_open_events(self):
        """USER_GET (the User role's GET allow-list) contains none of the /api/events/* endpoints.
        REQ: OE-14
        """
        import server
        for p in ("/api/events/open", "/api/events/detail", "/api/events/inputs", "/api/events/related"):
            self.assertNotIn(p, server.USER_GET)


JS_HARNESS = r"""
const fs = require("fs"), vm = require("vm");
const [src, dataPath] = process.argv.slice(2);
const data = JSON.parse(fs.readFileSync(dataPath, "utf8"));
const cards = [], el = { innerHTML: "", html: [], insertAdjacentHTML(_, h) { this.html.push(h); }, appendChild(c) { if (c && c.title !== undefined) cards.push(c); } };
const sel = () => ({ onchange: null });
const S = { me: { role: "admin" }, range: data.range };
const urls = [];
const ctx = {
  S, V: {}, console, Date, JSON, Math, Object, Array, Set, Map, String, Number, Promise, encodeURIComponent,
  esc: (s) => String(s ?? ""), ft: (v) => String(v), badge: (v) => v, sevRank: (v) => ({ high: 0, medium: 1, low: 2 })[v] ?? 3,
  linkifyIps: (v) => String(v), ipLink: (v) => v, devCell: () => "", findHostIp: () => "", devNameFor: () => "", fn: (n) => String(n),
  hfHostCol: () => ({ k: "hf_host", t: "Host" }), hfToCol: () => ({ k: "hf_to", t: "To" }),
  kpis: (l) => "KPIS:" + JSON.stringify(l), askBtn: () => "", pivBtn: () => "", aiFlare: () => "",
  card: (title, body) => ({ title, body }), table: (id, cols, rows, opts) => ({ cols: cols.map((c) => c.t), rows: rows.map((r) => r.eid), sort: opts.sort }),
  setInterval: () => 0, addEventListener: () => {}, removeEventListener: () => {},
  api: async (u) => { urls.push(u); return u.includes("limit=0") ? { total: data.total } : data; },
  document: { querySelectorAll: () => [], querySelector: () => null, addEventListener: () => {},
              createElement: () => ({ set innerHTML(v) { this._h = v; }, querySelector: sel, title: undefined }) },
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(src, "utf8"), ctx);
(async () => {
  await ctx.V.events(el);
  const card0 = (c) => ({ title: c.title, body: typeof c.body === "string" ? c.body : c.body });
  process.stdout.write(JSON.stringify({ cards: cards.map(card0), html: el.html, urls }));
})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });
"""


def _oe_row(eid, typ, sev="medium", label="x"):
    return {"eid": eid, "type": typ, "sev": sev, "label": label, "n": 1, "repeats": 1, "acks": [{"type": "event", "key": eid}],
            "first_seen": "a", "last_seen": "b", "ips": [], "members": [eid], "item": None, "t0": None, "t1": None}


@unittest.skipUnless(NODE, "node not available")
class OpenEventsPageJsTest(unittest.TestCase):
    """openevents.js V.events under node with stubbed page helpers: one card per type, columns, empty state."""

    def render(self, events, counts=None, rng=None):
        d = os.environ["NETMON_TEST_TMP"]
        hp, dp = os.path.join(d, "oe_harness.js"), os.path.join(d, "oe_data.json")
        with open(hp, "w") as f:
            f.write(JS_HARNESS)
        with open(dp, "w") as f:
            json.dump({"events": events, "total": len(events), "counts": counts or {}, "extra": {}, "range": rng}, f)
        r = subprocess.run([NODE, hp, OE_JS, dp], capture_output=True, text=True, timeout=30)  # noqa: S603 - node on repo files
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_one_card_per_type_in_page_order(self):
        """Every type has a card, in the page's fixed type order, titled with the open count; a type with nothing open
        keeps its card with a 'Nothing open' line, so cards never disappear.
        REQ: OE-15
        """
        ev_ = [_oe_row(IDS, "ids"), _oe_row("ids|two", "ids"), _oe_row(BEACON_1, "finding"),
               _oe_row(GW, "gw"), _oe_row("alarm|z", "alarm")]
        out = self.render(ev_, {"ids": 2, "finding": 1, "gw": 1, "alarm": 1})
        self.assertEqual([c["title"] for c in out["cards"]], ["Baseline findings (1 open)", "Endpoint (host) findings (0 open)",
                                                               "IDS events (2 open)", "Gateway events (1 open)",
                                                               "Admin sessions (0 open)", "Threat intel hits (0 open)",
                                                               "Triage alarms (1 open)"])
        self.assertEqual(out["cards"][2]["body"]["rows"], [IDS, "ids|two"])
        self.assertIn("Nothing open", out["cards"][1]["body"])
        self.assertTrue(all(c["body"]["sort"] == "sev" for c in out["cards"] if isinstance(c["body"], dict)))

    def test_columns_per_type(self):
        """Every card starts with check box, Severity, Verdict, Notes and ends with First occurred, Last occurred, Seen; the
        middle columns depend on the type.
        REQ: OE-15
        """
        out = self.render([_oe_row(BEACON_1, "finding"), _oe_row(IDS, "ids"), _oe_row(HF_A, "host"), _oe_row(GW, "gw"),
                           _oe_row(ADM, "admin")])
        cols = {c["title"].split(" (")[0]: c["body"]["cols"] for c in out["cards"] if isinstance(c["body"], dict)}
        head, tail = ["✓", "Severity", "Verdict", "Notes"], ["First occurred", "Last occurred", "Seen"]
        mid = {"Baseline findings": ["Kind", "Device", "Detail"], "IDS events": ["Signature", "Count", "From", "To"],
               "Endpoint": ["Host", "To", "Finding"], "Gateway events": ["Time", "Event"], "Admin sessions": ["Event", "Hosts"]}
        self.assertEqual(set(cols), set(mid))
        for name, m in mid.items():
            self.assertEqual(cols[name], head + m + tail, name)

    def test_empty_state(self):
        """With nothing open the page still shows the KPI line and every type's card, each saying 'Nothing open'.
        REQ: OE-16
        """
        out = self.render([])
        self.assertEqual(len(out["cards"]), 7)
        self.assertTrue(all("Nothing open" in c["body"] for c in out["cards"]))
        self.assertTrue(any(h.startswith("KPIS:") and re.search(r'\["Open events","?0"?\]', h) for h in out["html"]))

    def test_page_and_count_ignore_the_header_time_range(self):
        """Open events is not bound by the header time picker: with a past range picked (start and end long ago) the
        list and the nav count still ask for every open event of any age (no since / until), and the page does not
        describe itself as limited to the time range. Only a check-off removes an event.
        REQ: OE-23
        """
        rng = {"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"}
        out = self.render([_oe_row(IDS, "ids")], {"ids": 1}, rng=rng)
        self.assertTrue(any("limit=0" in u for u in out["urls"]), out["urls"])  # the nav count ran
        self.assertTrue(any("limit=5000" in u for u in out["urls"]), out["urls"])  # the list ran
        for u in out["urls"]:
            self.assertNotIn("since=", u)
            self.assertNotIn("until=", u)
        self.assertEqual(out["cards"][2]["body"]["rows"], [IDS])
        intro = " ".join(h for h in out["html"] if not h.startswith("KPIS:"))
        self.assertNotIn("header time range", intro)
        self.assertNotIn("happened in this time range", intro)

    def test_every_correlation_type_has_a_card(self):
        """Every event type correlate.py emits has a card in openevents.js TYPES (no open event is invisible), except
        Fix-list items (vuln) and watcher alerts (alert), which are on the Fix list / Alerts pages and never in Open events.
        REQ: OE-15, OE-19
        """
        import re
        with open(os.path.join(_env.APP, "correlate.py")) as f:
            emitted = set(re.findall(r'\badd\((?:f?"[^"]*"|\w+),\s*"([a-z]+)"', f.read()))
        with open(OE_JS) as f:
            listed = set(re.findall(r'^\s*\["([a-z]+)", "', f.read(), re.M))
        self.assertTrue({"finding", "host", "ids", "gw", "vuln"} <= emitted, emitted)
        self.assertEqual(emitted - listed, {"vuln", "alert"})
        self.assertNotIn("vuln", listed)
        self.assertNotIn("alert", listed)


if __name__ == "__main__":
    unittest.main()


class VariantReviewTest(_Fresh):
    """Every variant of an open row goes to the event reviewer on its own: none borrows an earlier variant's label."""

    def setUp(self):
        super().setUp()
        eventstore.upsert({BEACON_1: ev("anomaly", "beacon 60s", "medium", t1=100)}, "s1")
        eventstore.upsert({BEACON_2: ev("anomaly", "beacon 62s", "medium", t1=200)}, "s2")
        with corr_llm._db() as c:
            c.execute("INSERT OR REPLACE INTO event_class (eid, label, confidence, reason, model, sig, ts) VALUES (?,?,?,?,?,?,?)",
                      (BEACON_1, "benign", 0.9, "r", "m", "sig", 1.0))

    def test_work_list_lists_every_variant_and_queues_the_unlabelled_one(self):
        """open_events(ids_only) lists each variant with its run; review_base queues the newest variant although an
        earlier variant of the same condition already has a label.
        REQ: OE-10
        """
        rows = eventstore.open_events(ids_only=True)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["variants"], {BEACON_1: "s1", BEACON_2: "s2"})
        _base, _focus, todo, _sids = corr_llm.review_base(lambda sid: None, None, rows=rows)
        self.assertEqual(todo, {BEACON_2})


class TimeWindowTest(_Fresh):
    def test_since_until_keep_only_events_that_happened_in_the_window(self):
        """since / until (the header time range) keep only conditions with a firing inside the window: record times
        when known, else the firing's own window; an event with no firing rows falls back to first..last seen.
        REQ: OE-22
        """
        eventstore.upsert({IDS: ev("ids", "old", t0=1000, t1=2000)}, "s1", "2026-01-01T00:00:00Z")
        eventstore.upsert({BEACON_1: ev("finding", "new", t0=5000, t1=6000)}, "s2", "2026-01-02T00:00:00Z")
        self.assertEqual(set(open_ids()), {IDS, BEACON_1})
        self.assertEqual(open_ids(since=4000), [BEACON_1])
        self.assertEqual(open_ids(since=1500, until=2500), [IDS])
        self.assertEqual(open_ids(since=3000, until=4000), [])
        self.assertEqual(eventstore.open_events(limit=0, since=4000)["total"], 1)
        eventstore._c().execute("DELETE FROM event_fires")  # no firing history: first..last seen decides
        self.assertEqual(open_ids(since=eventstore._ts_iso("2026-01-01T12:00:00Z")), [BEACON_1])
