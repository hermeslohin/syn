"""Endpoint policy (eppolicy.py, store ep_*): groups of devices, the fixed Unassigned group, which events are reviewed,
whether Elasticsearch / Velociraptor may run for them and why not, and input validation."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import _env  # noqa: E401,E402

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

import store  # noqa: E402
import eppolicy  # noqa: E402
from fixtures import IPS, mac  # noqa: E402

CFG = {"es_queries": {"enabled": True, "max": 4}, "velociraptor": {"enabled": True, "max": 2, "integration": True}}


def seed():
    c = store._dc()
    with store.tx(c):
        c.execute("DELETE FROM ep_rules")
        c.execute("DELETE FROM ep_members")
        c.execute("DELETE FROM ep_groups")
        c.execute("DELETE FROM ep_decisions")
        c.execute("DELETE FROM devices")
    store.cfg_save("policy", {"device_classes": {}, "zones": {}})
    store.registry_save({mac(i): {"mac": mac(i), "name": n, "ips": [IPS[k]], "first_seen": "2026-01-01T00:00:00Z", "known": True}
                         for i, (k, n) in enumerate((("laptop", "Admin Laptop"), ("server", "Lab Server"), ("camera", "Yard Camera")), 1)})
    eppolicy.invalidate()


def camera_class():
    store.cfg_save("policy", {"device_classes": {mac(3): "camera"}, "zones": {}})
    c = store._dc()
    with store.tx(c):
        c.execute("DELETE FROM ep_members")
    eppolicy.invalidate()


def grp(name, review=True, es=True, vr=True, off=(), sens="medium"):
    """A group following a fresh endpoint policy with these switches -> group id."""
    pid = eppolicy.edit("admin", {"action": "policy_save", "name": "P " + name, "descr": "", "review": review, "es": es, "vr": vr, "off": list(off)})["pid"]
    return eppolicy.edit("admin", {"action": "save", "name": name, "descr": "", "pid": pid, "sens": sens})["id"]


def agents(devs):  # laptop: both agents; server: Elastic only; camera: none
    for d in devs.values():
        d["elastic"] = d["name"] in ("Admin Laptop", "Lab Server")
        d["vr"] = "running" if d["name"] == "Admin Laptop" else "none"
        d["vr_host"] = ""


def ev(*ips):
    return {"label": "x", "ips": list(ips), "host_ips": list(ips)}


@mock.patch.object(eppolicy, "_agents", agents)
@mock.patch.object(store, "_endpoint_ips", lambda: {})
class Policy(unittest.TestCase):
    def setUp(self):
        seed()

    def test_unassigned_group_is_fixed_and_holds_new_devices(self):
        """REQ: EP-1"""
        v = eppolicy.view()
        un = [g for g in v["groups"] if g["fixed"]]
        self.assertEqual(len(un), 1)
        self.assertEqual(un[0]["n"], 3)
        with self.assertRaises(ValueError):
            eppolicy.edit("admin", {"action": "delete", "id": 0})
        eppolicy.edit("admin", {"action": "save", "id": 0, "name": "renamed", "descr": "", "review": True, "es": True, "vr": False})
        self.assertEqual(store.ep_groups()[0]["name"], "Unassigned devices")
        # a new device shows up in Unassigned without anyone moving it
        store.registry_save({mac(9): {"mac": mac(9), "name": "New Thing", "ips": ["10.0.7.7"], "first_seen": "2099-01-01T00:00:00Z"}})
        eppolicy.invalidate()
        un = [g for g in eppolicy.view()["groups"] if g["fixed"]][0]
        self.assertIn("New Thing", [d["name"] for d in un["members"]])

    def test_groups_move_and_delete(self):
        """REQ: EP-1"""
        gid = eppolicy.edit("admin", {"action": "save", "name": "Servers", "descr": "lab", "review": True, "es": True, "vr": True})["id"]
        eppolicy.edit("admin", {"action": "move", "id": gid, "devs": [mac(2)]})
        self.assertEqual(store.ep_members(), {mac(2): gid})
        eppolicy.edit("admin", {"action": "delete", "id": gid})
        self.assertEqual(store.ep_members(), {})
        self.assertEqual([g["id"] for g in store.ep_groups()], [0])

    def test_review_off_skips_only_when_every_device_says_so(self):
        """REQ: EP-2"""
        gid = grp("Cameras", False, False, False)
        eppolicy.edit("admin", {"action": "move", "id": gid, "devs": [mac(3)]})
        E = {"a": ev(IPS["camera"]), "b": ev(IPS["camera"], IPS["laptop"]), "c": ev("203.0.113.5")}
        off = eppolicy.review_off(E)
        self.assertEqual(set(off), {"a"})
        self.assertIn("endpoint policy 'P Cameras' (group 'Cameras') set to not review", off["a"])

    def test_vr_only_on_allowed_hosts(self):
        """REQ: EP-3"""
        gid = grp("NoVR", vr=False)
        eppolicy.edit("admin", {"action": "move", "id": gid, "devs": [mac(1)]})
        st = eppolicy.state()
        self.assertFalse(eppolicy.vr_ok({"ips": [IPS["laptop"]], "hostname": "x"}, st))
        self.assertTrue(eppolicy.vr_ok({"ips": [IPS["server"]], "hostname": "y"}, st))

    def test_decisions_say_why(self):
        """REQ: EP-4"""
        d = eppolicy.decide([ev(IPS["laptop"])], CFG)
        self.assertTrue(d["es"]["run"] and d["vr"]["run"])
        d = eppolicy.decide([ev(IPS["camera"])], CFG)
        self.assertTrue(d["es"]["run"])
        self.assertIn("no Elastic Agent on Yard Camera", d["es"]["warn"])
        self.assertFalse(d["vr"]["run"])
        self.assertIn("no Velociraptor agent installed on Yard Camera", d["vr"]["why"])
        gid = grp("Quiet", es=False, vr=False)
        eppolicy.edit("admin", {"action": "move", "id": gid, "devs": [mac(1)]})
        d = eppolicy.decide([ev(IPS["laptop"])], CFG)
        self.assertIn("endpoint policy: 'P Quiet' (group 'Quiet') has Elasticsearch searches off", d["es"]["why"])
        self.assertIn("'P Quiet' (group 'Quiet') has Velociraptor off", d["vr"]["why"])
        d = eppolicy.decide([ev(IPS["laptop"])], {**CFG, "es_queries": {"enabled": False}, "velociraptor": {"enabled": True, "integration": False}})
        self.assertEqual(d["es"]["why"], eppolicy.ES_OFF)
        self.assertEqual(d["vr"]["why"], eppolicy.VR_NOINT)
        self.assertTrue(eppolicy.decide([ev(IPS["server"])], CFG, light=True)["es"]["run"])  # a light member review still runs its own searches
        eppolicy.record(["e1"], d)
        self.assertEqual(eppolicy.decisions(["e1"])["e1"]["es"]["why"], eppolicy.ES_OFF)

    def test_group_warnings_for_missing_agents(self):
        """REQ: EP-5"""
        un = [g for g in eppolicy.view()["groups"] if g["fixed"]][0]
        kinds = {w["kind"]: w for w in un["warn"]}
        self.assertEqual(kinds["vr"]["n"], 2)  # server and camera have no Velociraptor
        self.assertEqual(kinds["es"]["n"], 1)  # camera has no Elastic Agent

    def test_device_known_by_address_shows_host_name(self):
        """A device the registry names only by its address is listed (and searchable) by its endpoint host name.
        REQ: EP-1"""
        store.registry_save({"10.0.8.8": {"name": "10.0.8.8", "ips": ["10.0.8.8"], "first_seen": "2026-01-01T00:00:00Z"}})
        with mock.patch.object(store, "_endpoint_ips", lambda: {"gamebox": "10.0.8.8"}):
            eppolicy.invalidate()
            un = [g for g in eppolicy.view()["groups"] if g["fixed"]][0]
        d = next(x for x in un["members"] if x["key"] == "10.0.8.8")
        self.assertEqual(d["name"], "gamebox")
        js = open(os.path.join(_env.APP, "static", "eppolicy.js")).read()
        self.assertIn("...(d.aka || [])", js)  # other names are in the row's search text
        self.assertIn("ep-gq", js)  # search across every group

    def test_auto_add_rules(self):
        """Host-name rules (with * and ? wildcards) and subnet rules place new devices; host names beat subnets, the
        narrowest subnet wins, devices placed by hand stay put, removing a rule hands its devices back.
        REQ: EP-6"""
        cams = eppolicy.edit("admin", {"action": "save", "name": "Cams", "review": True, "es": True, "vr": False})["id"]
        lan = eppolicy.edit("admin", {"action": "save", "name": "LAN", "review": True, "es": True, "vr": True})["id"]
        srv = eppolicy.edit("admin", {"action": "save", "name": "Srv", "review": True, "es": True, "vr": True})["id"]
        eppolicy.edit("admin", {"action": "rule_add", "id": cams, "kind": "host", "pattern": "Yard*"})
        eppolicy.edit("admin", {"action": "rule_add", "id": lan, "kind": "subnet", "pattern": "10.0.0.0/16"})
        r = eppolicy.edit("admin", {"action": "rule_add", "id": srv, "kind": "subnet", "pattern": "10.0.2.0/24"})["rule"]
        eppolicy.edit("admin", {"action": "move", "id": 0, "devs": [mac(1)]})  # laptop kept in Unassigned by hand
        eppolicy.invalidate()
        st = eppolicy.state()
        self.assertEqual(st["members"][mac(3)], cams)  # host rule beats the /16 subnet
        self.assertEqual(st["members"][mac(2)], srv)  # /24 beats /16
        self.assertEqual(st["members"][mac(1)], 0)  # by hand: no rule moves it
        self.assertEqual(st["via"][mac(3)], "host name yard*")
        store.registry_save({mac(7): {"mac": mac(7), "name": "Garage-Cam 7a:01", "ips": ["10.9.9.9"], "first_seen": "2099-01-01T00:00:00Z"}})
        eppolicy.edit("admin", {"action": "rule_add", "id": cams, "kind": "host", "pattern": "garage-?am"})
        eppolicy.invalidate()
        self.assertEqual(eppolicy.state()["members"][mac(7)], cams)  # ? wildcard, MAC suffix of the name ignored
        eppolicy.edit("admin", {"action": "rule_delete", "rule": r})
        eppolicy.invalidate()
        self.assertEqual(eppolicy.state()["members"][mac(2)], lan)  # handed back: the /16 rule takes it
        eppolicy.edit("admin", {"action": "move", "id": "auto", "devs": [mac(1)]})
        eppolicy.invalidate()
        self.assertEqual(eppolicy.state()["members"][mac(1)], lan)

    def test_rule_validation(self):
        """REQ: EP-6"""
        g = eppolicy.edit("admin", {"action": "save", "name": "G", "review": True, "es": True, "vr": True})["id"]
        for kind, pat in (("host", "*"), ("host", "a  b"), ("host", "x" * 81), ("host", "<x>"), ("subnet", "8.8.8.0/24"), ("subnet", "10.0.0.0/4"),
                          ("subnet", "nope"), ("regex", "x")):
            with self.assertRaises(ValueError, msg=pat):
                eppolicy.edit("admin", {"action": "rule_add", "id": g, "kind": kind, "pattern": pat})
        with self.assertRaises(ValueError):
            eppolicy.edit("admin", {"action": "rule_add", "id": 0, "kind": "host", "pattern": "x*"})
        eppolicy.edit("admin", {"action": "rule_add", "id": g, "kind": "subnet", "pattern": "10.0.3.7/24"})
        self.assertEqual(store.ep_rules()[0]["pattern"], "10.0.3.0/24")
        with self.assertRaises(ValueError):
            eppolicy.edit("admin", {"action": "rule_add", "id": g, "kind": "subnet", "pattern": "10.0.3.0/24"})

    def test_groups_are_device_classes(self):
        """Every device class gets a group (an existing group of the same name is linked); a device with a class joins its
        class's group; moving it changes its class; a new group is a new class; deleting it removes the class.
        REQ: EP-7"""
        camera_class()
        eppolicy.invalidate()
        st = eppolicy.state()
        cls = {g["cls"]: gid for gid, g in st["groups"].items()}
        self.assertTrue({"iot", "camera", "server", "k8s", "infra", "unclassified"} <= set(cls))
        self.assertEqual(st["members"][mac(3)], cls["camera"])  # Yard Camera: class camera -> Cameras
        self.assertEqual(st["via"][mac(3)], "device class camera")
        eppolicy.edit("admin", {"action": "move", "id": cls["iot"], "devs": [mac(3)]})
        eppolicy.invalidate(); eppolicy.state()
        self.assertEqual(store.cfg_load("policy")["device_classes"][mac(3)], "iot")
        eppolicy.edit("admin", {"action": "move", "id": 0, "devs": [mac(3)]})
        eppolicy.invalidate(); eppolicy.state()
        self.assertNotIn(mac(3), store.cfg_load("policy")["device_classes"])
        res = eppolicy.edit("admin", {"action": "save", "name": "Lab gear", "review": True, "es": True, "vr": True, "like": "server"})
        self.assertEqual(res["cls"], "lab-gear")
        import classdefs
        self.assertIn("lab-gear", classdefs.names(store.cfg_load("policy")))
        eppolicy.edit("admin", {"action": "delete", "id": res["id"]})
        self.assertNotIn("lab-gear", classdefs.names(store.cfg_load("policy")))

    def test_policy_alarms_reach_the_class(self):
        """A group's endpoint policy sets its class's alarm switches and its review / Elasticsearch / Velociraptor;
        changing the policy changes every group using it; a policy in use cannot be deleted.
        REQ: EP-8"""
        import classdefs
        camera_class()
        eppolicy.invalidate()
        st = eppolicy.state()
        gid = next(g for g, x in st["groups"].items() if x["cls"] == "camera")
        pid = eppolicy.edit("admin", {"action": "policy_save", "name": "Strict", "descr": "", "review": True, "es": True, "vr": False, "off": ["new-port", "dns-volume"]})["pid"]
        eppolicy.edit("admin", {"action": "save", "id": gid, "name": st["groups"][gid]["name"], "pid": pid})
        eppolicy.invalidate(); st = eppolicy.state()
        d = next(x for x in classdefs.defs(store.cfg_load("policy")) if x["name"] == "camera")
        self.assertEqual(set(d["off"]), {"new-port", "dns-volume"})
        self.assertFalse(st["groups"][gid]["vr"])
        eppolicy.edit("admin", {"action": "policy_save", "pid": pid, "name": "Strict", "review": True, "es": True, "vr": True, "off": []})
        eppolicy.invalidate(); st = eppolicy.state()
        self.assertEqual(next(x for x in classdefs.defs(store.cfg_load("policy")) if x["name"] == "camera")["off"], [])
        self.assertTrue(st["groups"][gid]["vr"])
        with self.assertRaises(ValueError):
            eppolicy.edit("admin", {"action": "policy_delete", "pid": pid})

    def test_sensitivity_sets_thresholds(self):
        """High sensitivity tightens a group's thresholds, low widens them, medium uses the all-devices numbers.
        REQ: EP-9"""
        import extras
        camera_class()
        eppolicy.invalidate()
        st = eppolicy.state()
        gid = next(g for g, x in st["groups"].items() if x["cls"] == "camera")
        name = st["groups"][gid]["name"]
        base = extras.scan_cfg(store.cfg_load("policy"))
        for lv, cmp in (("high", lambda a, b: a < b), ("low", lambda a, b: a > b)):
            eppolicy.edit("admin", {"action": "save", "id": gid, "name": name, "sens": lv})
            eppolicy.invalidate(); eppolicy.state()
            pol = store.cfg_load("policy")
            sc, up, bc = extras.scan_cfg(pol, "camera"), extras.upload_cfg("camera", pol), extras.beacon_cfg(pol, "camera")
            self.assertTrue(cmp(sc["hosts"], base["hosts"]) and cmp(sc["ports"], base["ports"]), lv)
            self.assertTrue(cmp(up["min_mb"], extras.upload_cfg(None, pol)["min_mb"]), lv)
            self.assertTrue(cmp(bc["min_score"], extras.beacon_cfg(pol)["min_score"]), lv)
            self.assertEqual(extras.scan_cfg(pol, "iot")["hosts"], base["hosts"])  # other groups untouched
        b = eppolicy.baseline(gid)
        self.assertEqual(b["group"]["sens"], "low")
        eppolicy.edit("admin", {"action": "save", "id": gid, "name": name, "sens": "medium"})
        eppolicy.invalidate(); eppolicy.state()
        self.assertNotIn("camera", store.cfg_load("policy")["scan_thresholds"].get("by_class") or {})

    def test_suggest_thresholds_per_group(self):
        """Suggested thresholds for one group cover only its class and are written as that class's override.
        REQ: EP-8"""
        import tuning
        r = tuning.recommend(only="camera")
        self.assertEqual(r["class"], "camera")
        self.assertTrue(all(x["id"].endswith("@camera") for x in r["recommendations"]))
        self.assertFalse(any(x["id"].startswith(("fan_out", "failed_conns", "dns_volume")) for x in r["recommendations"]))

    def test_policy_and_site_is_gone(self):
        """No Policy and Site menu entry; its documents are tabs of Endpoint policy and #/settings redirects there.
        REQ: EP-7"""
        st = os.path.join(_env.APP, "static")
        html = open(os.path.join(st, "index.html")).read()
        self.assertNotIn('data-r="settings"', html)
        self.assertNotIn("Policy and Site", html)
        js = open(os.path.join(st, "settings.js")).read()
        self.assertIn('location.replace("#/eppolicy/"', js)
        self.assertIn("window.renderSettings", open(os.path.join(st, "eppolicy.js")).read())
        for f in os.listdir(st):
            if f.endswith((".js", ".html")):
                self.assertNotIn('href="#/settings', open(os.path.join(st, f)).read(), f)

    def test_input_validation(self):
        """REQ: EP-5"""
        bad = [{"action": "save", "name": "<script>", "review": True, "es": True, "vr": True},
               {"action": "save", "name": "ok", "pid": 999}, {"action": "save", "name": "ok", "sens": "extreme"},
               {"action": "policy_save", "name": "ok", "review": "yes", "es": True, "vr": True, "off": []},
               {"action": "policy_save", "name": "ok", "review": True, "es": True, "vr": True, "off": ["not-an-alarm"]},
               {"action": "save", "name": "ok", "descr": "x" * 301, "review": True, "es": True, "vr": True},
               {"action": "move", "id": 0, "devs": ["not-a-device"]},
               {"action": "move", "id": 99, "devs": [mac(1)]},
               {"action": "delete", "id": 99}, {"action": "delete", "id": True}, {"action": "nope"}]
        for b in bad:
            with self.assertRaises(ValueError, msg=b):
                eppolicy.edit("admin", b)
        eppolicy.edit("admin", {"action": "save", "name": "Dup", "review": True, "es": True, "vr": True})
        with self.assertRaises(ValueError):
            eppolicy.edit("admin", {"action": "save", "name": "dup", "review": True, "es": True, "vr": True})


class EpHelpTest(unittest.TestCase):
    def test_every_option_has_a_source_bubble(self):
        """Every endpoint-policy switch, device-group option, alarm group and alarm has a ? bubble saying what it is, what
        generates the event and how it reaches Syn; the pages render the ? icons.
        REQ: EP-10"""
        import re, classdefs
        st = os.path.join(_env.APP, "static")
        js = open(os.path.join(st, "ephelp.js")).read()
        keys = set(re.findall(r'^\s*"?([a-z]:[^"]+|[a-z]+)"?: \{ (?:t|what): ', js, re.M))
        want = {"review", "es", "vr", "alarms", "policy", "sens", "like", "thresholds", "tune", "rules", "agents", "placed"}
        want |= {"a:" + a[0] for a in classdefs.ALARMS} | {"g:" + a[2] for a in classdefs.ALARMS}
        self.assertEqual(want - keys, set())
        for k in want:  # each entry explains generation and the path to Syn
            start = js.index(f'"{k}": {{' if ":" in k else f"    {k}: {{")
            body = js[start:js.index(" },\n", start)]
            self.assertIn("gen: ", body, k)
            self.assertIn("path: ", body, k)
        pg = open(os.path.join(st, "eppolicy.js")).read()
        for k in ('"a:" + a.id', '"g:" + gr', '"alarms"', '"policy"', '"sens"', '"rules"', '"agents"'):
            self.assertIn(f"window.epQ?.({k})", pg)
        self.assertLess(open(os.path.join(st, "index.html")).read().index("/ephelp.js"),
                        open(os.path.join(st, "index.html")).read().index("/eppolicy.js"))
        self.assertIn("esc(x[f])", js)  # bubble text is escaped


if __name__ == "__main__":
    unittest.main()
