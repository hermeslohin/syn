"""Endpoint policy (REQ EP-1..EP-5): groups of devices and how closely Syn looks at each group's events.

A group sets three switches for the events of its devices:
  review - send the events to the event reviewer at all (off: "Not reviewed: endpoint policy ...")
  es     - the event reviewer may search Elasticsearch for them
  vr     - Syn may collect host state from the device's Velociraptor agent
Devices in no group (new ones included) follow the fixed "Unassigned devices" group (store.EP_UNASSIGNED).

An event's devices are the internal addresses it names (host_ips, else ips). When an event names several devices, the
closest scrutiny wins for review and Elasticsearch (one device that needs a review is enough); Velociraptor is decided per
host, so a host whose group has it off is never collected from. Events that name no internal device follow no group.
Every review records why Elasticsearch / Velociraptor did or did not run (store.ep_decisions), shown on the event.

Admins edit (server.py ADMIN_POST /api/eppolicy); admins and network defenders read; plain users get nothing.
Stored only in netmon.db (ep_groups, ep_members, ep_decisions)."""
import collections
import fnmatch
import ipaddress
import re
import sys
import threading
import time

import store

UNASSIGNED = store.EP_UNASSIGNED
TTL = 60  # seconds the device / group / agent map is reused by the event passes
NEW_S = 7 * 86400  # a device first seen this recently is marked "new"
NAME_RE = re.compile(r"[\w .,:()+&/'-]{1,60}")
HOST_RE = re.compile(r"[\w.*?-]+(?: [\w.*?-]+)*")  # host-name rule: letters, digits, _ . -, single spaces (device names have them) and the wildcards * ?
MAX_RULES = 100  # per group
_IP = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_lock = threading.Lock()
_cache = {"t": 0.0, "v": None}

ES_OFF = "Elasticsearch searches are off for the event reviewer (AI pipeline configuration)"
VR_OFF = "Velociraptor host look-ups are off for the event reviewer (AI pipeline configuration)"
VR_NOINT = "the Velociraptor integration is not set up (Configuration > Integrations)"
LIGHT = "light member review: it used the searches of its group's main review"


def invalidate():
    with _lock:
        _cache.update(t=0.0, v=None)


def _short(n):
    n = str(n or "").strip().lower()
    return "" if not n or _IP.fullmatch(n) else n.split(".")[0]


def internal(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_multicast)


def _ts(v):
    if isinstance(v, (int, float)):
        return float(v)
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def devices():
    """Every known device: the registry (key = MAC) plus endpoint hosts it lacks (key host:<name>)."""
    reg = store.registry_load()
    out = {}
    for k, d in reg.items():
        out[k] = {"key": k, "name": str(d.get("name") or d.get("hostname") or k), "hostname": str(d.get("hostname") or ""),
                  "mac": str(d.get("mac") or ""), "ips": [str(x) for x in d.get("ips") or []], "oui": str(d.get("oui") or ""),
                  "first_seen": _ts(d.get("first_seen")), "last_seen": _ts(d.get("last_seen")), "known": bool(d.get("known")), "hosts": []}
    byip = {ip: k for k, d in out.items() for ip in d["ips"]}
    try:
        eps = store._endpoint_ips()
    except Exception:  # noqa: BLE001 - site settings unreadable: registry only
        eps = {}
    for h, ip in eps.items():
        if ip in byip:
            out[byip[ip]]["hosts"].append(h)
        else:
            k = "host:" + h.lower()
            out[k] = {"key": k, "name": h, "hostname": h, "mac": "", "ips": [ip] if ip else [], "oui": "", "first_seen": None,
                      "last_seen": None, "known": True, "hosts": [h]}
    return out


def _agents(devs):
    """Adds elastic (True / False / None = Fleet list unknown) and vr (running / offline / none) to every device."""
    fleet, cl = None, []
    try:
        import corr_llm
        fleet = corr_llm.fleet_hosts()
        if corr_llm.config()["velociraptor"]["integration"]:
            cl = corr_llm._vr_clients() or []
    except Exception as e:  # noqa: BLE001 - agent state unknown: shown as unknown, never guessed
        print(f"eppolicy: agent lists unavailable: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
    for d in devs.values():
        names = {_short(x) for x in (d["name"], d["hostname"], *d["hosts"])} - {""}
        d["elastic"] = None if fleet is None else bool(names & set(fleet))
        m = [c for c in cl if set(c.get("ips") or []) & set(d["ips"]) or (c.get("short") and c["short"] in names)]
        d["vr"] = "running" if any(c.get("online") is True for c in m) else ("offline" if m else "none")
        d["vr_host"] = next((c.get("hostname") for c in m), "")


def state(force=False):
    """{groups {gid: group}, members {key: gid}, devs {key: device}, byip {ip: key}, byname {short: key}} (cached TTL)."""
    with _lock:
        if not force and _cache["v"] is not None and time.time() - _cache["t"] < TTL:
            return _cache["v"]
    G = {g["id"]: g for g in store.ep_groups()}
    D = devices()
    _agents(D)
    for d in D.values():  # a device the registry knows only by address shows its host name (endpoint / Velociraptor)
        if not d["name"] or _IP.fullmatch(d["name"]) or d["name"] == d["mac"]:
            d["name"] = next((x for x in (d["hostname"], *d["hosts"], d.get("vr_host")) if x and not _IP.fullmatch(x)), d["name"])
    byip, byname = {}, {}
    for k, d in D.items():
        for ip in d["ips"]:
            byip.setdefault(ip, k)
        for n in {_short(x) for x in (d["name"], d["hostname"], *d["hosts"])} - {""}:
            byname.setdefault(n, k)
    pol = None
    try:
        pol = store.cfg_load("policy") or {}
        if ensure_class_groups(G, pol):
            G = {g["id"]: g for g in store.ep_groups()}
        if ensure_policies(G, pol):
            G = {g["id"]: g for g in store.ep_groups()}
        pol = sync_policies(G, pol)
    except Exception as e:  # noqa: BLE001 - the classes are re-linked next refresh
        print(f"eppolicy: device classes not linked: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
    R = [r for r in store.ep_rules() if r["gid"] in G]
    try:
        auto_place(D, R, pol, G)
    except Exception as e:  # noqa: BLE001 - placement retried next refresh; devices stay where they are
        print(f"eppolicy: auto-add rules not applied: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
    MD = store.ep_members(detail=True)
    if pol is not None:
        try:
            sync_classes(D, MD, G, pol)
        except Exception as e:  # noqa: BLE001
            print(f"eppolicy: device classes not synced: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
    v = {"groups": G, "members": {k: x[0] for k, x in MD.items() if x[0] in G}, "via": {k: x[1] for k, x in MD.items()},
         "rules": R, "devs": D, "byip": byip, "byname": byname}
    with _lock:
        _cache.update(t=time.time(), v=v)
    return v


def names_of(d):
    """Every name a device goes by, lower-case: registry name (without the ' ab:cd' MAC suffix), DHCP host name,
    endpoint host names and the Velociraptor host name."""
    out = set()
    for x in (d["name"], d["hostname"], *d["hosts"], d.get("vr_host")):
        x = str(x or "").strip().lower()
        if x and not _IP.fullmatch(x):
            out.add(x)
            out.add(re.sub(r"\s+[0-9a-f]{2}:[0-9a-f]{2}$", "", x))
            out.add(x.split(".")[0])
    return out - {""}


def rule_match(d, rules):
    """The auto-add rule that takes device d, or None. Host-name rules beat subnet rules; among subnets the narrowest
    wins; then the oldest group."""
    names, best = names_of(d), None
    for r in rules:
        if r["kind"] == "host":
            if any(fnmatch.fnmatchcase(n, r["pattern"].lower()) for n in names):
                rank = (0, 0, r["gid"])
            else:
                continue
        else:
            try:
                net = ipaddress.ip_network(r["pattern"], strict=False)
            except ValueError:
                continue
            if not any(_in(ip, net) for ip in d["ips"]):
                continue
            rank = (1, -net.prefixlen, r["gid"])
        if best is None or rank < best[0]:
            best = (rank, r)
    return best[1] if best else None


def _in(ip, net):
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def rule_text(r):
    return f"{'host name' if r['kind'] == 'host' else 'subnet'} {r['pattern']}"


def _class_of_dev(pol, k, d):
    import classdefs
    for mac, ip in ((d["mac"] or k, None), *((None, ip) for ip in d["ips"]), (k, k)):
        c = classdefs.class_of(pol, ip, mac)
        if c != classdefs.UNCLASSIFIED:
            return c
    return classdefs.UNCLASSIFIED


def auto_place(D, rules, pol=None, G=None):
    """Devices not placed yet (new ones, or handed back to the rules) join: the group of the device class Syn already
    has for them (policy.device_classes: UniFi discovery, older settings), else the group whose auto-add rule matches."""
    cmap = {g["cls"]: gid for gid, g in (G or {}).items() if g.get("cls") and gid != UNASSIGNED}
    if not rules and not (pol and cmap):
        return 0
    placed = store.ep_members()
    rows = []
    for k, d in D.items():
        if k in placed:
            continue
        c = _class_of_dev(pol, k, d) if pol and cmap else None
        if c in cmap:
            rows.append((k, cmap[c], f"device class {c}"))
            continue
        r = rule_match(d, rules)
        if r:
            rows.append((k, r["gid"], rule_text(r)))
    if rows:
        store.ep_auto_place(rows)
        print(f"eppolicy: auto-add rules placed {len(rows)} device(s)", file=sys.stderr)
    return len(rows)


# ------------------------------------------------------------------ groups ARE the device classes (policy.class_defs)
NICE = {"iot": "IoT", "camera": "Cameras", "media": "Media", "game": "Games", "personal": "Personal devices", "work": "Work",
        "server": "Servers", "k8s": "Kubernetes", "infra": "Network infrastructure"}


def slug(name):
    s_ = re.sub(r"[^a-z0-9_-]+", "-", str(name or "").strip().lower()).strip("-_")[:32]
    return s_ if s_ and s_[0].isalnum() else ("g-" + s_)[:32]


ALIASES = {"infra": ("network",), "personal": ("devices",)}  # older group names that already mean the class


def ensure_class_groups(G, pol):
    """Every defined device class has its group: a group of the same name is linked, else one is created (never more
    than one per class). Devices an earlier categorization put in another class's group move to their class's group.
    True when anything changed."""
    import classdefs
    have = {g["cls"] for g in G.values() if g.get("cls")}
    names = {g["name"].lower() for g in G.values()}
    changed = False
    for c in classdefs.names(pol):
        if c in have:
            continue
        nm = NICE.get(c, c.replace("-", " ").replace("_", " ").title())
        link = next((gid for gid, g in G.items() if gid != UNASSIGNED and not g.get("cls")
                     and g["name"].lower() in {nm.lower(), c, *ALIASES.get(c, ())}), None)
        if link is not None:
            store.ep_group_set_cls(link, c)
            G[link]["cls"] = c
            changed = True
            continue
        while nm.lower() in names:
            nm += " (class)"
        gid = store.ep_group_save(None, nm, f"Devices of class '{c}'.", True, True, True, "syn")
        store.ep_group_set_cls(gid, c)
        G[gid] = {"id": gid, "name": nm, "cls": c}
        names.add(nm.lower())
        changed = True
    cmap = {g["cls"]: gid for gid, g in G.items() if g.get("cls") and gid != UNASSIGNED}
    move = collections.defaultdict(list)
    for k, (gid, via, _) in store.ep_members(detail=True).items():
        m = re.fullmatch(r"categorized: device class (\S+)", via or "")
        if m and m.group(1) in cmap and cmap[m.group(1)] != gid:
            move[m.group(1)].append(k)
    for c, ks in move.items():
        store.ep_move(ks, cmap[c], "syn", via=f"device class {c}")
        changed = True
    for gid, g in G.items():  # a class removed elsewhere: its group stays, without a class (devices become unclassified)
        if gid != UNASSIGNED and g.get("cls") and g["cls"] not in classdefs.names(pol):
            store.ep_group_set_cls(gid, None)
            changed = True
    return changed


def sync_classes(D, MD, G, pol):
    """Write the groups back as policy.device_classes, so every detection that works per device class (alarm switches,
    thresholds, allow rules) follows the group a device is in. A device kept in Unassigned is unclassified; devices not
    placed and keys Syn knows no device for are left as they are. Saves only when something changed."""
    import classdefs
    dc = {k: v for k, v in (pol.get("device_classes") or {}).items()}
    new = dict(dc)
    known = set(classdefs.names(pol))
    for k, d in D.items():
        x = MD.get(k)
        if x is None:
            continue
        cls = (G.get(x[0]) or {}).get("cls")
        aliases = ({d["mac"].lower()} if d["mac"] else set()) | set(d["ips"])
        aliases = {a for a in aliases if a and a != k and a not in D}
        if cls and cls in known:
            new[k] = cls
            for a in aliases:
                new.pop(a, None)
        else:
            for a in aliases | {k}:
                new.pop(a, None)
    if new != dc:
        store.cfg_save("policy", {**pol, "device_classes": new})
        print(f"eppolicy: device classes synced from the groups ({sum(1 for k in new if dc.get(k) != new[k])} set, "
              f"{sum(1 for k in dc if k not in new)} cleared)", file=sys.stderr)
        return True
    return False


def group_of(st, key):
    return st["groups"].get(st["members"].get(key, UNASSIGNED)) or st["groups"][UNASSIGNED]


def event_devices(evs, st=None):
    """[(device or None, ip, group)] for the internal addresses these events name (an unknown address = Unassigned)."""
    st = st or state()
    out, seen = [], set()
    for e in evs:
        for ip in (e.get("host_ips") or e.get("ips") or []):
            if not internal(ip):
                continue
            k = st["byip"].get(str(ip))
            if (k or ip) in seen:
                continue
            seen.add(k or ip)
            out.append((st["devs"].get(k) if k else None, str(ip), group_of(st, k) if k else st["groups"][UNASSIGNED]))
    return out


def _gnames(gs):
    """'Policy' (group 'A', 'B') - the endpoint policies behind these groups and the groups."""
    by = {}
    for g in gs:
        by.setdefault(g.get("policy") or "", set()).add(g["name"])
    names = sorted(f"'{p_}' (group {', '.join(repr(n) for n in sorted(ns))})" if p_ else ", ".join(repr(n) for n in sorted(ns)) for p_, ns in by.items())
    return ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")


def review_off(E, st=None):
    """{eid: reason} for the events whose every device is in a group with review off (never sent to the reviewer)."""
    st = st or state()
    if all(g["review"] for g in st["groups"].values()):
        return {}
    out = {}
    for m, e in E.items():
        dv = event_devices([e], st)
        if dv and not any(g["review"] for _, _, g in dv):
            out[m] = f"endpoint policy {_gnames(g for _, _, g in dv)} set to not review"
    return out


def vr_ok(client, st=None):
    """May Syn collect from this Velociraptor client? Its device's group (by address, else host name) decides."""
    st = st or state()
    k = next((st["byip"][ip] for ip in client.get("ips") or [] if ip in st["byip"]), None) or st["byname"].get(_short(client.get("hostname")))
    g = group_of(st, k) if k else st["groups"][UNASSIGNED]
    return bool(g["vr"])


def _dname(d, ip):
    return f"{d['name']} ({ip})" if d and d["name"] != ip else ip


def _list(xs, n=5):
    xs = list(dict.fromkeys(xs))
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def decide(evs, cfg=None, light=False, st=None):
    """What the policy allows for one review of these events (the anchor and its group) and why:
    {devices, groups, review, es: {run, why, warn}, vr: {run, why, warn, hosts}}. cfg = corr_llm.config()."""
    st = st or state()
    cfg = cfg or {}
    dv = event_devices(evs, st)
    rv = [x for x in dv if x[2]["review"]]
    out = {"groups": sorted({g["name"] for _, _, g in dv}),
           "devices": [{"name": d["name"] if d else ip, "ip": ip, "group": g["name"], "elastic": d["elastic"] if d else False,
                        "vr": d["vr"] if d else "none", "new": bool(d and d["first_seen"] and time.time() - d["first_seen"] < NEW_S) or d is None}
                       for d, ip, g in dv[:20]],
           "review": bool(rv) or not dv}
    es_cfg, vr_cfg = cfg.get("es_queries") or {}, cfg.get("velociraptor") or {}
    # Elasticsearch: one reviewed device whose group allows it is enough
    es_ok = [x for x in rv if x[2]["es"]]
    if not es_cfg.get("enabled", True):
        es = {"run": False, "why": ES_OFF}
    elif light:
        es = {"run": False, "why": LIGHT}
    elif dv and not es_ok:
        es = {"run": False, "why": f"endpoint policy: {_gnames(g for _, _, g in rv or dv)} has Elasticsearch searches off"}
    else:
        noag = [_dname(d, ip) for d, ip, g in es_ok if not (d and d["elastic"])]
        es = {"run": True, "why": "", "warn": (f"no Elastic Agent on {_list(noag)}: only network logs (Zeek, Suricata, firewall) "
                                               "can be searched for them, no host logs") if noag else ""}
    out["es"] = es
    # Velociraptor: decided per host
    if not vr_cfg.get("enabled", True):
        vr = {"run": False, "why": VR_OFF}
    elif not vr_cfg.get("integration", True):
        vr = {"run": False, "why": VR_NOINT}
    elif not dv:
        vr = {"run": True, "why": "", "warn": "", "hosts": []}  # no internal device: hosts named in the text may still be asked
    else:
        off = [x for x in dv if not x[2]["vr"]]
        ok = [x for x in dv if x[2]["vr"]]
        run = [_dname(d, ip) for d, ip, g in ok if d and d["vr"] == "running"]
        none = [_dname(d, ip) for d, ip, g in ok if not d or d["vr"] == "none"]
        down = [_dname(d, ip) for d, ip, g in ok if d and d["vr"] == "offline"]
        parts = ([f"endpoint policy: {_gnames(g for _, _, g in off)} has Velociraptor off ({_list(_dname(d, ip) for d, ip, _ in off)})"] if off else []) \
            + ([f"no Velociraptor agent installed on {_list(none)}"] if none else []) + ([f"the Velociraptor agent is not running on {_list(down)}"] if down else [])
        vr = {"run": bool(run), "hosts": run, "why": "" if run else "; ".join(parts), "warn": "; ".join(parts) if run else ""}
    out["vr"] = vr
    return out


def record(eids, doc):
    try:
        store.ep_decision_put([(str(e), doc) for e in eids if e])
    except Exception as e:  # noqa: BLE001 - the explanation is optional, the review is not
        print(f"eppolicy: decision not recorded: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)


def decisions(eids):
    try:
        return store.ep_decision_get(eids)
    except Exception as e:  # noqa: BLE001
        print(f"eppolicy: decisions unavailable: {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
        return {}


# ------------------------------------------------------------------ page + edits
def view():
    st = state(force=True)
    now = time.time()
    try:
        import corr_llm
        cfg = corr_llm.config()
        es_on, vr = bool(cfg["es_queries"]["enabled"]), cfg["velociraptor"]
    except Exception:  # noqa: BLE001
        es_on, vr = None, {}
    import classdefs
    try:
        likes = {d["name"]: d["like"] for d in classdefs.defs(store.cfg_load("policy") or {})}
    except Exception:  # noqa: BLE001
        likes = {}
    best = collections.Counter()  # devices each rule would pick (whatever group they are in now)
    for d in st["devs"].values():
        r = rule_match(d, st["rules"])
        if r:
            best[r["id"]] += 1
    groups = []
    for gid, g in sorted(st["groups"].items(), key=lambda x: (x[0] != UNASSIGNED, x[1]["name"].lower())):
        mem = [{**{k: d[k] for k in ("key", "name", "mac", "ips", "oui", "first_seen", "last_seen", "elastic", "vr", "vr_host")},
                "via": st["via"].get(k, None),
                "aka": sorted({x for x in (d["hostname"], *d["hosts"], d["vr_host"]) if x and x.lower() != d["name"].lower()})[:6],
                "new": bool(d["first_seen"] and now - d["first_seen"] < NEW_S)}
               for k, d in st["devs"].items() if st["members"].get(k, UNASSIGNED) == gid]
        mem.sort(key=lambda d: (not d["new"], d["name"].lower()))
        warn = []
        if g["vr"]:
            nv = [d["name"] for d in mem if d["vr"] != "running"]
            if nv:
                warn.append({"kind": "vr", "n": len(nv), "names": nv[:50],
                             "text": f"Velociraptor is on, but {len(nv)} of {len(mem)} devices have no running Velociraptor agent: host look-ups cannot run on them."})
        if g["es"]:
            ne = [d["name"] for d in mem if d["elastic"] is False]
            if ne:
                warn.append({"kind": "es", "n": len(ne), "names": ne[:50],
                             "text": f"Elasticsearch is on, but {len(ne)} of {len(mem)} devices have no Elastic Agent: only their network logs (Zeek, Suricata, firewall) can be searched, no host logs."})
        rl = [{**r, "n": sum(1 for d in mem if d["via"] == rule_text(r)), "matches": best[r["id"]]} for r in st["rules"] if r["gid"] == gid]
        groups.append({**g, "like": likes.get(g.get("cls")), "fixed": gid == UNASSIGNED, "members": mem, "rules": rl, "n": len(mem), "n_new": sum(d["new"] for d in mem), "warn": warn})
    return {"groups": groups, "es_enabled": es_on, "vr_enabled": bool(vr.get("enabled")), "vr_integration": bool(vr.get("integration")),
            "devices": len(st["devs"]), "new_days": NEW_S // 86400, "levels": list(SENS_LEVELS),
            "policies": [{**p_, "groups": [g["name"] for g in groups if g.get("pid") == p_["id"]],
                          "devices": sum(g["n"] for g in groups if g.get("pid") == p_["id"])} for p_ in store.ep_policies()],
            "alarms": classdefs.catalogue(), "builtin": list(classdefs.BUILTIN)}


def _gid(v):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ValueError("id must be a group number")
    return v


# ------------------------------------------------------------------ baseline: the group's class settings (formerly Policy and Site)
def _sections(pol):
    import extras
    return {"upload_spike": ("Upload spike", extras._spike_section_cfg("upload_spike", pol=pol)),
            "volume_spike": ("Volume spike", extras._spike_section_cfg("volume_spike", pol=pol)),
            "scan_thresholds": ("Internal scan", extras.scan_cfg(pol)),
            "beacon": ("Beaconing", extras.beacon_cfg(pol))}


def baseline(gid):
    """The group's thresholds: per section the all-devices numbers and the group's (from its sensitivity, or its own
    tuned numbers when 'custom')."""
    import extras
    g = next((x for x in store.ep_groups() if x["id"] == gid), None)
    if not g:
        raise ValueError("no such group")
    if not g.get("cls"):
        raise ValueError("this group has no device class yet; reload the page")
    pol = store.cfg_load("policy") or {}
    secs = []
    for sid, (label, base) in _sections(pol).items():
        applies, ov = extras.class_scope(pol.get(sid) or {}, g["cls"])
        secs.append({"id": sid, "label": label, "applies": applies, "fields": list(extras.SCOPE_FIELDS[sid]),
                     "base": {f: base.get(f) for f in extras.SCOPE_FIELDS[sid]}, "override": {k: v for k, v in ov.items() if k in extras.SCOPE_FIELDS[sid]},
                     "preview": {lv: sens_override(sid, base, lv) for lv in SENS_LEVELS}})
    return {"group": {"id": gid, "name": g["name"], "cls": g["cls"], "sens": g["sens"]}, "sections": secs, "levels": list(SENS_LEVELS)}


# ------------------------------------------------------------------ endpoint policies (reusable: scrutiny + alarm switches)
PNAME_RE = NAME_RE


def _policy_save(user, body):
    import classdefs
    pid = None if body.get("pid") is None else _gid(body.get("pid"))
    name = str(body.get("name") or "").strip()
    descr = re.sub(r"\s+", " ", str(body.get("descr") or "")).strip()
    if not PNAME_RE.fullmatch(name):
        raise ValueError("name: 1-60 letters, digits, spaces or . , : ( ) + & / ' -")
    if len(descr) > 300:
        raise ValueError("description: at most 300 characters")
    if not all(isinstance(body.get(k), bool) for k in ("review", "es", "vr")):
        raise ValueError("review, es and vr must be true or false")
    off = body.get("off")
    if not isinstance(off, list) or any(k not in classdefs.ALARM_IDS for k in off):
        raise ValueError("off must be a list of alarm kinds")
    if any(p_["name"].lower() == name.lower() and p_["id"] != pid for p_ in store.ep_policies()):
        raise ValueError("a policy with that name already exists")
    try:
        pid = store.ep_policy_save(pid, name, descr, body["review"], body["es"], body["vr"], [k for k in off], user)
    except KeyError:
        raise ValueError("no such policy") from None
    return {"pid": pid}


def ensure_policies(G, pol):
    """First run: one endpoint policy per distinct (review, Elasticsearch, Velociraptor, alarm switches) the groups had,
    each group following its own. Later: a group without a policy (a class group just created) follows Unassigned's."""
    import classdefs
    P = store.ep_policies()
    changed = False
    if not P:
        offs = {d["name"]: sorted(d["off"]) for d in classdefs.defs(pol)}
        combos = {}
        for gid, g in sorted(G.items()):
            key = (g["review"], g["es"], g["vr"], tuple(offs.get(g.get("cls"), [])))
            combos.setdefault(key, []).append(gid)
        for n, (key, gids) in enumerate(sorted(combos.items(), key=lambda kv: -len(kv[1])), 1):
            rv, es, vr, off = key
            nm = ("Standard" if vr else "Standard, no agents") if off else ("Learned destinations" + ("" if vr else ", no agents"))
            while any(p_["name"] == nm for p_ in store.ep_policies()):
                nm += f" {n}"
            pid = store.ep_policy_save(None, nm, "Created from the groups' earlier settings.", rv, es, vr, list(off), "syn")
            for gid in gids:
                store.ep_group_set(gid, pid=pid)
        return True
    dflt = (G.get(UNASSIGNED) or {}).get("pid") or P[0]["id"]
    for gid, g in G.items():
        if g.get("pid") is None or g.get("policy") is None:
            store.ep_group_set(gid, pid=dflt)
            changed = True
    return changed


SENS_LEVELS = ("high", "medium", "low")
# per field: (high multiplier, low multiplier, lower bound, upper bound, integer?) - high = tighter (alarms sooner)
_SENS = {
    "min_mb": (0.5, 2.0, 1, None, False), "times_normal": (0.7, 1.5, 1.5, None, False), "mad_factor": (0.7, 1.5, 2, None, False),
    "hosts": (0.5, 2.0, 3, None, True), "ports": (0.5, 2.0, 5, None, True),
    "min_conns": (0.5, 2.0, 8, None, True), "min_intervals": (0.6, 1.5, 4, None, True), "min_coverage": (0.75, 1.25, 0.1, 1.0, False),
}
_SCORE = {"high": -0.1, "low": 0.05}  # beacon scores (0..1): added, kept within 0.5..0.99


def sens_override(sid, base, level):
    """The by_class numbers a sensitivity level gives a section, derived from its all-devices numbers ({} = medium)."""
    import extras
    if level not in ("high", "low"):
        return {}
    out = {}
    for f in extras.SCOPE_FIELDS[sid]:
        v = base.get(f)
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            continue
        if f in ("min_score", "unlabelled_min_score"):
            out[f] = round(min(0.99, max(0.5, v + _SCORE[level])), 2)
        elif f in _SENS:
            hi, lo, lb, ub, integer = _SENS[f]
            x = v * (hi if level == "high" else lo)
            x = max(lb, x) if lb is not None else x
            x = min(ub, x) if ub is not None else x
            out[f] = int(round(x)) if integer else round(x, 2)
    return out


def sync_policies(G, pol):
    """Write each group's endpoint policy (alarm switches) and sensitivity (threshold overrides) into its device class
    (policy.class_defs off, <section>.by_class) - the detections read those. Saves only on a change; returns the policy."""
    import classdefs
    P = {p_["id"]: p_ for p_ in store.ep_policies()}
    new = pol
    defs = {d["name"]: d for d in classdefs.defs(pol)}
    for gid, g in G.items():
        cls, p_ = g.get("cls"), P.get(g.get("pid"))
        if not cls or cls not in defs or not p_:
            continue
        want = [a[0] for a in classdefs.ALARMS if a[0] in set(p_["off"])]
        if sorted(defs[cls]["off"]) != sorted(want):
            new = classdefs.update(new, cls, None, want)
            defs = {d["name"]: d for d in classdefs.defs(new)}
    secs = _sections(new)
    for gid, g in G.items():
        cls, lv = g.get("cls"), g.get("sens") or "medium"
        if not cls or lv == "custom":
            continue
        for sid, (_, base) in secs.items():
            sec = dict(new.get(sid) or {})
            bc = dict(sec.get("by_class") or {})
            want = sens_override(sid, base, lv)
            if (bc.get(cls) or {}) != want:
                if want:
                    bc[cls] = want
                else:
                    bc.pop(cls, None)
                sec["by_class"] = bc
                sec.setdefault("classes", [])
                new = {**new, sid: sec}
    if new is not pol:
        store.cfg_save("policy", new)
        print("eppolicy: endpoint policies / sensitivities written to the device classes", file=sys.stderr)
    return new


def _unclass(keys):
    """Devices handed back to the auto-add rules lose the class their old group gave them (else the class would put
    them straight back)."""
    D = devices()
    drop = set()
    for k in keys:
        d = D.get(k) or {}
        drop |= {k, *(d.get("ips") or []), *([d["mac"].lower()] if d.get("mac") else [])}
    pol = store.cfg_load("policy") or {}
    dc = pol.get("device_classes") or {}
    new = {k: v for k, v in dc.items() if k not in drop}
    if new != dc:
        store.cfg_save("policy", {**pol, "device_classes": new})


def check_rule(kind, pat):
    """Validated, normalized pattern of an auto-add rule (ValueError when invalid)."""
    if kind == "host":
        if len(pat) > 80 or not HOST_RE.fullmatch(pat) or not re.search(r"[\w-]", pat.replace("*", "").replace("?", "")):
            raise ValueError("host name: 1-80 letters, digits, _ . - and single spaces, with * and ? wildcards, and at least one letter or digit")
        return pat.lower()
    if kind == "subnet":
        try:
            net = ipaddress.ip_network(pat, strict=False)
        except ValueError:
            raise ValueError("subnet: an address range like 172.16.30.0/24") from None
        if net.version != 4 or not net.is_private or net.prefixlen < 8:
            raise ValueError("subnet: a private IPv4 range of /8 or narrower")
        return str(net)
    raise ValueError("kind must be host or subnet")


def edit(user, body, validate=None):
    """POST /api/eppolicy: {action: save, id?, name, descr, review, es, vr} | {action: delete, id} | {action: move, id, devs: [...]}."""
    a = body.get("action")
    if a == "save":
        gid = None if body.get("id") is None else _gid(body.get("id"))
        name = str(body.get("name") or "").strip()
        descr = re.sub(r"\s+", " ", str(body.get("descr") or "")).strip()
        if gid != UNASSIGNED and not NAME_RE.fullmatch(name):
            raise ValueError("name: 1-60 letters, digits, spaces or . , : ( ) + & / ' -")
        if len(descr) > 300:
            raise ValueError("description: at most 300 characters")
        pid, sens = body.get("pid"), body.get("sens", "medium")
        pols = {p_["id"]: p_ for p_ in store.ep_policies()}
        if pid is None and gid is None:
            pid = (next((g for g in store.ep_groups() if g["id"] == UNASSIGNED), {}) or {}).get("pid")
        if pid is not None and (isinstance(pid, bool) or pid not in pols):
            raise ValueError("choose one of the endpoint policies")
        if sens not in SENS_LEVELS + ("custom",):
            raise ValueError("sensitivity must be high, medium or low")
        if gid is None and any(g["name"].lower() == name.lower() for g in store.ep_groups()):
            raise ValueError("a group with that name already exists")
        new_cls = None
        if gid is None:  # a new group is a new device class too (policy.class_defs), behaving like a built-in class
            import classdefs
            like_ = body.get("like") or "iot"
            if like_ not in classdefs.BUILTIN:
                raise ValueError(f"behaves like must be one of {', '.join(classdefs.BUILTIN)}")
            pol = store.cfg_load("policy") or {}
            have = {d["name"] for d in classdefs.defs(pol)}
            new_cls = slug(name)
            if new_cls in have or new_cls == classdefs.UNCLASSIFIED:
                n = 2
                while f"{new_cls[:28]}-{n}" in have:
                    n += 1
                new_cls = f"{new_cls[:28]}-{n}"
            pol = classdefs.add(pol, new_cls, like_)
            bad = validate("policy", pol) if validate else classdefs.valid_defs(pol["class_defs"])
            if bad:
                raise ValueError(bad)
        try:
            cur = next((g for g in store.ep_groups() if g["id"] == gid), None) if gid is not None else None
            if gid is not None and not cur:
                raise KeyError(gid)
            gid = store.ep_group_save(gid, name, descr, True, True, True, user)
            store.ep_group_set(gid, **({"pid": pid} if pid is not None else {}),
                               **({"sens": sens} if "sens" in body or not cur else {}))
        except KeyError:
            raise ValueError("no such group") from None
        if new_cls:
            store.cfg_save("policy", pol)
            store.ep_group_set_cls(gid, new_cls)
        res = {"id": gid, **({"cls": new_cls} if new_cls else {})}
    elif a == "delete":
        gid = _gid(body.get("id"))
        g = next((x for x in store.ep_groups() if x["id"] == gid), None)
        try:
            store.ep_group_delete(gid)
        except KeyError:
            raise ValueError("no such group") from None
        if g and g.get("cls"):  # its device class goes too; its devices become unclassified (Unassigned)
            import classdefs
            pol = store.cfg_load("policy") or {}
            if g["cls"] in [d["name"] for d in classdefs.defs(pol)] and g["cls"] != classdefs.UNCLASSIFIED:
                store.cfg_save("policy", classdefs.remove(pol, g["cls"], ""))
        res = {"id": gid}
    elif a == "policy_save":
        res = _policy_save(user, body)
    elif a == "policy_delete":
        try:
            store.ep_policy_delete(_gid(body.get("pid")))
        except KeyError:
            raise ValueError("no such policy") from None
        res = {"pid": body.get("pid")}
    elif a == "tune_apply":
        import tuning
        gid = _gid(body.get("id"))
        g = next((x for x in store.ep_groups() if x["id"] == gid), None)
        if not g or not g.get("cls"):
            raise ValueError("no such group")
        done, pol = tuning.apply(body.get("accept"), only=g["cls"])
        if not done:
            raise ValueError("nothing to apply: the suggestions changed or none was accepted - run them again")
        bad = validate("policy", pol) if validate else None
        if bad:
            raise ValueError(bad)
        store.cfg_save("policy", pol)
        store.ep_group_set(gid, sens="custom")  # its own tuned numbers: a sensitivity level no longer rewrites them
        res = {"id": gid, "applied": done}
    elif a == "rule_add":
        gid, kind, pat = _gid(body.get("id")), body.get("kind"), str(body.get("pattern") or "").strip()
        if gid == UNASSIGNED:
            raise ValueError("Unassigned devices has no auto-add rules")
        pat = check_rule(kind, pat)
        if sum(1 for r in store.ep_rules() if r["gid"] == gid) >= MAX_RULES:
            raise ValueError(f"at most {MAX_RULES} rules per group")
        try:
            rid = store.ep_rule_add(gid, kind, pat, user)
        except KeyError:
            raise ValueError("no such group") from None
        if rid is None:
            raise ValueError("that rule already exists")
        res = {"id": gid, "rule": rid}
    elif a == "rule_delete":
        rid = _gid(body.get("rule"))
        r = next((x for x in store.ep_rules() if x["id"] == rid), None)
        if not r:
            raise ValueError("no such rule")
        store.ep_rule_delete(rid)
        # devices that rule placed go back to the rules (another rule may take them, else Unassigned)
        gone = [k for k, (g, via, _) in store.ep_members(detail=True).items() if g == r["gid"] and via == rule_text(r)]
        if gone:
            store.ep_move(gone, None, user)
            _unclass(gone)
        res = {"rule": body.get("rule")}
    elif a == "move":
        gid, devs = body.get("id"), body.get("devs")
        gid = None if gid == "auto" else _gid(gid)
        known = devices()
        if not isinstance(devs, list) or not devs or len(devs) > 2000 or not all(isinstance(d, str) and d in known for d in devs):
            raise ValueError("devs must be a list of known device keys")
        try:
            store.ep_move(list(dict.fromkeys(devs)), gid, user)
        except KeyError:
            raise ValueError("no such group") from None
        if gid is None:
            _unclass(devs)
        res = {"id": gid, "moved": len(devs)}
    else:
        raise ValueError("action must be save, delete or move")
    invalidate()
    return res
