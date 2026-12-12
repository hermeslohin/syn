#!/usr/bin/env python3
"""Syn dashboard - stdlib-only HTTPS server.

Reads the Syn pipeline output (mounted read-only at /netmon) and serves a
single-page dashboard plus a small JSON API. Data is re-read on every request
(with an mtime cache), so new snapshots appear without restarting.
"""
import issues
import risk
import lateral
import correlate
import corr_llm
import enrich
import autoclose
import llm_providers
import auth
import tintel
import chat
import kb
import audit
import notes_consolidate
from http.cookies import SimpleCookie
import glob, gzip, json, os, re, ssl, sys, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, quote

ROOT = os.environ.get("NETMON_DIR", "/netmon")
# Access control (docs/ACCESS_CONTROL.md). The role lives in users.json (auth.py); NETMON_ADMINS is no longer used.
#   admin    - everything
#   defender - reads everything and does analyst work (check-offs, notes, AI verdicts, chat); changes no settings
#   user     - only the alerts / events of the devices an admin assigned to them (allow-list below)
USER_GET = {"/api/tuning", "/api/me", "/api/account", "/api/site", "/api/alerts", "/api/push/key", "/api/push/prefs", "/api/my"}
USER_POST = {"/api/logout", "/api/account/password", "/api/account/welcome", "/api/push/subscribe", "/api/push/unsubscribe", "/api/push/test",
             "/api/alerts/read", "/api/kb/event", "/api/audit/view", "/api/research/request"}  # /api/kb/event: own notes on own devices' events only (checked below)
ADMIN_POST = ("/api/users", "/api/config/", "/api/llm/config", "/api/llm/esqueries", "/api/llm/websearch", "/api/llm/lookupplan", "/api/llm/velociraptor", "/api/llm/webcache", "/api/llm/clef", "/api/llm/notes", "/api/llm/research", "/api/llm/review", "/api/aireview/clear-", "/api/llm/providers",
              "/api/llm/chat-es", "/api/llm/chat-vr", "/api/llm/reuse", "/api/eppolicy", "/api/esqreview", "/api/esqgrade")  # chat-es: an Elasticsearch-search switch (ACCESS_CONTROL.md: admin only)
DEFENDER_POST = ("/api/llm/review-limits",)  # analyst work (Review limits, suppress rules): defenders too, despite the /api/llm/review prefix


def training_status():
    import sqlite3
    """state/training.db (written by the host's training collector, never by the dashboard): runs, plans and the latest
    snapshot. Read-only; a missing or unreadable file is reported, not raised."""
    p = os.path.join(STATE, "training.db")
    if not os.path.exists(p):
        return {"ok": False, "error": "no training status yet (the collector on the host has not run)"}
    try:
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        c.row_factory = sqlite3.Row
        runs = []
        for r in c.execute("SELECT * FROM runs ORDER BY COALESCE(finished, started, 0) DESC"):
            d = dict(r)
            d["loss"], d["evals"] = json.loads(d["loss"] or "[]"), json.loads(d["evals"] or "[]")
            d.pop("log", None)
            runs.append(d)
        plan = [dict(r) for r in c.execute("SELECT * FROM plan ORDER BY ord, added")]
        meta = {k: json.loads(v) for k, v in c.execute("SELECT k, v FROM meta")}
    except (sqlite3.Error, ValueError) as e:
        return {"ok": False, "error": f"training status unreadable: {type(e).__name__}"}
    return {"ok": True, "now": time.time(), "runs": runs, "plan": plan, **meta}


def watch_ids(user, role, reg=None):
    """Device identifiers a user's alerts are scoped to. None = all devices (never for the user role)."""
    ids = store.watch_ids(user, reg=reg)
    return set() if ids is None and role == "user" else ids


def assigned_devices(user):
    """The device-catalog entries assigned to a user (their alert / access scope)."""
    p = store.prefs_get(user)
    if p["mode"] != "some":
        return []
    want = set(p["devices"])
    return [d for d in device_catalog() if d["id"] in want]


def my_events(user):
    """Correlated events (latest snapshot) that involve one of the user's assigned devices - for the user role."""
    ids = watch_ids(user, "user")
    ips = {i[3:] for i in ids if i.startswith("ip:")}
    s = snapshots()
    sid = s[-1]["id"] if s else ""
    ev = ((correlation(sid) or {}).get("events") or {}) if sid and ips else {}
    out = []
    for k, e in ev.items():
        if e.get("type") == "alert" or not ips & set(e.get("ips") or []):
            continue  # alerts come from /api/alerts (they carry their own device targets)
        out.append({"id": k, "type": e.get("type"), "label": e.get("label"), "sev": e.get("sev"), "t0": e.get("t0"),
                    "ips": sorted(ips & set(e.get("ips") or []))})
    out.sort(key=lambda e: -(e["t0"] or 0))
    try:  # a User only ever sees their OWN notes (others' analyst notes on the same event family stay private)
        un = kb.event_notes([e["id"] for e in out], author=user)
    except Exception as e:  # noqa: BLE001 - the page works without notes
        print(f"my notes unavailable: {e}", file=sys.stderr)
        un = {}
    return {"snapshot": sid, "devices": assigned_devices(user), "events": out, "unotes": un}
def llm_models():
    """Models the AI pipeline pages may choose: the local LM Studio server ("local") and the admin-added API-key
    providers ("custom", llm_providers.py). The local group is empty when an admin has disabled it."""
    try:
        cu = llm_providers.model_groups()
    except Exception as e:  # noqa: BLE001 - a broken providers file must not hide the local models
        print(f"llm providers unreadable: {e}", file=sys.stderr)
        cu = []
    return {"local": llm_providers.offered_local_models() if llm_providers.local_enabled() else [], "custom": cu}


def llm_allowed(provider, model, M=None):
    return llm_providers.known(provider) and llm_providers.allowed(provider, model)


DATA = os.path.join(ROOT, "data")
BASE = os.path.join(ROOT, "baseline")
STATE = os.environ.get("STATE_DIR", "/state")
ACKS = os.path.join(STATE, "acks.json")  # legacy; check-offs now live in the SQLite store
os.environ.setdefault("NETMON_DB", os.path.join(STATE, "netmon.db"))
if ROOT not in sys.path:
    sys.path.append(ROOT)
import store  # noqa: E402  /netmon/store.py, DB on the writable /state volume
import lookback  # noqa: E402  /netmon/lookback.py: the event window (Settings > Site): correlation, review lookback, settle wait
import runarchive  # noqa: E402  review-run summaries that outlive the run documents
import fixlist  # noqa: E402  the Fix list in SQL
import vulnhist  # noqa: E402  /netmon/vulnhist.py: daily vulnerability counts (Fix list + Kubernetes line charts)
import research_cfg  # noqa: E402  /netmon/research_cfg.py: event research model + cost caps (Send to research only)
import review_cfg  # noqa: E402  /netmon/review_cfg.py: review job schedule, on/off and event modes (store meta table)
import pushsvc  # noqa: E402  web push for urgent alerts
import site_cfg as SITE  # noqa: E402  network-specific values (/netmon/site.json, git-ignored)
os.environ.setdefault("NETMON_INTEGRATIONS", os.path.join(STATE, "integrations.json"))  # writable /state, 0600
os.environ["NETMON_IN_DASHBOARD"] = "1"
import integrations  # noqa: E402  /netmon/integrations.py: Elasticsearch + UniFi settings (More > Configuration)
SELF_IP, SELF_HOST = SITE.get("self_ip") or "", SITE.get("self_host") or "netmon-host"
_ack_lock = threading.Lock()
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
AFB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "afb")  # Attack Flow Builder (MITRE CTID), built into the image
AFB_MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css", ".json": "application/json",
            ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".woff": "font/woff",
            ".ttf": "font/ttf", ".zip": "application/zip", ".wasm": "application/wasm", ".bin": "application/octet-stream"}
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$|^\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?$")


def _build_hash():
    import hashlib
    h = hashlib.sha1()
    for p in sorted(glob.glob(os.path.join(STATIC, "*"))):
        if os.path.isfile(p):
            h.update(open(p, "rb").read())
    return h.hexdigest()[:10]


BUILD = _build_hash()  # changes whenever any static file changes (image rebuild)
ASSET_RE = re.compile(r'((?:src|href)="/[\w.-]+\.(?:js|css))(?:\?[^"]*)?"')  # any hand-written ?v= is replaced too
PORT = int(os.environ.get("PORT", "8443"))
CERT = os.environ.get("CERT", "/certs/dashboard.crt")
KEY = os.environ.get("KEY", "/certs/dashboard.key")
USER = os.environ.get("DASH_USER", "")
PASS = os.environ.get("DASH_PASS", "")
SNAP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{4}Z$")
COMPANIONS = ("analysis", "sources")

import collections
_CACHE_MAX = 32  # parsed JSON docs kept in memory (LRU): a snapshot parses to ~5-10x its JSON size, so an unbounded cache OOMs once the backfill walks every snapshot
_cache = collections.OrderedDict()
_cache_lock = threading.Lock()


def _cache_get(path):
    with _cache_lock:
        hit = _cache.get(path)
        if hit:
            _cache.move_to_end(path)
        return hit


def _cache_put(path, mt, val):
    with _cache_lock:
        _cache[path] = (mt, val)
        _cache.move_to_end(path)
        while len(_cache) > _CACHE_MAX:
            _cache.popitem(last=False)


def load_json(path, default=None):
    cd = store.cfg_doc(path)
    if cd:  # policy / host_policy / site: tables in the cfg table
        return store.cfg_load(cd, shared=True) if store.cfg_has(cd) else default
    dn = store.doc_name(path)
    if dn:  # snapshots / time ranges / job state live in the SQLite docs table
        mt = store.doc_mtime(dn)
        if mt is None:
            return default
        hit = _cache_get(path)
        if hit and hit[0] == mt:
            return hit[1]
        try:
            val = store.doc_get(dn, default)
        except Exception as e:  # noqa: BLE001
            print("load error", path, e, file=sys.stderr)
            return hit[1] if hit else default
        _cache_put(path, mt, val)
        return val
    try:
        st = os.stat(path)
    except OSError:
        return default
    hit = _cache_get(path)
    if hit and hit[0] == st.st_mtime:
        return hit[1]
    try:
        with open(path) as f:
            if path.endswith(".jsonl"):
                val = [json.loads(l) for l in f if l.strip()]
            else:
                val = json.load(f)
    except Exception as e:  # partially written file etc.
        print("load error", path, e, file=sys.stderr)
        return hit[1] if hit else default
    _cache_put(path, st.st_mtime, val)
    return val


def snapshots():
    out = []
    for p in store.jglob(DATA, "*.json"):
        sid = os.path.basename(p)[:-5]
        if not SNAP_RE.match(sid):
            continue
        out.append({"id": sid,
                    "has": [c for c in COMPANIONS
                            if store.jexists(os.path.join(DATA, f"{sid}.{c}.json"))]})
    return out


RANGE_RE = re.compile(r"^r\d{8}T\d{4}Z-\d{8}T\d{4}Z$")
RANGES = os.path.join(STATE, "ranges")  # written by the host broker (collect.py --start/--end + analyze.py --readonly)


def base_snapshot(end_iso):
    """The newest nightly snapshot generated at or before `end_iso`: its AI alarms go with a
    time range (alarms stay per report run; everything else is collected for the range)."""
    s = snapshots()
    if not s:
        return None
    end = str(end_iso or "")[:16].replace("-", "").replace(":", "")  # 20261018T1700
    best = None
    for x in s:
        if x["id"].replace("-", "")[:13] <= end:
            best = x["id"]
    return best or s[0]["id"]


def range_status(rid):
    return load_json(os.path.join(RANGES, rid + ".status.json"), None) if RANGE_RE.match(rid or "") else None


# Sections of a time range that the page loads one by one (collect.py --section); until each arrives the snapshot holds
# an empty placeholder of the right shape so every view still renders.
SECTION_DEFAULTS = {"unifi": {}, "totals": {}, "devices": {}, "alerts": {}, "detections": [], "notices": [], "weird": [], "unknown_dhcp": [],
                    "dns_tunnel": [], "threat_intel": {}, "beacons": {}, "internal": {}, "admin_access": {}, "iot_dest": {}, "files": {},
                    "tls": {}, "hosts": {}, "mitre_ids": {}, "k8s": {}, "inventory_ips": {}, "zeek_retention_start": None, "inventory_file": "", "self_ip": ""}
SECTION_KEYS = {"unifi": ["unifi"], "totals": ["totals"], "devices": ["devices", "unknown_dhcp", "zeek_retention_start", "inventory_file", "self_ip", "inventory_ips"],
                "alerts": ["alerts"], "detections": ["detections"], "notices": ["notices", "weird"], "dns_tunnel": ["dns_tunnel"], "threat_intel": ["threat_intel"],
                "beacons": ["beacons"], "internal": ["internal"], "admin_access": ["admin_access"], "iot_dest": ["iot_dest"], "files": ["files"], "tls": ["tls"],
                "hosts": ["hosts"], "mitre_ids": ["mitre_ids"], "k8s": ["k8s"]}
SECTION_NAMES = list(SECTION_KEYS) + ["analysis"]


def range_meta(rid):
    return load_json(os.path.join(RANGES, rid + ".meta.json"), None) if RANGE_RE.match(rid or "") else None


def range_skeleton(rid):
    """A time range that is still being collected: the window, UniFi-independent placeholders, the nightly companions.
    The page then asks /api/section for each piece."""
    m = range_meta(rid)
    if not m:
        return None
    base = base_snapshot(m["generated"])
    raw = {"generated": m["generated"], "hours": m["hours"], "range": {"start": m["start"], "end": m["end"]}}
    for keys in SECTION_KEYS.values():
        for k in keys:
            raw[k] = json.loads(json.dumps(SECTION_DEFAULTS.get(k, {})))
    return {"id": rid, "raw": raw, "analysis": {}, "range": raw["range"], "base": base, "pending": SECTION_NAMES, "section_keys": SECTION_KEYS}


def range_section(rid, name):
    """One piece of a time range, queried from Elasticsearch on the host when first asked (then cached on disk)."""
    if name not in SECTION_NAMES or not range_meta(rid):
        return None
    if name == "analysis":
        r = corr_llm.broker("/section", {"id": rid, "name": name}, timeout=300)
        return {"analysis": load_json(os.path.join(RANGES, rid + ".analysis.json"), {}), "seconds": r.get("seconds")}
    done = load_json(os.path.join(RANGES, rid + ".json"), None)  # fully assembled earlier: slice it
    if done is not None:
        return {k: done.get(k, SECTION_DEFAULTS.get(k, {})) for k in SECTION_KEYS[name]}
    p = os.path.join(RANGES, f"{rid}.sec.{name}.json")
    if not store.jexists(p):
        corr_llm.broker("/section", {"id": rid, "name": name}, timeout=300)
    return load_json(p, None)


def range_snapshot(rid):
    raw = load_json(os.path.join(RANGES, rid + ".json"))
    an = load_json(os.path.join(RANGES, rid + ".analysis.json"))
    if raw is None or an is None:
        return None
    # base: the review run whose correlation map the range's events come from (server-side only; its documents are not loaded here)
    return {"id": rid, "raw": raw, "analysis": an, "range": raw.get("range"), "base": base_snapshot(raw.get("generated"))}


def resolve_sid(sid):
    """A time-range id -> the nightly snapshot whose alarms / correlation belong to it."""
    if RANGE_RE.match(sid or ""):
        r = load_json(os.path.join(RANGES, sid + ".json")) or range_meta(sid) or {}
        return base_snapshot(r.get("generated") or "") or sid
    return sid


_fseen = {"sig": None, "val": {}}
_rsync = {"sig": None}


def runs_sync():
    """Fold every review run that still has documents into the run_summary / finding_seen tables (runarchive.py).
    Only new runs are read; the browser never loads a run, these tables are what outlives its documents."""
    snaps = snapshots()
    sig = tuple(s["id"] for s in snaps)
    if _rsync["sig"] == sig:
        return
    done = runarchive.summarized()
    for s in snaps:
        if s["id"] in done:
            continue
        raw = store.jload(os.path.join(DATA, s["id"] + ".json")) or {}
        if raw:  # parsed one at a time, outside the doc cache
            runarchive.summarize(s["id"], raw, store.jload(os.path.join(DATA, s["id"] + ".analysis.json")) or {})
    _rsync["sig"] = sig


def finding_last_seen():
    """{finding key: generated time of the newest review run that contained it} (baseline 'f|kind|dev|detail', host 'hf|key')."""
    runs_sync()
    sig = _rsync["sig"]
    if _fseen["sig"] != sig:
        _fseen["sig"], _fseen["val"] = sig, runarchive.finding_seen()
    return _fseen["val"]


def snapshot(sid):
    res = _snapshot(sid)
    if res and res.get("analysis"):
        try:
            res = dict(res, analysis=seg_filter(res["analysis"]))  # suppressed segmentation flows are not shown anywhere
        except Exception as e:  # noqa: BLE001
            print(f"segmentation suppress filter failed: {e}", file=sys.stderr)
    if res and res.get("raw"):
        try:
            res = dict(res, raw=store.ids_filter(res["raw"], store.ids_suppress_list()))  # suppressed IDS signatures are not shown anywhere
        except Exception as e:  # noqa: BLE001
            print(f"ids suppress filter failed: {e}", file=sys.stderr)
    if res:
        try:
            seen = finding_last_seen()
            gen = (res.get("raw") or {}).get("generated")
            for f in (res.get("analysis") or {}).get("findings") or []:
                f["last_seen"] = seen.get("f|%s|%s|%s" % (f.get("kind"), f.get("device") or "", f.get("detail") or "")) or gen
            for f in ((res.get("raw") or {}).get("hosts") or {}).get("findings") or []:
                f["last_seen"] = seen.get("hf|" + str(f.get("key"))) or gen
        except Exception as e:  # noqa: BLE001 - never break the snapshot for a display column
            print("finding last_seen failed", e, file=sys.stderr)
    return res


def _snapshot(sid):
    if RANGE_RE.match(sid or ""):
        return range_snapshot(sid)
    if not SNAP_RE.match(sid or ""):
        return None
    raw = load_json(os.path.join(DATA, sid + ".json"))
    if raw is None:
        return None
    res = {"id": sid, "raw": raw}
    for c in COMPANIONS:
        res[c] = load_json(os.path.join(DATA, f"{sid}.{c}.json"))
    return res


def history():
    """Compact per-snapshot history: totals + per-device headline numbers."""
    rows = store.history_load()
    out = []
    for r in rows:
        devs = {}
        for k, v in (r.get("devices") or {}).items():
            devs[k] = {f: v.get(f) for f in ("ip", "name", "known", "total", "sent", "recv",
                                             "conns", "ext_peers", "ext_out", "rejected",
                                             "dns_q", "nx", "inbound_ext_sources", "hourly")}
        out.append({"generated": r.get("generated"), "hours": r.get("hours"),
                    "totals": r.get("totals"), "devices": devs,
                    "signatures": r.get("signatures")})
    return out


def registry():
    return {
        "devices_seen": store.registry_load(),
        "hosts_seen": store.hosts_load(),
        "watch_state": store.mutes(),
        "policy": load_json(os.path.join(ROOT, "policy.json"), {}),
        "host_policy": load_json(os.path.join(ROOT, "host_policy.json"), {}),
        "benign_rules": _benign_rules(),  # pinned notes that mark an IDS signature benign on a device (kb.benign_rules)
        "ip_labels": _note_policy("labels"),  # pinned role notes on an IP (replaced Known benign > names)
        "flags": {f: sorted(_note_policy("flags", f)) for f in ("honeypot", "crown_jewel")},  # flagged pinned notes (replaced site settings)
    }


DEFENDER_FLAGS = ("crown_jewel",)  # flags a network defender may set / remove too (risk triage, not a detection setting)


def admin_flag(flag):
    """A note flag only an admin may add, edit, pin, unpin or delete (every flag except DEFENDER_FLAGS)."""
    return bool(flag) and flag not in DEFENDER_FLAGS


def _note_policy(fn, *a):
    try:
        import benignsig
        return getattr(benignsig, fn)(*a)
    except Exception as e:  # noqa: BLE001 - the page still loads without them
        print(f"(note policy {fn}: {e})", file=sys.stderr)
        return {}


def _benign_rules():
    try:
        return kb.benign_rules()
    except Exception as e:  # noqa: BLE001 - the page still loads without them
        print(f"(benign rules: {e})", file=sys.stderr)
        return []


def device_catalog():
    """Devices a user can subscribe to: the device registry + Fleet endpoints not otherwise represented."""
    reg = store.registry_load()
    out, have_ips = [], set()
    for k, v in reg.items():
        ips = v.get("ips") or []
        have_ips.update(ips)
        out.append({"id": k, "name": v.get("name") or "", "ips": ips, "mac": v.get("mac") or "", "known": bool(v.get("known")),
                    "last_seen": v.get("last_seen") or ""})
    pol = load_json(os.path.join(ROOT, "host_policy.json"), {}) or {}
    for h, ip in (pol.get("endpoint_ips") or {}).items():
        if ip not in have_ips:
            out.append({"id": "host:" + h, "name": h, "ips": [ip], "mac": "", "known": True, "last_seen": "", "endpoint": True})
    eps = {ip: h for h, ip in (pol.get("endpoint_ips") or {}).items()}
    for d in out:
        d["endpoint"] = d.get("endpoint") or any(ip in eps for ip in d["ips"])
    out.sort(key=lambda d: (not d["known"], not d["name"], (d["name"] or "").lower(), d["ips"][:1]))
    return out


class ClearedSet(set):
    """The cleared segmentation flow keys + the segmentation suppress rules: a flow key "<src IP or MAC>|<dst>|<port>" is
    'in' the set when it was cleared or a suppress rule (source IP / destination IP / ports) covers it. Every consumer of
    the cleared set (risk, lateral, correlation, fix list) therefore drops suppressed flows."""
    rules, mac2ip = (), {}

    def __contains__(self, key):
        if set.__contains__(self, key):
            return True
        if not self.rules or not isinstance(key, str):
            return False
        p = key.split("|")
        if len(p) != 3:
            return False
        s = p[0].lower()
        return store.seg_suppress_match(self.rules, self.mac2ip.get(s, s), p[1], p[2])


_MAC2IP = {"sid": None, "v": {}}


def _mac2ip():
    snaps = snapshots()
    if not snaps:
        return {}
    sid = snaps[-1]["id"]
    if _MAC2IP["sid"] != sid:
        raw = load_json(os.path.join(DATA, sid + ".json")) or {}
        _MAC2IP.update(sid=sid, v={str(d.get("mac")).lower(): ip for ip, d in (raw.get("devices") or {}).items() if d.get("mac")})
    return _MAC2IP["v"]


def seg_filter(analysis):
    """analysis without the segmentation violations / findings a suppress rule covers (a copy; the file is untouched)."""
    rules = store.seg_suppress_list()
    if not rules or not analysis:
        return analysis
    m2i = _mac2ip()
    hit = lambda s, d, p: store.seg_suppress_match(rules, m2i.get(str(s).lower(), s), d, p)  # noqa: E731
    out = dict(analysis)
    out["violations"] = [v for v in analysis.get("violations") or [] if not hit(v.get("src"), v.get("dst"), v.get("port"))]
    keep = []
    for f in analysis.get("findings") or []:
        k = risk.seg_key_finding(f)
        if k and hit(*k.split("|")):
            continue
        keep.append(f)
    out["findings"] = keep
    return out


TUNING = (  # finding-kind regex -> (policy setting, title, defaults). Event ids look like f|<kind>|<device>|<detail>.
    (r"^upload-spike", "upload_spike", "Upload spike sensitivity"),
    (r"^volume-spike", "volume_spike", "Volume spike sensitivity"),
    (r"^beacon", "beacon", "Beacon detection thresholds"),
    (r"^internal-scan", "scan_thresholds", "Scan thresholds"),
)


def tuning_info():
    """Current values + description of every tunable detection, for the event cards (read-only; edit under More > Settings)."""
    import extras
    pol = store.cfg_load("policy")
    eff = {"upload_spike": extras.upload_cfg(pol=pol), "volume_spike": extras.volume_cfg(pol=pol), "beacon": extras.beacon_cfg(pol), "scan_thresholds": extras.scan_cfg(pol)}
    for k in extras.SCOPED:  # device-class scope shown on the event cards too
        sec = pol.get(k) or {}
        eff[k] = {**eff[k], **{sk: sec[sk] for sk in extras.SCOPE_KEYS if sec.get(sk)}}
    out = {key: {"title": title, "kinds": rx, "values": eff[key], "doc": pol.get("_doc_" + key) or "",
                 "link": "#/eppolicy/policy"} for rx, key, title in TUNING}
    for n, row in extras.spike_cfg(pol=pol).items():
        d = extras.SPIKES[n]
        out["spike_" + n] = {"title": d["title"] + " (spike_thresholds)", "kinds": "^" + d["kind"] + "$", "values": row,
                             "doc": d["desc"] + " " + extras.SPIKE_COMMON, "link": "#/eppolicy/policy"}
    return {"settings": out}




def cfg_with_defaults(doc, data):
    """Settings added after an install show on the Settings page with their default value and note (saved on the next edit)."""
    if doc == "site":  # phone-push gate (pushgate.py): shown with their defaults until first saved
        import settings_docs
        out, notes = dict(data), settings_docs.DOCS.get("site", {})
        import site_cfg
        for k, dv in (("push_wait_for_ai", True), ("push_hold_max_minutes", 0), *((t[0], site_cfg.DEFAULTS[t[0]]) for t in site_cfg.TRUST)):
            if k not in out:
                out[k] = dv
            if notes.get(k) and "_doc_" + k not in out:
                out["_doc_" + k] = notes[k]
        return out
    if doc != "policy":
        return data
    out = dict(data)
    try:
        import settings_docs
        notes = settings_docs.DOCS.get("policy", {})
    except Exception:  # noqa: BLE001 - notes are optional
        notes = {}
    import classdefs
    # class_defs: shown with the defaults built from the older new_domain_classes / new_tls_classes until the first class
    # edit stores it (POST /api/config/classes migrates and drops those keys)
    if "class_defs" not in out:
        out["class_defs"] = classdefs.defs(out)
    for k in classdefs.LEGACY:
        out.pop(k, None)
        out.pop("_doc_" + k, None)
    if notes.get("class_defs") and "_doc_class_defs" not in out:
        out["_doc_class_defs"] = notes["class_defs"]
    import extras
    if "volume_spike" not in out:  # added after installs: shown with the former hardcoded numbers until first edited
        out["volume_spike"] = dict(extras.VOLUME_SPIKE)
    for sname in extras.SCOPED:  # device-class scope: shown as 'every device' / no overrides until first edited
        sec = out.get(sname)
        if isinstance(sec, dict) and not all(k in sec for k in extras.SCOPE_KEYS):
            out[sname] = {**sec, "classes": sec.get("classes", []), "by_class": sec.get("by_class", {})}
        if notes.get(sname):  # the note explains the class scope (catalog text; older installs stored an older note)
            out["_doc_" + sname] = notes[sname]
    return out


def classes_post(body, user=""):
    """POST /api/config/classes {op: add|rename|remove|update, name, new, like, move_to, off}: edit the device class
    definitions and the device_classes / allow entries that use them, in one save. Returns (json, status)."""
    import classdefs
    op, name = str(body.get("op") or ""), str(body.get("name") or "").strip()
    pol = store.cfg_load("policy")
    try:
        if op == "add":
            new = classdefs.add(pol, name, str(body.get("like") or ""))
        elif op == "rename":
            new = classdefs.rename(pol, name, str(body.get("new") or ""))
        elif op == "remove":
            mv = body.get("move_to")
            new = classdefs.remove(pol, name, None if mv is None else str(mv))
        elif op == "update":
            off = body.get("off")
            new = classdefs.update(pol, name, body.get("like") if isinstance(body.get("like"), str) else None,
                                   off if isinstance(off, list) else None)
        else:
            return {"error": "op must be add, rename, remove or update"}, 400
    except ValueError as e:
        return {"error": str(e), "in_use": len(classdefs.in_use(pol, name))}, 400
    # only the definitions are checked: an edit here never introduces an undefined device class (rename / move use
    # defined names), and a device_classes row that was already invalid must not block fixing the classes
    bad = classdefs.valid_defs(new["class_defs"])
    if bad:
        return {"error": bad}, 400
    n = store.cfg_save("policy", new)
    print(f"settings: {user} class {op} {name}", file=sys.stderr)
    return {"ok": True, "rows": n, "class_defs": new["class_defs"], "device_classes": new.get("device_classes") or {}}, 200


def cfg_validate(doc, data):
    """Reject a settings change that would break a job (bad regex, wrong shape). Returns an error text or None."""
    try:
        if doc == "host_policy":
            for k in ("suspicious_cmdline", "service_parents"):
                for r in data.get(k) or []:
                    re.compile(str(r))
            for k in ("service_child_suspicious", "net_suspicious_procs"):
                if data.get(k):
                    re.compile(str(data[k]))
        if doc == "site" and "event_window_minutes" in data and lookback.valid(data.get("event_window_minutes")) is None:
            return f"event_window_minutes must be a whole number of minutes between {lookback.MIN_M} and {lookback.MAX_M}"
        if doc == "site" and "push_wait_for_ai" in data and not isinstance(data.get("push_wait_for_ai"), bool):
            return "push_wait_for_ai must be on or off"
        if doc == "site":
            import site_cfg
            for k in [t[0] for t in site_cfg.TRUST if t[0] in data]:
                err = site_cfg.trust_error(k, data[k])
                if err:
                    return err
        if doc == "site" and "push_hold_max_minutes" in data:
            v = data.get("push_hold_max_minutes")
            if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 240:
                return "push_hold_max_minutes must be a whole number of minutes between 0 (auto) and 240"
        if doc == "policy":
            import ipaddress
            zs = data.get("zones") or {}
            if not isinstance(zs, dict):
                return "zones must be a table of name -> CIDR"
            for z, c in zs.items():
                if not z.startswith("_"):
                    ipaddress.ip_network(str(c), strict=False)
            for z, r in (data.get("zone_roles") or {}).items():
                if not z.startswith("_") and r not in ("dmz", "protected", "mgmt", "user", "iot"):
                    return f"zone_roles[{z}] must be one of dmz, protected, mgmt, user, iot"
            import classdefs
            if data.get("class_defs") is not None:
                bad = classdefs.valid_defs(data["class_defs"])
                if bad:
                    return bad
            known = classdefs.names(data)
            dc = data.get("device_classes")
            if dc is not None:
                if not isinstance(dc, dict):
                    return "device_classes must be a table of MAC or IP -> class"
                for d, c in dc.items():
                    if not str(d).startswith("_") and c not in known:
                        return f"device_classes[{d}] must be one of {', '.join(known)}"
            for k in classdefs.LEGACY:  # older keys, still accepted until class_defs is saved
                v = data.get(k)
                if v is not None:
                    ok = ("*", "unclassified", *known)
                    if not isinstance(v, list) or any(not isinstance(x, str) or x.strip() not in ok for x in v):
                        return f"{k} must be a list of device classes ({', '.join(ok)}; * = every device)"
            import extras as _exs  # device-class scope of upload_spike / scan_thresholds / beacon (classes, by_class)
            for sname in _exs.SCOPED:
                sec = data.get(sname)
                if not isinstance(sec, dict):
                    continue
                ok = ("*", "unclassified", *known)
                cl = sec.get("classes")
                if cl is not None and (not isinstance(cl, list) or any(not isinstance(x, str) or x not in ok for x in cl)):
                    return f"{sname} classes must be a list of device classes ({', '.join(ok)}; empty or * = every device)"
                bc = sec.get("by_class")
                if bc is not None:
                    if not isinstance(bc, dict):
                        return f"{sname} by_class must be a table of device class -> settings"
                    for c, row in bc.items():
                        if str(c).startswith("_"):
                            continue
                        if c not in ok[1:]:
                            return f"{sname} by_class: unknown device class {c} ({', '.join(ok[1:])})"
                        if not isinstance(row, dict) or not row:
                            return f"{sname} by_class[{c}] needs at least one setting"
                        odd = [k for k in row if k not in _exs.SCOPE_FIELDS[sname]]
                        if odd:
                            return f"{sname} by_class[{c}]: {odd[0]} cannot be set per class ({', '.join(_exs.SCOPE_FIELDS[sname])})"
                        sub = cfg_validate("policy", {sname: row})
                        if sub:
                            return f"{sname} by_class[{c}]: {sub}"
            data = {**data, **{s: {k: v for k, v in data[s].items() if k not in _exs.SCOPE_KEYS}
                               for s in _exs.SCOPED if isinstance(data.get(s), dict)}}
            for k in ("sensitive_ports", "discovery_ports", "gateway_ports"):
                v = data.get(k)
                if v is not None and (not isinstance(v, list) or any(isinstance(x, bool) or not isinstance(x, int) or not 0 < x < 65536 for x in v)):
                    return f"{k} must be a list of port numbers (1-65535)"
            sc = data.get("scan_thresholds")
            if sc is not None:
                if not isinstance(sc, dict):
                    return "scan_thresholds must be a table: hosts, ports"
                for k, v in sc.items():
                    if k.startswith("_"):
                        continue
                    if k not in ("hosts", "ports"):
                        return f"scan_thresholds: unknown setting {k} (hosts, ports)"
                    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 1:
                        return f"scan_thresholds {k} must be a number of 1 or more"
            for sname in ("upload_spike", "volume_spike"):  # same shape (extras.SPIKE_SECTIONS)
                us = data.get(sname)
                if us is None:
                    continue
                if not isinstance(us, dict):
                    return f"{sname} must be a table of name -> value"
                for k, v in us.items():
                    if k.startswith("_"):
                        continue
                    if k == "severity":
                        if v not in ("high", "medium", "low", "off"):
                            return f"{sname} severity must be high, medium, low or off"
                    elif k in ("min_mb", "times_normal", "mad_factor", "min_days"):
                        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                            return f"{sname} {k} must be a number of 0 or more"
                    else:
                        return f"{sname}: unknown setting {k} (min_mb, times_normal, mad_factor, min_days, severity)"
            st = data.get("spike_thresholds")
            if st is not None:
                import extras as _ex
                if not isinstance(st, dict):
                    return "spike_thresholds must be a table: one row per detection"
                for n, row in st.items():
                    if n.startswith("_"):
                        continue
                    if n not in _ex.SPIKES:
                        return f"spike_thresholds: unknown detection {n} ({', '.join(_ex.SPIKES)})"
                    if not isinstance(row, dict):
                        return f"spike_thresholds[{n}] must be a table of settings"
                    for k, v in row.items():
                        if k.startswith("_"):
                            continue
                        if k == "severity":
                            if v not in ("high", "medium", "low", "off"):
                                return f"spike_thresholds[{n}] severity must be high, medium, low or off"
                        elif k in ("min", "times_normal", "mad_factor", "min_days"):
                            if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
                                return f"spike_thresholds[{n}] {k} must be a number of 0 or more"
                        else:
                            return f"spike_thresholds[{n}]: unknown setting {k} (min, times_normal, mad_factor, min_days, severity)"
            bc = data.get("beacon")
            if bc is not None:
                if not isinstance(bc, dict):
                    return "beacon must be a table of name -> value"
                for k, v in bc.items():
                    if k.startswith("_"):
                        continue
                    if k == "ignore_ports":
                        if not isinstance(v, list) or any(isinstance(x, bool) or not isinstance(x, int) or not 0 < x < 65536 for x in v):
                            return "beacon ignore_ports must be a list of port numbers (1-65535)"
                    elif k in ("min_score", "min_coverage", "unlabelled_min_score"):
                        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1:
                            return f"beacon {k} must be a number from 0 to 1"
                    elif k in ("min_conns", "min_intervals"):
                        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 1:
                            return f"beacon {k} must be a number of 1 or more"
                    else:
                        return f"beacon: unknown setting {k} (min_conns, min_score, min_coverage, min_intervals, unlabelled_min_score, ignore_ports)"
            for a in data.get("allow") or []:
                if not isinstance(a, dict) or not a.get("src") or not a.get("dst"):
                    return "every allow rule needs a src and a dst"
        if doc == "site":
            import ipaddress
            ipaddress.ip_network(str(data.get("internal_cidr") or "10.0.0.0/8"), strict=False)
            if not isinstance(data.get("internal_prefixes"), list) or not data["internal_prefixes"]:
                return "internal_prefixes needs at least one prefix"
    except (re.error, ValueError) as e:
        return f"invalid value: {e}"
    return None


def with_cleared(pol):
    """policy + the set of segmentation flows people have cleared (ack type "seg"); see risk.seg_key."""
    try:
        pol = dict(pol or {}); cs = ClearedSet((store.acks_load().get("seg") or {}).keys())
        cs.rules, cs.mac2ip = store.seg_suppress_list(), _mac2ip()
        pol["_cleared_seg"] = cs
    except Exception as e:  # noqa: BLE001 - without the ack store nothing is cleared
        print(f"cleared segmentation lookup failed: {e}", file=sys.stderr)
    return pol


def read_acks():
    return store.acks_load()


_ACKS_BODY = {"sig": None, "raw": None, "gz": None}
_ACKS_BODY_LOCK = threading.Lock()


def acks_body():
    """GET /api/acks, serialized and gzipped once per change of the check-offs (store.acks_sig) instead of on every
    page load (~0.15 s of CPU for ~9 MB of JSON, which every other request waited on). Returns (raw bytes, gzip bytes)."""
    sig = store.acks_sig()
    with _ACKS_BODY_LOCK:
        if _ACKS_BODY["sig"] != sig:
            raw = json.dumps(store.acks_load(), separators=(",", ":"), default=str).encode()
            _ACKS_BODY.update(sig=sig, raw=raw, gz=gzip.compress(raw, 5))
        return _ACKS_BODY["raw"], _ACKS_BODY["gz"]


def write_ack(typ, key, checked, note="", label="", by=""):
    """Check-off store: {type: {key: {at, note, label, by}}}. Atomic replace."""
    with _ack_lock:
        return store.ack_set(typ, key, checked, note, label, by=by)


_issues = {"sig": None, "val": None}
# Open events count (the menu badge every page asks for): kept for OPEN_COUNT_TTL s; any POST (check-off, verdict, suppress
# rule ...) drops it at once, background changes (ingest, auto-close) show within the TTL.
_OPEN_COUNT = {"val": None, "at": 0.0, "gen": 0}
OPEN_COUNT_TTL = 30


_CORR = {}  # sid -> (cache key, correlation map); .clear() drops them all
_CORR_LOCK = threading.Lock()  # one build at a time: concurrent requests for a stale map wait for it instead of each rebuilding


def snap_window(sid):
    """(start, end) datetimes of a nightly snapshot's window (generated - hours, generated)."""
    import datetime as dt
    raw = load_json(os.path.join(DATA, sid + ".json")) or {}
    try:
        e = dt.datetime.fromisoformat(raw["generated"])
        return e - dt.timedelta(hours=float(raw.get("hours") or 24)), e
    except (KeyError, ValueError, TypeError):
        return None


DEFAULT_RANGE_H = 24


def default_range(now=None):
    """The window the page opens with: the last 24 h ending on a 15-minute boundary. The scheduler pre-collects that
    window every slot (host_broker.py warm), so the newest finished one is used; a slot still being collected falls
    back to the one before it (at most 30 minutes old)."""
    import datetime as dt
    now = now or time.time()
    end0 = int(now // 900) * 900
    for end in (end0, end0 - 900, end0 - 1800):
        e = dt.datetime.fromtimestamp(end, dt.timezone.utc)
        s = e - dt.timedelta(hours=DEFAULT_RANGE_H)
        rid = "r" + s.strftime("%Y%m%dT%H%MZ") + "-" + e.strftime("%Y%m%dT%H%MZ")
        st = range_status(rid) or {}
        if st.get("status") == "done":
            return {"start": s.isoformat(), "end": e.isoformat(), "id": rid, "ready": True}
    e = dt.datetime.fromtimestamp(end0, dt.timezone.utc)
    return {"start": (e - dt.timedelta(hours=DEFAULT_RANGE_H)).isoformat(), "end": e.isoformat(), "ready": False}


def range_request(body):
    """{start, end} -> (response, code). Every window is a time range collected by the host broker into /state/ranges
    (the container has no Elasticsearch key); review-run documents are never sent to the browser."""
    import datetime as dt
    try:
        s = dt.datetime.fromisoformat(str(body.get("start") or "").replace("Z", "+00:00"))
        e = dt.datetime.fromisoformat(str(body.get("end") or "").replace("Z", "+00:00"))
        if not (s.tzinfo and e.tzinfo):
            raise ValueError
    except ValueError:
        return {"error": "start and end must be ISO times with a UTC offset"}, 400
    if e <= s:
        return {"error": "the end must be after the start"}, 400
    try:
        r = corr_llm.broker("/range", {"start": s.isoformat(), "end": e.isoformat()}, timeout=30)
    except Exception as ex:  # noqa: BLE001 - broker down / validation error
        return {"error": str(ex).replace("broker: ", "")[:300]}, 400
    return r, 200


def lateral_periods(periods):
    """[(start, end), ...] -> (raw, analysis) merged over all periods. Each period is queried from Elasticsearch on the
    host (broker section 'lateral', cached per window); the merge happens here. Raises ValueError for a bad period."""
    import datetime as dt
    from concurrent.futures import ThreadPoolExecutor
    wins = []
    for st, en in periods[:8]:
        try:
            s = dt.datetime.fromisoformat(str(st).replace("Z", "+00:00"))
            e = dt.datetime.fromisoformat(str(en).replace("Z", "+00:00"))
            if not (s.tzinfo and e.tzinfo):
                raise ValueError
        except ValueError:
            raise ValueError("each period needs an ISO start and end with a UTC offset") from None
        wins.append((s, e))
    if not wins:
        raise ValueError("no time period given")

    def one(w):
        r = corr_llm.broker("/range", {"start": w[0].isoformat(), "end": w[1].isoformat()}, timeout=30)
        corr_llm.broker("/section", {"id": r["id"], "name": "lateral"}, timeout=300)
        d = load_json(os.path.join(RANGES, r["id"] + ".sec.lateral.json"))
        if d is None:
            raise RuntimeError("no data for " + r["id"])
        return d
    try:
        with ThreadPoolExecutor(3) as ex:
            data = list(ex.map(one, wins))
    except RuntimeError as ex:  # broker down / validation error
        raise ValueError(str(ex).replace("broker: ", "")[:300]) from None
    return lateral.merge_periods(data)


def event_verdicts(eids):
    """GET /api/verdicts: {"classes": {eid: event reviewer label (+ person's verdict, pending/unreviewed)},
    "notes": {eid: {verdict, priority, summary, model, at}}} for any event ids, whether or not they are in the loaded
    snapshot. Event ids such as ids|<signature> are stable, so a signature keeps its last verdict across windows."""
    eids = [e for e in dict.fromkeys(eids) if isinstance(e, str) and e]
    if not eids:
        return {"classes": {}, "notes": {}}
    try:
        cl = corr_llm.classes(eids, pending=True)
    except Exception as e:  # noqa: BLE001 - the column stays blank rather than failing the page
        print(f"event_verdicts classes: {type(e).__name__}: {e}", file=sys.stderr)
        cl = {}
    try:
        nt = {k: {f: v.get(f) for f in ("verdict", "priority", "summary", "model", "at")} for k, v in enrich.load(eids).items()}
    except Exception as e:  # noqa: BLE001
        print(f"event_verdicts notes: {type(e).__name__}: {e}", file=sys.stderr)
        nt = {}
    return {"classes": cl, "notes": nt}


def correlation(sid):
    """Related-events map for a snapshot (correlate.py). Cached until the snapshot, its alerts or the issues change.
    A time range uses its nightly snapshot's map (correlation, AI verdicts and research notes are per report run)."""
    sid = resolve_sid(sid)
    res = snapshot(sid)
    if not res:
        return None
    alerts = store.alerts_recent(2000, suppressed=True)  # suppressed alerts are hidden in the feed but still correlated
    it = issue_tracker()
    _clr = with_cleared({}).get("_cleared_seg") or set()  # includes the segmentation suppress rules
    open_iss = [i for i in it.get("open", []) if (i.get("status", "open") == "open" or str(i.get("status", "")).startswith("open"))
                and risk.seg_key_issue(i["key"]) not in _clr]
    ck = (sid, alerts[0]["id"] if alerts else 0, len(open_iss), len(acks_load_all()), tuple(r["id"] for r in store.seg_suppress_list()), tuple(r["id"] for r in store.ids_suppress_list()),
          lookback.minutes())  # a changed event window (Settings > Site) rebuilds the map at once
    hit = _CORR.get(sid)
    if hit and hit[0] == ck:
        return hit[1]
    with _CORR_LOCK:
        hit = _CORR.get(sid)
        if hit and hit[0] == ck:  # built by the request we waited for
            return hit[1]
        v = _correlation_build(sid, res, alerts, open_iss, ck)
        while len(_CORR) >= 4:  # the latest report + a few time ranges / older reports people are looking at
            _CORR.pop(next(iter(_CORR)))
        _CORR[sid] = (ck, v)
        return v


def correlation_labels(sid):
    """Events of the latest built map for a snapshot, even when a newer alert has made it stale: for lists that only need
    event labels (Decisions on AI pipeline monitoring), so they do not wait for a rebuild. Builds when there is none."""
    hit = _CORR.get(resolve_sid(sid))
    return hit[1] if hit else correlation(sid)


_CORR_BG = threading.Lock()  # at most one background refresh started by correlation_recent()


def correlation_recent(sid):
    """(map, sid it belongs to) without waiting for a rebuild: for AI pipeline monitoring, whose numbers do not need
    the very newest alert. Each new alert or review run makes the cached map stale, and a rebuild takes 10-120 s while
    the correlation worker and ingest thread also run, so the page used to hang. Returns the cached map for sid, else
    the newest cached map of an earlier review run, and starts one background rebuild for sid. Builds in the
    foreground only when nothing is cached (first request after a restart)."""
    rs = resolve_sid(sid)
    hit = _CORR.get(rs)
    used = rs
    if not hit:
        older = [k for k in list(_CORR) if not RANGE_RE.match(k or "") and k < rs]
        if older:
            used = max(older)
            hit = _CORR.get(used)
    if not hit:
        return correlation(sid), rs
    if _CORR_BG.acquire(blocking=False):
        def _refresh():
            try:
                correlation(rs)
            except Exception as e:  # noqa: BLE001
                print(f"correlation refresh {rs}: {type(e).__name__}: {e}", file=sys.stderr)
            finally:
                _CORR_BG.release()
        threading.Thread(target=_refresh, daemon=True, name="corr-refresh").start()
    return hit[1], used


def _correlation_build(sid, res, alerts, open_iss, ck):
    pol = with_cleared(load_json(os.path.join(ROOT, "policy.json"), {}))
    try:
        import mitre
        tech = lambda src, text: [i for _, ids, _ in mitre.rules_for("host" if src == "alert" and text.startswith("host|") else src,
                                                                       text.split("|", 1)[1] if src == "alert" and text.startswith("host|") else text) for i in ids]
    except Exception:  # noqa: BLE001
        tech = lambda src, text: []
    import site_cfg as SITE
    adm = lateral.admin_sessions(res["raw"], pol)
    latest = bool(snapshots()) and snapshots()[-1]["id"] == sid
    v = correlate.build(res["raw"], res["analysis"], alerts, open_iss, adm,
                        SITE.is_internal, lateral._resolver(res["raw"]), tech, latest=latest,
                        cleared=pol.get("_cleared_seg") or set(), triage=res.get("triage"), window=ck[-1] * 60)
    try:  # suppress rules: check off what they cover (the events stay in the correlation)
        import suppress
        suppress.apply(v.get("events") or {}, res["raw"], res["analysis"], open_iss, v.get("related"), sid=sid if latest else None)
    except Exception as e:  # noqa: BLE001
        print(f"suppress: apply failed: {e}", file=sys.stderr)
    try:  # persist every event (sqlite `events`): open until checked off, whatever the time picker says
        import eventstore
        eventstore.upsert(v.get("events") or {}, sid, str(res["raw"].get("generated") or "") or None, v.get("items"))
        eventstore.sync_vulns(v.get("events") or {}, latest)
    except Exception as e:  # noqa: BLE001
        print(f"eventstore: upsert failed: {e}", file=sys.stderr)
    try:  # count how many snapshots each event has been seen in
        import eventseen
        if latest:
            eventseen.bump(v.get("events") or {}, sid)
    except Exception as e:  # noqa: BLE001
        print(f"eventseen: bump failed: {e}", file=sys.stderr)
    try:  # profile what this pass knows (accounts, frequent IPs) and keep the host notes about them current
        import accounts
        accounts.record_users(sid, res["raw"], adm)
        accounts.record_ips(sid, v.get("events") or {})
        if latest:
            accounts.write_notes(SITE.is_internal)
    except Exception as e:  # noqa: BLE001 - profiling must never break correlation
        print(f"accounts: profile pass failed: {e}", file=sys.stderr)
    return v


def autoclose_inputs():
    """(raw, analysis, open fix-list issues, non-closable researched event ids) for the newest snapshot."""
    snaps = snapshots()
    res = snapshot(snaps[-1]["id"]) if snaps else None
    if not res:
        return None
    it = issue_tracker()
    open_iss = [i for i in it.get("open", []) if i.get("status", "open") == "open" or str(i.get("status", "")).startswith("open")]
    try:
        other = [e for e in ((correlation(snaps[-1]["id"]) or {}).get("events") or {}) if e.split("|", 1)[0] not in ("f", "hf", "iss")]
    except Exception:  # noqa: BLE001 - counts only
        other = []
    return res["raw"], res["analysis"], open_iss, other


def review_job():
    """The review job's settings + run state (review_cfg.py / review_job.json) for the AI review and Configuration pages.
    Its model is the event reviewer's model."""
    try:
        cfg, st = review_cfg.get(), review_cfg.status()
    except Exception as e:  # noqa: BLE001 - page still works, schedule just isn't shown
        return {"error": f"review job settings unavailable: {str(e)[:160]}"}
    runs = st.get("runs") or []
    last = next((r for r in runs if r.get("status") != "running"), {})
    try:
        tgt = corr_llm._target()
    except Exception:  # noqa: BLE001
        tgt = {"provider": "", "model": ""}
    return {"job": "review", "name": "Review job", "model": tgt["model"], "provider": tgt["provider"],
            "provider_name": llm_providers.name(tgt["provider"]) if tgt["provider"] else "",
            "interval_minutes": cfg["interval_minutes"], "interval_effective": cfg.get("interval_effective", cfg["interval_minutes"]), "enabled": cfg["enabled"], "next_run_at": review_cfg.next_run(),
            "last_run_at": last.get("started"), "last_status": last.get("status"), "running": st.get("running"),
            "requested": review_cfg.pending_request(),
            "severities": cfg["severities"], "severity_options": cfg["severity_options"],
            "modes": cfg["modes"], "mode_options": cfg["mode_options"], "mode_cats": cfg["mode_cats"], "limit_ranges": cfg["limits"]}


def research_settings():
    """Event research (research.py, started only by Send to research): model, cost caps, web / Elasticsearch access."""
    try:
        cfg = research_cfg.get()
    except Exception as e:  # noqa: BLE001
        return {"error": f"research settings unavailable: {str(e)[:160]}"}
    return {"model": cfg["model"], "provider": cfg["provider"], "provider_name": llm_providers.name(cfg["provider"]) if cfg["provider"] else "",
            "limits": {k: cfg[k] for k in ("max_run_usd", "max_day_usd", "max_run_tokens", "max_batches", "max_searches")},
            "web_research": cfg["web_research"], "es_search": cfg["es_search"],
            "spent_today_usd": round(research_cfg.spent_today(), 2), "limit_ranges": cfg["limits"]}


def acks_load_all():
    try:
        return store.acks_load()
    except Exception:  # noqa: BLE001
        return {}


def issue_tracker():
    """Fix list, computed in SQL (fixlist.py) over every review run's stored issues; runs whose documents are gone
    (runarchive.prune) keep their rows. New or changed runs are evaluated and stored first."""
    snaps = snapshots()
    sig = tuple((s["id"], store.jmtime(os.path.join(DATA, s["id"] + ".json"))) for s in snaps)
    if _issues["sig"] != sig:
        def loader(sid):
            def load():
                raw = store.jload(os.path.join(DATA, sid + ".json"))
                return (raw.get("generated"), raw, store.jload(os.path.join(DATA, sid + ".analysis.json"))) if raw else None
            return load
        if not _issues.get("migrated"):
            fixlist.migrate_blobs()
            _issues["migrated"] = True
        fixlist.sync([(sid, mt, loader(sid)) for sid, mt in sig])
        _issues["val"] = fixlist.track()
        _issues["sig"] = sig
    tr = with_software_vulns(_issues["val"])
    try:  # segmentation fix-list items a suppress rule covers
        cs = with_cleared({}).get("_cleared_seg")
        if cs is not None and getattr(cs, "rules", None) and tr.get("open"):
            tr = dict(tr, open=[i for i in tr["open"] if not (risk.seg_key_issue(i.get("key", "")) in cs)])
    except Exception as e:  # noqa: BLE001
        print(f"seg suppress (issues): {e}", file=sys.stderr)
    return tr


def with_software_vulns(tr):
    """Merge open findings from the Syn software security scan (store.sec_findings) into the tracker as issues."""
    try:
        sv = store.sec_list()
    except Exception:
        return tr
    mk = lambda f: {"key": f["key"], "dev": "", "source": "secscan", "severity": f["severity"], "category": "Software vulnerability",
                    "title": f["title"], "ip": SELF_IP, "host": SELF_HOST, "target": f"Syn ({f['location']})",
                    "fix": f["fix"] or "", "evidence": f"{f['tool']}: {f['location']} {f.get('detail') or ''}".strip(),
                    "first_seen": f["first_seen"], "last_seen": f["last_seen"], "occurrences": 1, "checked": 1,
                    "status": "open" if f["status"] == "open" else "fixed", "fixed_at": f.get("fixed_at"), "recurring": False}
    out = dict(tr)
    out["open"] = list(tr.get("open", [])) + [mk(f) for f in sv if f["status"] == "open"]
    out["fixed"] = [mk(f) for f in sv if f["status"] == "fixed"] + list(tr.get("fixed", []))
    out["open"].sort(key=lambda x: (issues.SEV_ORDER.get(x["severity"], 9), -x.get("occurrences", 1), x["title"]))
    return out


# ---------------------------------------------------------------- audit log (audit.py -> Elasticsearch logs-syn)
AUDIT_GET = {"/api/ti/lookup": "ti.lookup", "/api/audit": "audit.search", "/api/audit/doc": "audit.open", "/api/k8s/pod": "k8s.pod_logs", "/api/k8s/map": "k8s.map", "/api/k8s/cis": "k8s.cis", "/api/k8s/images": "k8s.images"}
AUDIT_TARGET = ("username", "doc", "id", "eid", "key", "pair", "event", "section", "kind", "title", "subject", "route", "provider", "model")


def audit_action_name(path, body):
    """/api/users + {action: add} -> users.add ; /api/acks + {checked} -> acks.check ; /api/login -> auth.login"""
    base = {"/api/login": "auth.login", "/api/logout": "auth.logout", "/api/audit/view": "page.view",
            "/api/account/password": "account.password"}.get(path) or path[len("/api/"):].strip("/").replace("/", ".")
    if path == "/api/acks":
        return base + (".check" if body.get("checked") else ".uncheck")
    act = body.get("action") if isinstance(body, dict) else None
    return f"{base}.{act}" if isinstance(act, str) and re.fullmatch(r"[a-z_-]{1,30}", act) else base


def audit_target(body):
    if not isinstance(body, dict):
        return None
    t = [f"{k}={str(body[k])[:200]}" for k in AUDIT_TARGET if isinstance(body.get(k), (str, int)) and str(body.get(k))]
    return "; ".join(t) or None


MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript",
        ".css": "text/css", ".svg": "image/svg+xml", ".ico": "image/x-icon",
        ".png": "image/png", ".webp": "image/webp", ".gif": "image/gif", ".mp4": "video/mp4", ".json": "application/manifest+json"}


class H(BaseHTTPRequestHandler):
    server_version = "Syn"
    sys_version = ""  # don't advertise the Python version
    # HTTP/1.1 keep-alive: a page load makes 10-30 API calls; reusing the TLS connection saves a handshake per call (the
    # handshake runs in the accept loop, so it also serialised concurrent requests). Every response sends Content-Length;
    # the chat stream closes its connection. Idle connections are dropped after `timeout` seconds.
    protocol_version = "HTTP/1.1"
    timeout = 30

    def setup(self):
        super().setup()  # applies `timeout` to the socket first, so a stalled handshake cannot hold the thread forever
        self._tls_ok = True
        if isinstance(self.request, ssl.SSLSocket):
            try:
                self.request.do_handshake()
            except (ssl.SSLError, OSError):  # scanners / plain-HTTP clients: drop quietly, as the accept loop used to
                self._tls_ok = False

    def handle(self):
        if self._tls_ok:
            super().handle()

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % a))

    def send_response(self, code, message=None):
        self._code = code  # for the audit entry of this request
        super().send_response(code, message)

    def _audit(self, user, role, act, method, path, params=None, target=None, message=None, category="web"):
        code = getattr(self, "_code", None)
        out = "success" if code and code < 400 else "failure"
        try:
            audit.action(user, act, role=role, ip=self._client_ip(), outcome=out, method=method, path=path, status=code, params=params,
                         target=target, message=message or f"{user or '-'} {act} -> {code}", category=category,
                         ua=self.headers.get("User-Agent"))
        except Exception as e:  # noqa: BLE001 - auditing must never break a request
            print(f"audit failed: {e}", file=sys.stderr)

    COOKIE = "netmon_session"
    PUBLIC = {"/login", "/login.html", "/login.js", "/style.css", "/healthz", "/api/login",
              "/sw.js", "/manifest.json", "/valk-icon-192.png", "/valk-icon-512.png",
              "/syn.webp", "/syn-guardian.webp", "/syn-login-glow.webp", "/valk-head.png", "/valk-wordmark.webp"}  # PWA shell: no data in these

    def _user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return auth.session_user(c[self.COOKIE].value) if self.COOKIE in c else None

    def _client_ip(self):
        """Real client address. cloudflared connects from loopback, so only then trust Cloudflare's header."""
        peer = self.client_address[0]
        if peer in ("127.0.0.1", "::1"):
            fwd = (self.headers.get("CF-Connecting-IP") or "").strip()
            if re.fullmatch(r"[0-9a-fA-F:.]{2,45}", fwd):
                return fwd
        return peer

    def _deny(self, path):
        if path.startswith("/api/"):
            return self._json({"error": "login required"}, 401)
        self.send_response(302)
        self.send_header("Location", "/login")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send(self, code, body, ctype, cache="no-store", pre_gz=None):
        """pre_gz: the body already gzipped (a cached response), sent as is to clients that accept gzip."""
        if isinstance(body, str):
            body = body.encode()
        if self.command == "POST" and not getattr(self, "_body_read", False):
            self.close_connection = True  # body not (fully) read: don't reuse this connection
        gz = "gzip" in self.headers.get("Accept-Encoding", "") and len(body) > 1024
        if gz:
            body = pre_gz if pre_gz is not None else gzip.compress(body, 5)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for c in getattr(self, "_pending_cookies", []):
            self.send_header("Set-Cookie", c)
        self._pending_cookies = []
        for k_, v_ in getattr(self, "_extra_headers", []):
            self.send_header(k_, v_)
        self._extra_headers = []
        self._sec_headers()
        if gz:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        self.wfile.write(body)

    def _sec_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; "
                         "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; worker-src 'self'; manifest-src 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")

    def _chat_send(self, user, body):
        """Run one chat turn (chat.py) and send its events to the browser as server-sent events (text/event-stream)."""
        cid, text = str(body.get("id", "")), str(body.get("text", "")).strip()
        if not text:
            return self._json({"error": "empty message"}, 400)
        if len(text) > chat.MAX_INPUT:
            return self._json({"error": f"message too long (max {chat.MAX_INPUT} characters)"}, 400)
        if not chat.owns(user, cid):
            return self._json({"error": "no such chat"}, 404)
        err = chat.rate_check(user)
        if err:
            return self._json({"error": err}, 429)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-transform")
        self.send_header("X-Accel-Buffering", "no")
        self._sec_headers()
        self.end_headers()
        self.close_connection = True

        def emit(ev, data):
            self.wfile.write(f"event: {ev}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n".encode())
            self.wfile.flush()
        chat_model, m = None, body.get("model")
        if isinstance(m, dict) and m.get("model") and auth.role_of(user) == "admin":
            m = {"provider": str(m.get("provider", ""))[:40], "model": str(m.get("model", ""))[:120]}
            if llm_allowed(m["provider"], m["model"]):
                chat_model = m
        print(f"chat: {user} -> {cid} ({len(text)} chars){' model ' + chat_model['model'] if chat_model else ''}", file=sys.stderr)
        rec, t0 = {}, time.time()
        try:
            emit("start", {})
            _priv = auth.role_of(user) in ("admin", "defender")  # only admins / network defenders may choose; others get the defaults (Elasticsearch on, web off)
            chat.stream(user, cid, text, emit, body.get("context"), chat_model, rec,
                        es=bool(body.get("es", True)) if _priv else True, web=bool(body.get("web", False)) if _priv else False,
                        vr=bool(body.get("vr", True)) if _priv else False)
        except (BrokenPipeError, ConnectionResetError):
            print(f"chat: {user} disconnected mid-answer", file=sys.stderr)
            rec.update(status="disconnected", error="browser disconnected mid-answer")
        except Exception as e:  # provider down / timeout: tell the browser, keep the server alive
            print(f"chat error for {user}: {e.__class__.__name__}: {e}", file=sys.stderr)
            rec.update(status="failed", error=f"{e.__class__.__name__}: {e}")
            try:
                emit("end", {"status": "failed", "error": "The assistant is unavailable right now. Try again in a minute."})
            except OSError:
                pass
        finally:
            try:
                audit.llm("chat", rec.get("provider") or "", rec.get("model") or "", user=user, prompt=rec.get("input") or text,
                          response=rec.get("answer"), seconds=round(time.time() - t0, 2), error=rec.get("error") or None, session=cid,
                          tools=rec.get("tools"), status=rec.get("status"), usage=rec.get("usage"),
                          message=f"Ask AI: {user} - {re.sub(chr(92) + 's+', ' ', text)[:100]} ({rec.get('status')})")
            except Exception as e:  # noqa: BLE001
                print(f"audit (chat) failed: {e}", file=sys.stderr)

    def _chat(self, user, body):
        if not chat.enabled():
            return self._json({"error": "chat is not configured on this server"}, 503)
        act, cid = body.get("action"), str(body.get("id", ""))
        try:
            if act == "list":
                return self._json({"chats": chat.sessions(user), "max_input": chat.MAX_INPUT})
            if act == "new":
                return self._json({"id": chat.create(user)})
            if act == "history":
                h = chat.history(user, cid)
                return self._json({"messages": h}) if h is not None else self._json({"error": "no such chat"}, 404)
            if act == "delete":
                return self._json({"ok": True}) if chat.delete(user, cid) else self._json({"error": "no such chat"}, 404)
            if act == "send":
                return self._chat_send(user, body)
        except Exception as e:
            print(f"chat {act} error for {user}: {e.__class__.__name__}: {e}", file=sys.stderr)
            return self._json({"error": "The assistant is unavailable right now."}, 502)
        return self._json({"error": "bad action"}, 400)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, separators=(",", ":"), default=str), "application/json")

    def do_POST(self):
        self._code, self._aud, self._body_read = None, {"path": urlparse(self.path).path}, False
        ro = self._aud["path"] in ("/api/audit/view", "/api/login")  # page-view records / sign-in change no event
        if not ro:
            _OPEN_COUNT.update(val=None, gen=_OPEN_COUNT["gen"] + 1)  # a change may close / reopen events: recount on next ask
        try:
            self._do_post()
        finally:  # every POST is a user action: one audit entry with the outcome (status code), secrets redacted
            if not ro:
                _OPEN_COUNT.update(val=None, gen=_OPEN_COUNT["gen"] + 1)  # and once more after it landed (a count taken meanwhile is stale)
            a = self._aud
            body = a.get("body") if isinstance(a.get("body"), dict) else {}
            user = a.get("user") or (str(body.get("username", ""))[:64] if a["path"] == "/api/login" else None)
            if a["path"] == "/api/chat" and body.get("action") in ("list",):
                pass  # the chat page's own refresh of its session list, not an action
            else:
                self._audit(user, a.get("role"), audit_action_name(a["path"], body), "POST", a["path"],
                            params={k: v for k, v in body.items() if k != "username" or a["path"] != "/api/login"},
                            target=audit_target(body), category="authentication" if a["path"] in ("/api/login", "/api/logout") else "web")

    def _do_post(self):
        u = urlparse(self.path)
        # CSRF guard: browsers can't send this header cross-site without a CORS preflight we never approve
        if self.headers.get("X-Netmon") != "1" or "application/json" not in self.headers.get("Content-Type", ""):
            return self._json({"error": "bad request"}, 400)
        try:
            n = int(self.headers.get("Content-Length") or 0)
            # 64 KB cap, except a signed-in bulk check-off ("Check all" on thousands of rows sends ~100 B per row)
            cap = 8 * 1024 * 1024 if u.path == "/api/acks" and self._user() else 65536
            if n > cap:  # never parse a truncated body (that gave "Unterminated string ..." errors)
                return self._json({"error": f"request too large ({n} bytes, limit {cap})"}, 413)
            body = json.loads(self.rfile.read(n) or b"{}")
            self._body_read = True  # keep-alive: an unread request body tail would be parsed as the next request
            self._aud["body"] = body
            if u.path == "/api/login":
                cookie, err = auth.login(str(body.get("username", "")), str(body.get("password", "")), self._client_ip())
                if err:
                    print(f"login failed for {str(body.get('username', ''))[:40]!r} from {self._client_ip()}", file=sys.stderr)
                    return self._json({"error": err}, 401)
                self._pending_cookies = [f"{self.COOKIE}={cookie}; Path=/; Max-Age={auth.SESSION_TTL}; HttpOnly; Secure; SameSite=Strict"]
                return self._json({"ok": True})
            user = self._user()
            if not user:
                return self._json({"error": "login required"}, 401)
            role = auth.role_of(user)
            self._aud.update(user=user, role=role)
            if role == "user" and u.path not in USER_POST:
                return self._json({"error": "your account can only view the alerts for its assigned devices"}, 403)
            if role != "admin" and u.path.startswith(ADMIN_POST) and not (role == "defender" and u.path in DEFENDER_POST):
                print(f"access denied: {user} ({role}) POST {u.path}", file=sys.stderr)
                return self._json({"error": "only an admin can change settings, users or models"}, 403)
            if u.path == "/api/reports":  # Reports page: start a report job (runs in the background) or delete one
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can build reports"}, 403)
                import reportbuilder
                if str(body.get("action", "")).startswith("queue_"):  # the incident queue: events waiting to go into one report
                    try:
                        return self._json({"ok": True, "queue": reportbuilder.queue_edit(user, str(body["action"]), body.get("eid"))})
                    except ValueError as e:
                        return self._json({"error": str(e)[:300]}, 400)
                if body.get("action") == "delete":
                    ok = reportbuilder.delete(str(body.get("id", ""))[:40], user, role == "admin")
                    return self._json({"ok": ok}, 200 if ok else 404)
                try:
                    opts = reportbuilder.clean_opts(body)
                    rid = reportbuilder.start(user, opts)
                except (ValueError, RuntimeError) as e:
                    return self._json({"error": str(e)[:300]}, 400)
                print(f"report {rid}: {user} started a {opts['mode']} report ({opts['scope']})", file=sys.stderr)
                return self._json({"ok": True, "id": rid})
            if u.path == "/api/logout":
                self._pending_cookies = [f"{self.COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"]
                return self._json({"ok": True})
            if u.path == "/api/chat":
                return self._chat(user, body)
            if u.path == "/api/range":  # header time picker: a start/end that isn't a nightly snapshot window
                return self._json(*range_request(body))
            if u.path == "/api/audit/view":  # the browser reports a page view; do_POST writes the audit entry
                self._aud["body"] = {"route": str(body.get("route", ""))[:200]}
                return self._json({"ok": True})
            if u.path == "/api/account/welcome":  # new-user setup walkthrough finished or skipped
                auth.welcome_done(user)
                return self._json({"ok": True})
            if u.path == "/api/account/password":
                cookie, err = auth.change_own_password(user, str(body.get("current", "")), str(body.get("password", "")), self._client_ip())
                if err:
                    print(f"password change failed for {user!r} from {self._client_ip()}: {err}", file=sys.stderr)
                    return self._json({"error": err}, 400)
                self._pending_cookies = [f"{self.COOKIE}={cookie}; Path=/; Max-Age={auth.SESSION_TTL}; HttpOnly; Secure; SameSite=Strict"]
                print(f"password changed by {user} from {self._client_ip()} (other sessions signed out)", file=sys.stderr)
                try:
                    store.alerts_add([(f"account|pw|{user}|{int(time.time())}", f"Dashboard account '{user}' changed its password "
                                       f"(from {self._client_ip()}). Other sessions were signed out. If this wasn't you, reset it on the Users page.",
                                       "urgent", ["ip:" + SELF_IP, "host:" + SELF_HOST])], source="account")
                except Exception as e:  # a failed notification must not undo a successful password change
                    print(f"password-change alert not queued: {e}", file=sys.stderr)
                return self._json({"ok": True})
            if u.path == "/api/users":
                act, name = body.get("action"), str(body.get("username", "")).strip()
                if act == "add":
                    err = auth.add(name, str(body.get("password", "")), str(body.get("role") or "user"))
                elif act == "role":
                    err = auth.set_role(name, str(body.get("role", "")), user)
                elif act == "delete":
                    err = auth.delete(name, user)
                elif act == "password":
                    err = auth.set_password(name, str(body.get("password", "")), actor=user, current=str(body.get("current", "")))
                elif act == "devices":  # assign devices to a user = the devices they get alerts / the bell count for
                    mode = str(body.get("mode", "all"))
                    devs = [str(x)[:120] for x in (body.get("devices") or [])][:500]
                    err = (None if name in {x["username"] for x in auth.public_list()} else "no such user") \
                        or (None if mode in ("all", "some") else "mode must be all or some") \
                        or ("pick at least one device, or choose All devices" if mode == "some" and not devs else None) \
                        or ("a User can only be given specific devices, not All devices" if mode == "all" and auth.role_of(name) == "user" else None)
                    if not err:
                        store.prefs_set(name, mode, devs)
                        print(f"user admin: {user} assigned {name} -> {mode} ({len(devs)} devices)", file=sys.stderr)
                else:
                    err = "unknown action"
                if err:
                    return self._json({"error": err}, 400)
                print(f"user admin: {user} {act} {name}", file=sys.stderr)
                return self._json({"ok": True, "users": auth.public_list(), "me": user})
            if u.path == "/api/push/subscribe":
                sub = body.get("subscription") or {}
                if not str(sub.get("endpoint", "")).startswith("https://") or not (sub.get("keys") or {}).get("p256dh"):
                    return self._json({"error": "invalid subscription"}, 400)
                store.push_sub_save(sub, user, self.headers.get("User-Agent", ""))
                print(f"push: {user} subscribed {sub['endpoint'][:50]}…", file=sys.stderr)
                return self._json({"ok": True, "subscribers": len(store.push_subs())})
            if u.path == "/api/push/unsubscribe":
                store.push_sub_delete(str(body.get("endpoint", "")))
                return self._json({"ok": True})
            if u.path == "/api/push/test":
                ep = str(body.get("endpoint", ""))
                subs = [s for s in store.push_subs() if (not ep or s["endpoint"] == ep) and (role == "admin" or s.get("user") == user)]
                res = [pushsvc.send(s, {"title": "Syn: test notification", "body": f"Notifications are working on this device ({user}).",
                                        "tag": "netmon-test", "url": "/#/alerts", "severity": "urgent"}) for s in subs]
                return self._json({"sent": sum(1 for ok, _ in res if ok), "errors": [e for ok, e in res if not ok], "targets": len(subs)})
            if u.path == "/api/push/prefs":
                mode = str(body.get("mode", "all"))
                devs = [str(x)[:120] for x in (body.get("devices") or [])][:500]
                if mode == "some" and not devs:
                    return self._json({"error": "pick at least one device, or choose All devices"}, 400)
                p = store.prefs_set(user, mode, devs)
                print(f"push prefs: {user} -> {mode} ({len(devs)} devices)", file=sys.stderr)
                return self._json({"prefs": p})
            if u.path.startswith("/api/config/integrations/"):
                parts = u.path.split("/")  # /api/config/integrations/<section>[/test]
                sec = parts[4] if len(parts) > 4 else ""
                try:
                    if len(parts) > 5 and parts[5] == "test":
                        return self._json(integrations.test(sec, body))
                    r = integrations.save(sec, body, user)
                    print(f"integrations: {user} saved {sec} (url={'set' if body.get('url') else 'default'}, "
                          f"key={'cleared' if body.get('clear_key') else 'changed' if body.get('api_key') else 'kept'})", file=sys.stderr)
                    return self._json({**r, "admin": True})
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
            if u.path in ("/api/config/triage", "/api/config/triage/reopen", "/api/config/triage/run", "/api/config/triage/reopen-guard", "/api/config/review-schedule"):
                if u.path == "/api/config/review-schedule":
                    try:
                        mins = int(body.get("hours") or 0) * 60 + int(body.get("minutes") or 0)
                        review_cfg.put({"interval_minutes": mins}, user)
                    except (TypeError, ValueError) as e:
                        return self._json({"error": f"could not change the review job schedule: {str(e)[:200]}"}, 400)
                    print(f"review schedule: {user} -> every {mins} min", file=sys.stderr)
                inp = autoclose_inputs()
                if u.path == "/api/config/triage":
                    ns = autoclose.set_settings(body, user)
                    print(f"autoclose settings: {user} on={[o for o in autoclose.OPTS if ns.get(o)]} min_conf={ns['min_conf']} "
                          f"expire_days={ns['expire_days']} host_hold={ns['host_hold']} protect={ns['protect']}", file=sys.stderr)
                elif u.path == "/api/config/triage/reopen":
                    k = body.get("kind")
                    autoclose.reopen_all(user, k if k in autoclose.OPTS else None)
                elif u.path == "/api/config/triage/run" and inp:
                    autoclose.run(*inp, trigger=f"run now ({user})")
                elif u.path == "/api/config/triage/reopen-guard" and inp:  # reopen AI closures guard 1/2 would hold back today
                    autoclose.run(*inp, trigger=f"reopen held ({user})", reopen_guard=True)
                r = autoclose.run(*inp, dry=True) if inp else {"settings": autoclose.settings()}
                return self._json({**r, "review": review_job(), "admin": True})
            if u.path == "/api/llm/config":  # choose the model of the event reviewer (also used by the review job), event research or the chat
                sec, prov, model = str(body.get("section", "")), str(body.get("provider", "")), str(body.get("model", ""))[:120]
                if sec == "vr_planner" and (not prov or llm_allowed(prov, model)):  # Velociraptor planner; none = the event reviewer's model
                    res = corr_llm.set_vr_planner(prov, model if prov else "", user)
                    print(f"llm config: {user} set vr_planner -> {prov or 'event reviewer'}/{model if prov else ''}", file=sys.stderr)
                    return self._json({"ok": True, sec: res})
                if sec == "es_planner" and not prov:  # no dedicated planner: the event reviewer plans its own searches
                    res = corr_llm.set_es_planner("", "", user)
                    print(f"llm config: {user} set es_planner -> none (event reviewer plans)", file=sys.stderr)
                    return self._json({"ok": True, sec: res})
                if sec not in ("correlation", "research", "chat", "es_planner") or not llm_allowed(prov, model):
                    return self._json({"error": "unknown section, provider or model"}, 400)
                if sec == "es_planner":
                    res = corr_llm.set_es_planner(prov, model, user)
                elif sec == "correlation":
                    corr_llm.set_correlation(prov, model, user)
                    res = corr_llm.config()["correlation"]
                elif sec == "chat":
                    corr_llm.set_chat(prov, model, user)
                    res = corr_llm.config()["chat"]
                else:
                    research_cfg.put({"provider": prov, "model": model}, user)
                    res = research_settings()
                print(f"llm config: {user} set {sec} -> {prov}/{model}", file=sys.stderr)
                return self._json({"ok": True, sec: res})
            if u.path == "/api/esqgrade":  # admin (ADMIN_POST): weekly grading of the Elasticsearch planner
                import esqgrade
                if body.get("action") != "save":
                    return self._json({"error": "unknown action"}, 400)
                try:
                    return self._json({"ok": True, "item": esqgrade.save(str(body.get("id") or ""), body.get("place"), body.get("missed"),
                                                                         body.get("same"), body.get("better"), user)})
                except (ValueError, KeyError) as e:
                    return self._json({"error": str(e)}, 400)
            if u.path == "/api/esqreview":  # admin (ADMIN_POST): Elasticsearch planning review - save verdicts / run own search
                import esqreview
                try:
                    if body.get("action") == "run":
                        return self._json({"ok": True, "result": esqreview.run(body.get("id"), body.get("query"))})
                    if body.get("action") == "justify":
                        return self._json({"ok": True, **esqreview.justify(body.get("id"), body.get("query"))})
                    if body.get("action") == "translate":
                        return self._json({"ok": True, **esqreview.translate(body.get("id"), body.get("text"), user)})
                    if body.get("action") == "accept_all":
                        r = esqreview.accept_all(user)
                        print(f"esqreview: {user} accepted all suggested thumbs: {r}", file=sys.stderr)
                        return self._json({"ok": True, **r})
                    if body.get("action") == "save":
                        return self._json({"ok": True, "item": esqreview.save(body.get("id"), body.get("marks") or {}, body.get("mine") or [], body.get("note"), user)})
                except KeyError:
                    return self._json({"error": "no such item"}, 404)
                except (TypeError, ValueError, RuntimeError) as e:
                    return self._json({"error": str(e)[:300]}, 400)
                return self._json({"error": "bad action"}, 400)
            if u.path == "/api/llm/chat-vr":  # may the Ask AI chat collect Velociraptor host state
                res = corr_llm.set_chat_vr(bool(body.get("enabled")), user)
                print(f"llm chat-vr: {user} set enabled={res['enabled']}", file=sys.stderr)
                return self._json({"ok": True, "chat_vr": res})
            if u.path == "/api/llm/reuse":  # verdict reuse (recycle) window in hours, 0 = never
                try:
                    res = corr_llm.set_reuse(body.get("hours"), user)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                print(f"llm reuse: {user} set hours={res['hours']}", file=sys.stderr)
                return self._json({"ok": True, "reuse": res})
            if u.path == "/api/llm/chat-es":  # may the Ask AI chat search Elasticsearch
                res = corr_llm.set_chat_es(bool(body.get("enabled")), user)
                print(f"llm chat-es: {user} set enabled={res['enabled']}", file=sys.stderr)
                return self._json({"ok": True, "chat_es": res})
            if u.path == "/api/llm/clef-server":  # admin (ADMIN_POST prefix /api/llm/clef): decision-model server via the host broker
                act = str(body.get("action") or "status")
                if act not in ("status", "save", "start", "stop", "restart", "enable", "disable"):
                    return self._json({"error": "bad action"}, 400)
                try:
                    res = corr_llm.broker("/clef", {"action": act, "settings": body.get("settings") or {}, "user": user}, timeout=120)
                except Exception as e:  # noqa: BLE001
                    return self._json({"error": str(e)[:300]}, 502)
                print(f"clef server: {user} {act}", file=sys.stderr)
                return self._json(res)
            if u.path == "/api/llm/clef":  # decision model stage of the correlation review: on/off and yes thresholds
                import clef
                try:
                    res = clef.set_config(user, body.get("enabled"), body.get("related_min"), body.get("api_key"), bool(body.get("clear_key")))
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                pass  # logged by the generic POST audit
                print(f"llm clef: {user} set enabled={res['enabled']} related_min={res['related_min']} key_set={res['key_set']}", file=sys.stderr)
                return self._json({"ok": True, "clef": res})
            if u.path == "/api/llm/webcache":  # Syn web cache: on/off, days kept, or clear it
                try:
                    res = corr_llm.clear_web_cache(user) if body.get("action") == "clear" else corr_llm.set_web_cache(bool(body.get("enabled")), body.get("days"), user)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"llm webcache: {user} {body.get('action') or 'set'} enabled={res['enabled']} days={res['days']}", file=sys.stderr)
                return self._json({"ok": True, "web_cache": res})
            if u.path == "/api/llm/lookupplan":  # look-ups first (planning call before deciding)
                res = corr_llm.set_lookup_plan(bool(body.get("enabled")), user)
                print(f"llm lookupplan: {user} set enabled={res['enabled']}", file=sys.stderr)
                return self._json({"ok": True, "lookup_plan": res})
            if u.path == "/api/eppolicy":  # admin only (ADMIN_POST): endpoint policy groups, their switches and members
                import eppolicy
                try:
                    res = eppolicy.edit(user, body, validate=cfg_validate)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"eppolicy: {user} {body.get('action')} group {res.get('id')}" + (f" ({res['moved']} devices)" if "moved" in res else ""), file=sys.stderr)
                return self._json({"ok": True, **res})
            if u.path == "/api/llm/velociraptor":  # Velociraptor host look-ups before the event review: on/off, hosts per event
                try:
                    res = corr_llm.set_velociraptor(bool(body.get("enabled")), body.get("max", corr_llm.VR_MAX_DEFAULT), user)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"llm velociraptor: {user} set enabled={res['enabled']} max={res['max']}", file=sys.stderr)
                return self._json({"ok": True, "velociraptor": res})
            if u.path == "/api/llm/websearch":  # may the event reviewer search the web (Integrations > Web search, e.g. Firecrawl), how often per event
                try:
                    res = corr_llm.set_web_search(bool(body.get("enabled")), body.get("max"), user)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"llm websearch: {user} set enabled={res['enabled']} max={res['max']}", file=sys.stderr)
                return self._json({"ok": True, "web_search": res})
            if u.path == "/api/llm/esqueries":  # may the event reviewer search Elasticsearch, and how often per event
                try:
                    res = corr_llm.set_es_queries(bool(body.get("enabled")), body.get("max"), user)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"llm esqueries: {user} set enabled={res['enabled']} max={res['max']}", file=sys.stderr)
                return self._json({"ok": True, "es_queries": res})
            if u.path == "/api/llm/notes-consolidate":  # admin (ADMIN_POST prefix /api/llm/notes): nightly host note consolidation
                try:
                    if body.get("action") == "run":
                        if not notes_consolidate.start("manual", user, full=bool(body.get("all"))):
                            return self._json({"error": "a consolidation is already running"}, 409)
                        print(f"notes consolidation: started by {user}", file=sys.stderr)
                    else:
                        notes_consolidate.set_cfg(user, enabled=body.get("enabled"), at_time=body.get("time"), tz=body.get("tz"))
                        print(f"notes consolidation: {user} set {dict((k, body.get(k)) for k in ('enabled', 'time', 'tz'))}", file=sys.stderr)
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                return self._json({"ok": True, "notes_consolidate": notes_consolidate.view()})
            if u.path == "/api/llm/notes":  # most host / user notes the event reviewer gets per event
                try:
                    res = corr_llm.set_notes_limit(body.get("max"), user, body.get("chars"), body.get("per_subject"), body.get("expire_days"))
                except (TypeError, ValueError) as e:
                    return self._json({"error": str(e)[:200]}, 400)
                print(f"llm notes: {user} set max notes per event={res['max']}, note characters={res['chars']}, per subject={res['per_subject']}, expire days={res['expire_days']}", file=sys.stderr)
                return self._json({"ok": True, "context_notes": res})
            if u.path == "/api/llm/review":  # review job: on/off, event modes, run now (admin)
                if body.get("action") == "run":
                    review_cfg.request(user)
                    print(f"review job: {user} requested a run", file=sys.stderr)
                    return self._json({"ok": True, "review": review_job()})
                fields = {k: body[k] for k in ("enabled", "severities", "modes") if k in body}
                try:
                    review_cfg.put(fields, user)
                except ValueError as e:
                    return self._json({"error": str(e)[:300]}, 400)
                enrich._QCACHE.clear()
                print(f"review job: {user} set {fields}", file=sys.stderr)
                return self._json({"ok": True, "review": review_job()})
            if u.path == "/api/llm/research":  # event research (Send to research): cost caps, web / Elasticsearch access (admin)
                fields = {k: body[k] for k in ("max_run_usd", "max_day_usd", "max_run_tokens", "max_batches", "max_searches", "web_research", "es_search") if k in body}
                try:
                    research_cfg.put(fields, user)
                except ValueError as e:
                    return self._json({"error": str(e)[:300]}, 400)
                print(f"event research: {user} set {fields}", file=sys.stderr)
                return self._json({"ok": True, "research": research_settings()})
            if u.path == "/api/alerts/mutes":  # remove a saved mute rule: its cleared alerts return to the feed
                if body.get("action") != "remove":
                    return self._json({"error": "action must be remove"}, 400)
                try:
                    mid = int(body.get("id") or 0)
                except (TypeError, ValueError):
                    return self._json({"error": "id must be a mute rule number"}, 400)
                lk, n = store.mute_remove(mid)
                if lk is None:
                    return self._json({"error": "no such mute rule"}, 404)
                try:
                    if lk:
                        corr_llm.set_limits(user, None, None, None, None, None, lk, None)
                except Exception as e:  # noqa: BLE001 - the matching never-send rule may already be gone
                    print(f"mute remove: limits rule: {e}", file=sys.stderr)
                _CORR.clear()
                print(f"alert mute: {user} removed rule {body.get('id')}; {n} alerts restored", file=sys.stderr)
                return self._json({"ok": True, "restored": n})
            if u.path == "/api/llm/review-limits":  # which candidate links the event reviewer never sees (admin and defender: DEFENDER_POST)
                try:
                    corr_llm.set_limits(user, body.get("skip_pairs"), body.get("exclude"), body.get("unexclude"), body.get("max_links"), body.get("rule"), body.get("unrule"), body.get("pair_modes"), classify=body.get("classify"), window=body.get("window"), discard_days=body.get("discard_days"), event_kinds=body.get("event_kinds"))
                except ValueError as e:
                    print(f"review-limits: {user}: rejected: {e}", file=sys.stderr)
                    return self._json({"error": str(e)[:300]}, 400)
                cleared = 0
                if body.get("ids_suppress") or body.get("unids_suppress"):  # IDS signature (+ optional host): hidden everywhere in Syn
                    try:
                        if body.get("unids_suppress"):
                            store.ids_suppress_remove(body["unids_suppress"])
                            print(f"ids suppress: {user} removed rule {body['unids_suppress']}", file=sys.stderr)
                        else:
                            sp = body["ids_suppress"]
                            rid = store.ids_suppress_add(sp.get("sig"), sp.get("host"), user)
                            print(f"ids suppress: {user} added rule {rid} {json.dumps(sp)[:200]}", file=sys.stderr)
                        _CORR.clear()
                    except ValueError as e:
                        return self._json({"error": str(e)[:300]}, 400)
                    return self._json({"ok": True, "ids_rules": store.ids_suppress_list()})
                if body.get("seg_suppress") or body.get("unseg_suppress"):  # segmentation violations: hide by source IP / destination IP / ports; not correlated
                    try:
                        if body.get("unseg_suppress"):
                            store.seg_suppress_remove(body["unseg_suppress"])
                            print(f"seg suppress: {user} removed rule {body['unseg_suppress']}", file=sys.stderr)
                        else:
                            sp = body["seg_suppress"]
                            rid = store.seg_suppress_add(sp.get("src"), sp.get("dst"), sp.get("ports"), user)
                            print(f"seg suppress: {user} added rule {rid} {json.dumps(sp)[:200]}", file=sys.stderr)
                        _CORR.clear()
                    except ValueError as e:
                        return self._json({"error": str(e)[:300]}, 400)
                    return self._json({"ok": True, "seg_rules": store.seg_suppress_list()})
                if body.get("suppress") or body.get("unsuppress"):  # suppress rules: hide a finding by signature (+ artifact), still correlated
                    try:
                        import suppress
                        sp = body.get("suppress") or {}
                        swept = 0
                        if body.get("unsuppress"):
                            r = suppress.remove(body["unsuppress"])
                            print(f"suppress: {user} removed rule {body['unsuppress']}: reopened {r[0]} item(s), restored {r[1]} alert(s)", file=sys.stderr)
                        else:
                            rid, cleared = store.suppress_add(sp.get("name"), sp.get("art_type"), sp.get("art"), user)
                            print(f"suppress: {user} added rule {rid} {json.dumps(sp)[:200]}; hid {cleared} alert(s)", file=sys.stderr)
                            swept = suppress.sweep_open(rid)  # also close the stored open findings (any age) the rule covers
                        _CORR.clear()
                        sid0 = (snapshots() or [{"id": ""}])[-1]["id"]
                        correlation(sid0)  # applies the rules to the events now
                    except ValueError as e:
                        return self._json({"error": str(e)[:300]}, 400)
                    return self._json({"ok": True, "cleared_alerts": cleared, "cleared_open": swept, "limits": corr_llm.limits_view(correlation(sid0) or {})})
                if body.get("rule") and body.get("clear_alerts"):  # muting an alert class: save the mute rule (applied to every future alert) and clear the alerts that already fired
                    try:
                        rl = {k: str(body["rule"].get(k) or "").strip() for k in ("name", "host")}
                        lk = "rule|" + "|".join([rl["name"].lower()[:200], rl["host"].lower()[:200], "", str(body["rule"].get("scope") or "both")])
                        _mid, cleared = store.mute_add(rl["name"], rl["host"], user, lk)
                        _CORR.clear()
                    except Exception as e:  # noqa: BLE001
                        print(f"clear alerts failed: {e}", file=sys.stderr)
                print(f"review limits: {user} cleared {cleared} alerts; set {json.dumps({k: body[k] for k in ('skip_pairs', 'exclude', 'unexclude', 'max_links', 'rule', 'unrule', 'pair_modes', 'classify', 'window', 'discard_days') if k in body})[:300]}", file=sys.stderr)
                return self._json({"ok": True, "cleared_alerts": cleared, "limits": corr_llm.limits_view(correlation((snapshots() or [{"id": ""}])[-1]["id"]) or {})})
            if u.path in ("/api/aireview/clear-review", "/api/aireview/clear-queue", "/api/aireview/clear-research"):  # admin: empty a queue (see ADMIN_POST)
                try:
                    if u.path.endswith("review"):
                        n = corr_llm.clear_pending([x["id"] for x in (snapshots() or [])][-3:], user)
                        what, res = "review queue", {"dismissed": sum(n.values())}
                    else:
                        res = enrich.clear_queue(user, False)
                        what = "event queue"
                        if res.get("error"):
                            return self._json(res, 400)
                        enrich._QCACHE.clear()
                except Exception as e:  # noqa: BLE001
                    return self._json({"error": str(e)[:300]}, 500)
                print(f"queue cleared: {user} emptied the {what} {json.dumps(res)[:200]}", file=sys.stderr)
                return self._json({"ok": True, **res})
            if u.path == "/api/llm/providers":  # admin-added AI providers (any OpenAI-compatible or Anthropic API with a key)
                act = str(body.get("action") or "")
                try:
                    if act == "save" and str(body.get("id") or "") == llm_providers.LOCAL:
                        res = llm_providers.save_local(body, user)
                        print(f"llm providers: {user} set local (LM Studio) enabled={res['enabled']} rate_per_hour={res['rate_per_hour']}",
                              file=sys.stderr)
                        return self._json({"ok": True, "provider": res, "providers": llm_providers.public()})
                    if act == "save":
                        res = llm_providers.save(body, user)
                        print(f"llm providers: {user} saved {res['name']!r} ({res['type']}, {res['base_url']}, {len(res['models'])} models, "
                              f"key={'changed' if body.get('api_key') else 'kept'})", file=sys.stderr)
                        return self._json({"ok": True, "provider": res, "providers": llm_providers.public()})
                    if act == "delete":
                        pid = str(body.get("id") or "")
                        cfg, rj = corr_llm.config(), research_cfg.get()
                        use = [n for n, p in (("event reviewer", cfg["correlation"]["provider"]), ("chat", cfg["chat"]["provider"]),
                                              ("event research", rj["provider"])) if p == llm_providers.PREFIX + pid]
                        if use:
                            return self._json({"error": f"this provider is used by the {' and the '.join(use)} - pick another model there first"}, 400)
                        llm_providers.delete(pid)
                        print(f"llm providers: {user} deleted provider {pid}", file=sys.stderr)
                        return self._json({"ok": True, "providers": llm_providers.public()})
                    if act == "test":
                        return self._json(llm_providers.test(body))
                    if act == "models":
                        return self._json(llm_providers.fetch_models(body))
                except ValueError as e:
                    return self._json({"error": str(e)[:300]}, 400)
                except RuntimeError as e:  # provider rejected the key / unreachable (key already scrubbed)
                    return self._json({"error": str(e)[:400]}, 502)
                return self._json({"error": "unknown action"}, 400)
            if u.path == "/api/aireview":  # override or re-review one AI verdict
                act, pr = str(body.get("action", "")), str(body.get("pair", ""))
                if act not in ("confirm", "reject", "rereview"):
                    return self._json({"error": "action must be confirm, reject or rereview"}, 400)
                try:
                    corr_llm.override(pr, {"confirm": True, "reject": False, "rereview": None}[act], user)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                print(f"ai review: {user} {act} {pr[:120]!r}", file=sys.stderr)
                return self._json({"ok": True})
            if u.path == "/api/kb/host":  # host/device/domain notes (AI-written knowledge; people may add or delete)
                act = body.get("action")
                if act == "add":
                    if role != "admin" and (str(body.get("subject") or "").strip().startswith("sig:") or kb.note_subject(body.get("id")).startswith("sig:")):
                        return self._json({"error": "only an admin can write a note on a signature itself: it marks the signature benign on every device"}, 403)
                    if role != "admin" and (admin_flag(body.get("flag")) or admin_flag(kb.note_flag(body.get("id")))):
                        return self._json({"error": "only an admin can flag a note (label, honeypot, crown jewel, game port, endpoint findings rule): flags are settings"}, 403)
                    if role != "admin" and str(body.get("subject") or kb.note_subject(body.get("id"))).strip().startswith("dom:") and (body.get("benign_beacon") or body.get("benign_dns")):
                        return self._json({"error": "only an admin can clear a domain for every device; add the note on the device instead"}, 403)
                    nid = kb.add_host_note({"subject": body.get("subject")}, body.get("text"), body.get("category"), author="user:" + user,
                                           via="dashboard", note_id=body.get("id"),
                                           benign_sig=body.get("benign_sig") if "benign_sig" in body else None,
                                           benign_beacon=body.get("benign_beacon") if "benign_beacon" in body else None,
                                           benign_dns=body.get("benign_dns") if "benign_dns" in body else None,
                                           flag=body.get("flag") if "flag" in body else None)  # a person's note is pinned; benign_sig mutes that IDS signature on this subject
                    print(f"kb: {user} {'updated' if body.get('id') else 'added'} host note {nid} on {str(body.get('subject'))[:60]}", file=sys.stderr)
                    return self._json({"ok": True, "id": nid})
                if act == "delete":
                    if role != "admin" and (kb.note_subject(body.get("id")).startswith("sig:") or admin_flag(kb.note_flag(body.get("id"))) or kb.note_domain_wide(body.get("id"))):
                        return self._json({"error": "only an admin can delete a network-wide note (a signature, a domain cleared for every device, or a flagged settings note)"}, 403)
                    n = kb.delete_host_note(body.get("id"))
                    print(f"kb: {user} deleted host note {body.get('id')!r}", file=sys.stderr)
                    return self._json({"ok": bool(n)})
                if act in ("approve", "reject", "clear"):  # admin / network defender: approve = authoritative for the AI, reject = kept but never sent
                    if role not in ("admin", "defender"):
                        return self._json({"error": "only a network defender or admin can review notes"}, 403)
                    n = kb.review_host_note(body.get("id"), act, user)
                    print(f"kb: {user} {act} host note {body.get('id')!r}", file=sys.stderr)
                    return self._json({"ok": bool(n)})
                if act in ("pin", "unpin", "dismiss"):  # Pinned notes: accept (pin) an AI proposal or any note, unpin, or turn down a proposal
                    if role not in ("admin", "defender"):
                        return self._json({"error": "only a network defender or admin can pin notes"}, 403)
                    if role != "admin" and (kb.note_subject(body.get("id")).startswith("sig:") or admin_flag(kb.note_flag(body.get("id"))) or kb.note_domain_wide(body.get("id"))):
                        return self._json({"error": "only an admin can pin or unpin a network-wide note (a signature, a domain cleared for every device, or a flagged settings note)"}, 403)
                    try:
                        n = kb.dismiss_suggestion(body.get("id"), user) if act == "dismiss" else kb.pin_host_note(body.get("id"), user, act == "pin")
                    except (TypeError, ValueError):
                        return self._json({"error": "bad note id"}, 400)
                    print(f"kb: {user} {act} host note {body.get('id')!r}", file=sys.stderr)
                    return self._json({"ok": bool(n)})
                return self._json({"error": "action must be add, delete, approve, reject, clear, pin, unpin or dismiss"}, 400)
            if u.path == "/api/kb/suggest":  # 📝 popover: the event reviewer drafts a benign / expected / suspicious note (never saved here)
                if role not in ("admin", "defender"):
                    return self._json({"error": "only a network defender or admin can ask the AI for a draft"}, 403)
                try:
                    import notesuggest
                    r = (notesuggest.suggest_event(str(body["eid"])[:600], body.get("verdict"), user) if body.get("eid")
                         else notesuggest.suggest(str(body.get("subject") or "")[:400], body.get("verdict"), user))
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                except Exception as e:  # noqa: BLE001 - model down / misconfigured: say so in the popover
                    print(f"note suggest failed: {type(e).__name__}: {e}", file=sys.stderr)
                    return self._json({"error": f"the event reviewer could not draft a note: {str(e)[:200]}"}, 502)
                print(f"kb: {user} asked for a {body.get('verdict')} draft on {str(body.get('eid') or body.get('subject'))[:80]} ({r['events']} events, {r['notes']} notes)", file=sys.stderr)
                return self._json(r)
            if u.path == "/api/research/request":  # Send to research: research one event now (research.py) if it was not researched yet
                eid, act = str(body.get("eid") or "")[:300], body.get("action")
                if not eid or act not in ("status", "send"):
                    return self._json({"error": "eid and action status|send required"}, 400)
                if role == "user" and eid not in {e["id"] for e in my_events(user)["events"]}:
                    print(f"access denied: {user} (user) research request outside their devices {eid[:80]!r}", file=sys.stderr)
                    return self._json({"error": "not one of your devices' events"}, 403)
                try:
                    r = enrich.request_research(eid, user, act == "send")
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                if act == "send":
                    print(f"research requested: {user} ({role}) {eid[:100]!r} -> {r['state']}", file=sys.stderr)
                return self._json({"ok": True, **r})
            if u.path == "/api/kb/event":  # people's notes on an event (📝); the AI reads APPROVED ones as guidance
                act, eid = body.get("action"), str(body.get("eid") or "")
                mine = user if role == "user" else None  # a User sees / deletes only their own notes
                notes_for = lambda: kb.event_notes([eid], author=mine).get(eid, [])  # noqa: E731
                if role == "user" and act not in ("add", "delete", "arts", "edit"):
                    return self._json({"error": "only a network defender or admin can approve notes"}, 403)
                if act == "arts":  # the artifact keys an event shows, offered as the scope of an expected / benign verdict
                    if role == "user" and eid not in {e["id"] for e in my_events(user)["events"]}:
                        return self._json({"error": "you can only see artifacts of your assigned devices' events"}, 403)
                    try:  # read from the stored event (its IPs, the artifacts the script read from it, its label), never from the client
                        import eventstore
                        ev = eventstore.artifact_event(eid)
                        order = ("dev", "find", "sig", "ip", "dns", "proc", "user", "port")
                        keys = kb.clean_scope(sorted(kb.scope_keys(eid, ev), key=lambda k: (order.index(k.split(":")[0]) if k.split(":")[0] in order else 9, k)))
                        wild = kb.clean_scope(kb.dns_wild_keys([k[4:] for k in keys if k.startswith("dns:")]))
                        import intelmatch
                        ti = intelmatch.snapshot(ev)
                    except Exception as e:  # noqa: BLE001 - a malformed event just offers no artifacts
                        print(f"kb: event artifacts failed: {type(e).__name__}: {e}", file=sys.stderr)
                        keys, wild, ti = [], [], None
                    return self._json({"ok": True, "arts": keys, "wild": wild, "ti": ti, "expiry_days": list(kb.EXPIRY_DAYS)})
                if act == "add":
                    if role == "user" and eid not in {e["id"] for e in my_events(user)["events"]}:
                        print(f"access denied: {user} (user) note on event outside their devices {eid[:80]!r}", file=sys.stderr)
                        return self._json({"error": "you can only add notes to events of your assigned devices"}, 403)
                    vd = str(body.get("verdict") or "").lower()
                    try:
                        sc = body.get("scope") if isinstance(body.get("scope"), list) else None
                        ti = None
                        if vd in kb.SCOPE_VERDICTS:  # the threat intel the event shows now (server-side): new intel later re-arms it
                            try:
                                import eventstore
                                import intelmatch
                                ti = intelmatch.snapshot(eventstore.artifact_event(eid))
                            except Exception as e:  # noqa: BLE001
                                print(f"kb: threat-intel snapshot failed: {type(e).__name__}: {e}", file=sys.stderr)
                        nid = kb.add_event_note(eid, body.get("text"), user, body.get("label"), role=role, verdict=vd, scope=sc,
                                                expires_days=body.get("expires_days") or 0, ti_seen=ti)
                    except ValueError as e:
                        return self._json({"error": str(e)}, 400)
                    if vd in kb.SCOPE_VERDICTS and role != "user" and sc:
                        n_ = kb.event_note(nid)
                        bad = kb.dispute_dns_notes(kb._enote(n_)["scope"] if n_ else [], user)
                        if bad:
                            print(f"kb: {user}'s {vd} verdict marked {len(bad)} AI note(s) calling its domains bad as rejected: {bad[:20]}", file=sys.stderr)
                    print(f"kb: {user} ({role}) added event note {nid} on {eid[:80]!r}{' verdict ' + vd if vd else ''}{f' scope {len(sc)} artifacts' if sc else ''}{' - pending approval' if role == 'user' else ''}", file=sys.stderr)
                    if vd and role != "user":  # authoritative at once; a User's verdict waits for approval
                        autoclose.person_marked(eid, vd, user, autoclose_inputs)
                    return self._json({"ok": True, "id": nid, "notes": notes_for()})
                if act == "delete":
                    n = kb.delete_event_note(body.get("id"), author=mine)
                    print(f"kb: {user} deleted event note {body.get('id')!r}" + ("" if n else " - refused/not found"), file=sys.stderr)
                    return self._json({"ok": bool(n), "notes": notes_for()})
                if act == "edit":  # Security > Event notes: change a note's words, verdict and scope (a User: own notes only, back to pending)
                    vd = body.get("verdict")
                    try:
                        n = kb.update_event_note(body.get("id"), body.get("text"), user, role=role,
                                                 verdict=None if vd is None else str(vd), scope=body.get("scope") if isinstance(body.get("scope"), list) else None,
                                                 author=mine, expires_days=body.get("expires_days"))
                    except ValueError as e:
                        return self._json({"error": str(e)}, 400)
                    if not n:
                        print(f"kb: {user} edit of event note {body.get('id')!r} refused/not found", file=sys.stderr)
                        return self._json({"error": "note not found" + (" (you can only edit your own notes)" if mine else "")}, 404)
                    print(f"kb: {user} ({role}) edited event note {n['id']} on {n['eid'][:80]!r}{' verdict ' + n['verdict'] if n['verdict'] else ''}", file=sys.stderr)
                    if n["verdict"] in kb.SCOPE_VERDICTS and n["status"] == "approved" and role != "user":
                        bad = kb.dispute_dns_notes(n.get("scope") or [], user)
                        if bad:
                            print(f"kb: {user}'s {n['verdict']} verdict marked {len(bad)} AI note(s) calling its domains bad as rejected: {bad[:20]}", file=sys.stderr)
                    if n["verdict"] and n["status"] == "approved":
                        autoclose.person_marked(n["eid"], n["verdict"], user, autoclose_inputs)
                    return self._json({"ok": True, "note": n, "notes": notes_for() if eid else []})
                if act in ("approve", "reject"):  # defender / admin gate before a User's note may reach the AI
                    n = kb.review_event_note(body.get("id"), act == "approve", user)
                    print(f"kb: {user} ({role}) {act}d event note {body.get('id')!r}", file=sys.stderr)
                    en = kb.event_note(body.get("id")) if n and act == "approve" else None
                    if en and en.get("verdict") in kb.SCOPE_VERDICTS:
                        bad = kb.dispute_dns_notes(kb._enote(en)["scope"], user)
                        if bad:
                            print(f"kb: approved {en['verdict']} verdict marked {len(bad)} AI note(s) calling its domains bad as rejected: {bad[:20]}", file=sys.stderr)
                    if en and en.get("verdict"):
                        autoclose.person_marked(en["eid"], en["verdict"], user, autoclose_inputs)
                    return self._json({"ok": bool(n), "notes": notes_for() if eid else []})
                if act in ("pin", "unpin"):  # Pinned notes: keep a person's event note for good (clears its expiry) or let it go
                    try:
                        n = kb.pin_event_note(body.get("id"), user, act == "pin")
                    except (TypeError, ValueError):
                        return self._json({"error": "bad note id"}, 400)
                    print(f"kb: {user} ({role}) {act} event note {body.get('id')!r}", file=sys.stderr)
                    return self._json({"ok": bool(n), "notes": notes_for() if eid else []})
                return self._json({"error": "action must be add, edit, delete, approve, reject, pin or unpin"}, 400)
            if u.path == "/api/alerts/read":
                if role == "user":  # private read marker: a user must not clear the shared 🔔 for everyone else
                    ids = watch_ids(user, role)
                    mine = [r["id"] for r in store.alerts_recent(2000) if store.alert_for(r, ids)]
                    auth.set_read_upto(user, max(mine or [0]))
                    return self._json({"ok": True})
                store.alerts_read_all()
                return self._json({"ok": True})
            if u.path == "/api/config/discover":  # admin only: build a zone/role/device-class proposal from UniFi; apply=true merges it
                try:
                    import discover
                    prop = discover.build()
                    if not body.get("apply"):
                        return self._json({"ok": True, **prop})
                    ow = bool(body.get("overwrite"))
                    n = discover.apply(prop, overwrite=ow)
                    print(f"settings: {user} applied UniFi discovery (overwrite={ow}): {n}", file=sys.stderr)
                    return self._json({"ok": True, "applied": n})
                except Exception as e:  # noqa: BLE001
                    print(f"discover failed: {type(e).__name__}: {e}", file=sys.stderr)
                    hint = " - set the UniFi API key under More > Configuration" if "401" in str(e) or "403" in str(e) or not integrations.unifi_key() else ""
                    return self._json({"error": f"UniFi discovery failed: {type(e).__name__}: {e}{hint}"}, 502)
            if u.path == "/api/config/tune-apply":  # admin only (ADMIN_POST prefix /api/config/): write the ACCEPTED auto-tune recommendations
                import tuning
                done, pol = tuning.apply(body.get("accept"))
                if not done:
                    return self._json({"error": "nothing to apply: the recommendations changed or none was accepted - reload them"}, 409)
                bad = cfg_validate("policy", pol)
                if bad:
                    return self._json({"error": bad}, 400)
                store.cfg_save("policy", pol)
                print(f"settings: {user} accepted auto-tune recommendations: {', '.join(done)}", file=sys.stderr)
                return self._json({"ok": True, "applied": done})
            if u.path == "/api/config/classes":  # admin only (ADMIN_POST prefix): Device class definitions card
                return self._json(*classes_post(body, user))
            if u.path == "/api/config/cfg":  # admin only (ADMIN_POST prefix); set one value inside a settings document
                doc, kp, val = str(body.get("doc") or ""), body.get("path"), body.get("value")
                if doc not in store.CFG_DOCS or not isinstance(kp, list) or not kp or len(kp) > 6 or "value" not in body:
                    return self._json({"error": "doc, path and value required"}, 400)
                if len(json.dumps(val)) > 400000:
                    return self._json({"error": "value too large"}, 400)
                data = store.cfg_load(doc)
                node = data
                for k in kp[:-1]:
                    node = node[k] if isinstance(node, list) and isinstance(k, int) and 0 <= k < len(node) else (node.get(k) if isinstance(node, dict) else None)
                    if node is None:
                        return self._json({"error": "no such section"}, 400)
                last = kp[-1]
                if isinstance(node, list) and isinstance(last, int) and 0 <= last < len(node):
                    node[last] = val
                elif isinstance(node, dict) and isinstance(last, str) and not last.startswith("_"):
                    node[last] = val
                else:
                    return self._json({"error": "bad path"}, 400)
                bad = cfg_validate(doc, data)
                if bad:
                    return self._json({"error": bad}, 400)
                n = store.cfg_save(doc, data)
                print(f"settings: {user} changed {doc} / {'/'.join(map(str, kp))} ({n} rows)", file=sys.stderr)
                return self._json({"ok": True, "rows": n})
            if u.path == "/api/acks" and isinstance(body.get("items"), list):  # bulk (Check all)
                its = [(str(i.get("type", ""))[:40], str(i.get("key", ""))[:600], str(i.get("label") or ""))
                       for i in body["items"][:20000] if isinstance(i, dict)]
                its = [i for i in its if i[0] and i[1]]
                with _ack_lock:
                    return self._json(store.ack_set_many(its, bool(body.get("checked")), by=user or ""))
            if u.path == "/api/verdict/reopen":  # the verdict pop-up's Reopen: un-check one auto-closed item, never auto-closed again
                typ, key = str(body.get("type", ""))[:40], str(body.get("key", ""))[:600]
                with _ack_lock:
                    n = autoclose.reopen_one(typ, key, user or "")
                return self._json({"reopened": n})
            if u.path == "/api/acks":
                typ, key = str(body.get("type", ""))[:40], str(body.get("key", ""))[:600]
                if not typ or not key:
                    return self._json({"error": "type and key required"}, 400)
                return self._json(write_ack(typ, key, bool(body.get("checked")), str(body.get("note") or ""),
                                            str(body.get("label") or ""), by=user or ""))
            return self._json({"error": "not found"}, 404)
        except Exception as e:
            print("post error", e, file=sys.stderr)
            return self._json({"error": str(e)}, 500)

    def do_GET(self):
        self._code, self._aud = None, {}
        try:
            self._do_get()
        finally:  # GETs are data loads; audited: report downloads, lookups, audit-log reads and every denied request
            a, code = self._aud, getattr(self, "_code", None)
            p = urlparse(self.path).path
            act = a.get("act") or AUDIT_GET.get(p)
            if a.get("user") and (act or code == 403):
                q = {k: v[0][:300] for k, v in parse_qs(urlparse(self.path).query).items()}
                self._audit(a["user"], a.get("role"), act or "access.denied", "GET", p, params=q or None, target=a.get("target"),
                            category="file" if act == "report.download" else "web")

    def _do_get(self):
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query)
        if path == "/healthz":
            return self._send(200, "ok", "text/plain")
        if path == "/login":
            path = "/login.html"
        user = None if path in self.PUBLIC else self._user()
        if path not in self.PUBLIC and not user:
            return self._deny(path)
        role = auth.role_of(user) if user else None
        self._aud.update(user=user, role=role)
        if role == "user" and (path.startswith("/api/")) and path not in USER_GET:
            return self._json({"error": "your account can only view the alerts for its assigned devices"}, 403)
        admin = role == "admin"
        try:
            if path == "/api/me":
                return self._json({"user": user, "role": role, "role_name": auth.ROLE_NAMES.get(role, role), "welcome": auth.welcome_pending(user)})
            if path == "/api/my":
                return self._json(my_events(user))
            if path == "/api/tuning":  # detection settings shown on event cards: current values + their descriptions
                return self._json(tuning_info())
            if path == "/api/site":
                return self._json({"site_name": SITE.public().get("site_name")} if role == "user" else SITE.public())
            if path == "/api/account":
                return self._json(auth.account_info(user))
            if path == "/api/users":
                ul = auth.public_list()
                return self._json({"users": ul, "me": user, "min_password": auth.MIN_PW,
                                   "prefs": {x["username"]: store.prefs_get(x["username"]) for x in ul}, "devices": device_catalog()})
            if path in ("/api/audit", "/api/audit/doc", "/api/audit/status"):  # More > Audit log (admin only)
                if not admin:
                    return self._json({"error": "only an admin can read the audit log"}, 403)
                try:
                    if path == "/api/audit/status":
                        return self._json(audit.status())
                    if path == "/api/audit/doc":
                        d = audit.doc((q.get("id") or [""])[0])
                        return self._json({"doc": d}) if d else self._json({"error": "not found"}, 404)
                    return self._json({**audit.search({k: v[0] for k, v in q.items()}), "status": audit.status()})
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                except Exception as e:  # noqa: BLE001 - ES down / no key: the page says so
                    # 200, not 502: behind the Cloudflare tunnel a 502 body is replaced by Cloudflare's own HTML page
                    return self._json({"error": f"audit log unavailable: {str(getattr(e, 'reason', e))[:200]}", "status": audit.status()})
            if path == "/api/range/default":  # the window the page opens with: the last 24 h, pre-collected every 15 min
                return self._json(default_range())
            if path == "/api/range/status":
                st = range_status((q.get("id") or [""])[0])
                return self._json(st) if st else self._json({"error": "not found"}, 404)
            if path == "/api/snapshot":  # a time range (review-run documents stay on the server)
                sid = (q.get("id") or [""])[0]
                if not RANGE_RE.match(sid):
                    return self._json({"error": "pick a time range: review runs are not loaded by the page"}, 404)
                res = snapshot(sid) or range_skeleton(sid)
                return self._json(res) if res else self._json({"error": "not found"}, 404)
            if path == "/api/section":  # one piece of a time range (the page loads them two at a time, top to bottom)
                try:
                    res = range_section((q.get("id") or [""])[0], (q.get("name") or [""])[0])
                except Exception as ex:  # noqa: BLE001 - broker down / collector failed
                    return self._json({"error": str(ex).replace("broker: ", "")[:300]}, 502)
                return self._json(res) if res is not None else self._json({"error": "not found"}, 404)
            if path == "/api/acks":
                raw, gz = acks_body()
                return self._send(200, raw, "application/json", pre_gz=gz)
            if path == "/api/events/open":  # every unchecked event, any age (persisted in sqlite `events`)
                import eventstore
                try:
                    lim = max(0, min(int((q.get("limit") or ["2000"])[0]), 5000))  # 0 = counts only; never negative (a slice from the end)
                except ValueError:
                    return self._json({"error": "limit must be a whole number (0-5000)"}, 400)
                try:  # the header time range (epoch s); no until = up to now
                    since = float(q["since"][0]) if q.get("since") and q["since"][0] else None
                    until = float(q["until"][0]) if q.get("until") and q["until"][0] else None
                    if any(v is not None and not (0 <= v <= 4e9) for v in (since, until)):  # also rejects nan / inf
                        raise ValueError
                except ValueError:
                    return self._json({"error": "since / until must be epoch seconds"}, 400)
                wkey = (int(since // 60) if since is not None else None, int(until // 60) if until is not None else None)
                plain = lim == 0 and not (q.get("type") or q.get("sev") or q.get("q"))
                if plain and _OPEN_COUNT["val"] is not None and _OPEN_COUNT.get("key") == wkey and time.time() - _OPEN_COUNT["at"] < OPEN_COUNT_TTL:
                    return self._json(_OPEN_COUNT["val"])  # the menu badge on every page: ~1 s of merging otherwise
                gen = _OPEN_COUNT["gen"]
                res = eventstore.open_events(types=set(q.get("type") or []) or None, sev=(q.get("sev") or [""])[0].lower() or None,
                                             q=(q.get("q") or [""])[0] or None, limit=lim, merge=True, since=since, until=until,
                                             exclude={"vuln", "alert"})  # Fix-list items live on the Fix list page (#/issues), watcher alerts on Alerts (#/alerts)
                if plain and gen == _OPEN_COUNT["gen"]:  # not if a check-off landed while counting
                    _OPEN_COUNT.update(val=res, at=time.time(), key=wkey)
                return self._json(res)
            if path == "/api/events/times":  # Posture: when each event of the loaded range happened (Elasticsearch record times)
                import eventstore
                sid = (q.get("id") or ["latest"])[0]
                if sid == "latest":
                    s_ = snapshots()
                    sid = s_[-1]["id"] if s_ else ""
                res_ = snapshot(sid) if sid else None  # the range's own rows (its correlation map is the nightly report's)
                times, pending = eventstore.window_times(eventstore.posture_items(res_.get("raw"), res_.get("analysis")) if res_ else [])
                return self._json({"times": times, "pending": pending})
            if path == "/api/events/one":  # Posture row clicked: its stored event as an Open events row (+ extras)
                import eventstore
                return self._json(eventstore.one([e[:600] for e in (q.get("e") or [])[:4]]))
            if path == "/api/events/detail":  # Open events modal: all occurrences of one event + its related events
                import eventstore
                e_ = (q.get("e") or [""])[0][:600]
                return self._json(eventstore.detail(e_) if e_ else {"occurrences": [], "related": []})
            if path == "/api/events/variant":  # Open events modal: one variant expanded (its own label, web, ES queries, artifacts)
                import eventstore
                e_ = (q.get("e") or [""])[0][:600]
                return self._json(eventstore.variant_detail(e_) if e_ else {"error": "e required"}, 200 if e_ else 400)
            if path == "/api/verdict":  # AI verdict badge tapped: reviewer label, reason, pending/unreviewed reason, auto-close log
                return self._json(autoclose.verdict_info((q.get("e") or [""])[0][:600], (q.get("t") or [""])[0][:40], (q.get("k") or [""])[0][:600]))
            if path == "/api/events/inputs":  # the events passed in to an event's AI determinations (Posture / Alerts pop-ups)
                import eventstore
                e_ = (q.get("e") or [""])[0][:600]
                return self._json(eventstore.decision_inputs(e_) if e_ else {"decisions": [], "events": {}})
            if path == "/api/events/related":  # Open events: one row's stored related events (+ artifacts, decision model)
                import eventstore
                e_ = (q.get("e") or [""])[0][:600]
                return self._json(eventstore.related(e_, [m[:600] for m in (q.get("m") or [])[:12]]) if e_ else {"related": []})
            if path == "/api/verdicts":  # stored verdicts for any events, also ones not in the loaded snapshot (IDS signatures Verdict column)
                return self._json(event_verdicts([e[:600] for e in (q.get("e") or [])[:200]]))
            if path == "/api/notes/by-event":  # research notes for events that may no longer be in the loaded snapshot (checked-off / aged out)
                try:
                    return self._json(enrich.load([e[:600] for e in (q.get("e") or [])[:40]]))
                except Exception as e:  # noqa: BLE001
                    print(f"notes by event: {e}", file=sys.stderr)
                    return self._json({})
            if path == "/api/llm/providers":
                if not admin:
                    return self._json({"admin": False, "providers": []})
                return self._json({"admin": True, "providers": llm_providers.public(),
                                   "types": {k: v for k, v in llm_providers.TYPES.items()}})
            if path == "/api/config/integrations":
                if not admin:
                    return self._json({"admin": False})
                return self._json({**integrations.public(), "admin": True})
            if path == "/api/reports":  # Reports page: report jobs (own; admin sees all) + the models each mode would use
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can build reports"}, 403)
                import reportbuilder
                return self._json({"reports": reportbuilder.listing(user, admin), "models": reportbuilder.models(), "queue": reportbuilder.queue_list(user),
                                   "queue_max": reportbuilder.MAX_QUEUE,
                                   "sections": {k: v[0] for k, v in reportbuilder.SECTIONS.items()}, "appendices": reportbuilder.APPENDICES,
                                   "labels": reportbuilder._event_labels([e[:600] for e in q.get("eid", [])[:25]]) if q.get("eid") else {}})
            if path == "/api/report/file":  # one built report as a page (inline: opens in the tab, also on iOS Safari) or ?dl=1 download
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can read reports"}, 403)
                import reportbuilder
                r = reportbuilder.get((q.get("id") or [""])[0], user, admin)
                if not r:
                    return self._json({"error": "no such report"}, 404)
                self._aud.update(act="report.download", target=r["id"])
                if r["status"] != "done":
                    return self._send(200, reportbuilder.pending_page(r), "text/html; charset=utf-8")
                if (q.get("dl") or [""])[0] == "1":
                    fn = re.sub(r"[^A-Za-z0-9.]+", "-", r["title"] or "report").strip("-.")[:80] or "report"
                    self._extra_headers = [("Content-Disposition", f'attachment; filename="syn-{fn}.html"')]
                return self._send(200, reportbuilder.restyle(r["html"]), "text/html; charset=utf-8")
            if path.startswith("/api/report/flow/"):  # a report's Attack Flow (STIX 2.1 bundle): /api/report/flow/<id>/<name>.json[?dl=1]
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can read reports"}, 403)
                import reportbuilder
                r = reportbuilder.get((path.split("/") + [""] * 5)[4], user, admin)
                if not r or not r.get("flow"):
                    return self._json({"error": "this report has no attack flow"}, 404)
                self._aud.update(act="report.download", target=r["id"])
                if (q.get("dl") or [""])[0] == "1":
                    self._extra_headers = [("Content-Disposition", f'attachment; filename="syn-{reportbuilder.flow_name(r)}"')]
                return self._send(200, r["flow"], "application/json; charset=utf-8")
            if path == "/api/report/afb":  # open a report's Attack Flow in the bundled Attack Flow Builder
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can read reports"}, 403)
                import reportbuilder
                r = reportbuilder.get((q.get("id") or [""])[0], user, admin)
                host = self.headers.get("Host") or ""
                if not r or not r.get("flow"):
                    return self._json({"error": "this report has no attack flow"}, 404)
                if not HOST_RE.match(host):
                    return self._json({"error": "bad Host header"}, 400)
                if not os.path.isfile(os.path.join(AFB, "index.html")):
                    return self._json({"error": "Attack Flow Builder is not installed in this dashboard image"}, 404)
                src = f"https://{host}/api/report/flow/{r['id']}/{reportbuilder.flow_name(r)}"  # the builder needs an absolute URL
                self.send_response(302)
                self.send_header("Location", "/afb/?src=" + quote(src, safe=""))
                self.send_header("Content-Length", "0")
                self._sec_headers()
                self.end_headers()
                return None
            if path == "/afb" or path.startswith("/afb/"):  # Attack Flow Builder (static app; loads flows from this origin only)
                if role not in ("admin", "defender"):
                    return self._send(403, "only an admin or defender can use Attack Flow Builder", "text/plain")
                rel = path[len("/afb/"):] or "index.html"
                fn = os.path.normpath(os.path.join(AFB, rel))
                if not (fn.startswith(AFB + os.sep) and os.path.isfile(fn)):
                    return self._send(404, "not found", "text/plain")
                ext = os.path.splitext(fn)[1].lower()
                with open(fn, "rb") as f:
                    body = f.read()
                return self._send(200, body, AFB_MIME.get(ext, "application/octet-stream"),
                                  "public, max-age=31536000, immutable" if "/assets/" in fn[len(AFB):] else "no-cache")
            if path == "/api/config/tune":  # auto-tune: recommendations only, nothing is saved
                if not admin:
                    return self._json({"error": "only an admin can auto-tune"}, 403)
                import tuning
                return self._json(tuning.recommend())
            if path == "/api/config/cfg":  # Settings page: policy / host_policy / site as editable tables
                if role not in ("admin", "defender"):
                    return self._json({"error": "only an admin or defender can read the settings"}, 403)
                doc = (q.get("doc") or ["policy"])[0]
                if doc not in store.CFG_DOCS:
                    return self._json({"error": "unknown settings document"}, 404)
                extra = {}
                if doc == "policy":  # the Device class definitions card: alarm catalogue + built-in classes
                    import classdefs
                    extra = {"alarms": classdefs.catalogue(), "builtin_classes": list(classdefs.BUILTIN)}
                return self._json({"doc": doc, "docs": list(store.CFG_DOCS), "data": cfg_with_defaults(doc, store.cfg_load(doc)), "admin": admin, **extra})
            if path == "/api/config/triage":
                inp = autoclose_inputs()
                return self._json({**(autoclose.run(*inp, dry=True) if inp else {"settings": autoclose.settings()}), "review": review_job(),
                                   "admin": admin})
            if path == "/api/ti/feeds":
                return self._json(tintel.feed_status())
            if path == "/api/ti/lookup":
                return self._json(tintel.lookup((q.get("q") or [""])[0][:300]))
            if path == "/api/ti/trend":  # one counter row per review run, kept in run_summary after the run's documents are gone
                runs_sync()
                return self._json(runarchive.ti_rows())
            if path in ("/api/k8s/map", "/api/k8s/cis", "/api/k8s/clusters", "/api/k8s/images", "/api/k8s/image"):  # read-only k8s API accounts via the host broker
                g = lambda k, d="": (q.get(k) or [d])[0]  # noqa: E731
                run = g("run") == "1" and role in ("admin", "defender")
                act = {"/api/k8s/map": "map", "/api/k8s/clusters": "clusters", "/api/k8s/image": "image",
                       "/api/k8s/images": "images_run" if run else "images", "/api/k8s/cis": "cis_run" if run else "cis"}[path]
                try:
                    return self._json(corr_llm.broker("/k8s", {"action": act, "cluster": g("cluster")[:40], "image": g("image")[:400], "digest": g("digest")[:100]}, timeout=180))
                except RuntimeError as ex:
                    return self._json({"error": str(ex)[:300]}, 400 if "broker:" in str(ex) else 503)
            if path in ("/api/k8s", "/api/k8s/pod"):  # Devices > Kubernetes: Security Onion data via the host broker (no ES key here)
                g = lambda k, d="": (q.get(k) or [d])[0]  # noqa: E731
                body = {"action": "pod" if path == "/api/k8s/pod" else "overview", "minutes": g("minutes", "1440"), "end": g("end"), "cluster": g("cluster")[:40],
                        "force": g("force") == "1"}
                if path == "/api/k8s/pod":
                    body.update({k: g(k) for k in ("ns", "pod", "text", "container", "stream", "size", "before", "owner")})
                    self._aud["target"] = f"{body['ns']}/{body['pod']}"
                try:
                    return self._json(corr_llm.broker("/k8s", body, timeout=120))
                except RuntimeError as ex:
                    return self._json({"error": str(ex)[:300]}, 400 if "broker:" in str(ex) else 503)
            if path == "/api/history":
                return self._json(history())
            if path == "/api/issues":
                return self._json(issue_tracker())
            if path == "/api/vulnhist":  # ?kind=fixlist|k8s&cluster=&days= : daily counts written by the scheduler (vulnhist.py)
                g = lambda k, d="": (q.get(k) or [d])[0]  # noqa: E731
                kind = "k8s" if g("kind") == "k8s" else "fixlist"
                try:
                    days = max(1, min(int(g("days", "365") or 365), 3650))
                except ValueError:
                    days = 365
                return self._json(vulnhist.series(kind, g("cluster")[:40], days))
            if path in ("/api/risk", "/api/lateral"):
                sid = (q.get("id") or ["latest"])[0]
                if sid == "latest":
                    s = snapshots()
                    sid = s[-1]["id"] if s else ""
                pol = with_cleared(load_json(os.path.join(ROOT, "policy.json"), {}))
                kbn = {}  # benign signatures / domains, IP labels and crown jewels come from pinned notes (risk.py reads them)
                if path == "/api/lateral" and (q.get("p") or [""])[0]:  # time picker: one or more periods, straight from Elasticsearch
                    try:
                        per = [x.split("~") for x in (q.get("p") or [""])[0].split(",")]
                        raw_p, an_p = lateral_periods([(x[0], x[1]) for x in per])
                    except IndexError:
                        return self._json({"error": "each period needs a start and end: p=<start>~<end>[,<start>~<end>...]"}, 400)
                    except ValueError as ex:
                        return self._json({"error": str(ex) or "bad periods"}, 400)
                    s_ = snapshots()  # host risk scores come from the newest nightly snapshot
                    base = snapshot(s_[-1]["id"]) if s_ else None
                    rr = risk.compute(base["raw"], base["analysis"], issue_tracker(), pol, kbn) if base and base.get("analysis") else None
                    return self._json(lateral.build(raw_p, an_p, pol, rr, kbn))
                res = snapshot(sid)
                if not res:
                    return self._json({"error": "not found"}, 404)
                rr = risk.compute(res["raw"], res["analysis"], issue_tracker(), pol, kbn)
                if path == "/api/risk":
                    return self._json(rr)
                return self._json(lateral.build(res["raw"], res["analysis"], pol, rr, kbn))
            if path == "/api/training":  # model training status (written by ~/syn-distill/trainstat.py into state/training.db); admins only
                if not admin:
                    return self._json({"error": "admins only"}, 403)
                return self._json(training_status())
            if path == "/api/esqgrade":  # weekly grading of the Elasticsearch planner (this week's events + weekly KPIs); admins only
                if not admin:
                    return self._json({"error": "admins only"}, 403)
                import esqgrade
                return self._json(esqgrade.view())
            if path == "/api/esqreview":  # Elasticsearch planning review: list (or ?id= one item with its prompt); admins only
                if not admin:
                    return self._json({"error": "admins only"}, 403)
                import esqreview
                q = parse_qs(urlparse(self.path).query)
                if q.get("id"):
                    it = esqreview.item(q["id"][0])
                    return self._json(it) if it else self._json({"error": "not found"}, 404)
                return self._json(esqreview.items())
            if path == "/api/llm/models":
                return self._json({**llm_models(), "admin": admin})
            if path == "/api/aireview/models":  # AI pipeline monitoring > Models: each model role, its source and up/down
                import modelstatus
                return self._json(modelstatus.status(force=(q.get("force") or [""])[0] == "1" and admin))
            if path == "/api/aireview/log":  # Review log card: correlation passes + review-job runs (Elasticsearch syn.review)
                import reviewlog
                try:
                    hrs = max(1, min(int((q.get("hours") or ["24"])[0]), 24 * 30))
                except ValueError:
                    hrs = 24
                return self._json(reviewlog.view(hrs))
            if path == "/api/aireview/review-queue":  # links awaiting review (admin / network defender)
                s_ = snapshots()
                return self._json(corr_llm.pending_list(correlation_recent(s_[-1]["id"])[0] if s_ else {}))
            if path in ("/api/aireview/queue", "/api/aireview/research-queue"):  # events waiting for a person (admin)
                if not admin:
                    return self._json({"error": "admin only"}, 403)
                return self._json(enrich.queue_items())
            if path == "/api/llm/notes-consolidate":
                return self._json(notes_consolidate.view())
            if path == "/api/aireview/gpu":  # monitoring: GPU busy % per local model over the week (gpustat.py, scheduler job "gpu")
                import gpustat
                try:
                    dys, stp, tzm = int((q.get("days") or ["7"])[0]), int((q.get("step") or ["30"])[0]), int((q.get("tz") or ["0"])[0])
                except ValueError:
                    dys, stp, tzm = 7, 30, 0
                return self._json(gpustat.series(dys, stp, tzm))
            if path == "/api/eppolicy/baseline":  # a group's baseline (its device class's alarms + thresholds): admins and defenders read
                import eppolicy
                try:
                    return self._json({**eppolicy.baseline(int((q.get("id") or ["-1"])[0])), "can_edit": role == "admin"})
                except ValueError as e:
                    return self._json({"error": str(e)[:200]}, 400)
            if path == "/api/eppolicy/tune":  # suggested thresholds for one group's devices: admin only (like /api/config/tune)
                if not admin:
                    return self._json({"error": "only an admin can auto-tune"}, 403)
                import eppolicy
                import tuning
                try:
                    g = next((x for x in store.ep_groups() if x["id"] == int((q.get("id") or ["-1"])[0])), None)
                except ValueError:
                    g = None
                if not g or not g.get("cls"):
                    return self._json({"error": "no such group"}, 400)
                return self._json(tuning.recommend(only=g["cls"]))
            if path == "/api/eppolicy":  # Settings > Endpoint policy (eppolicy.py): admins and network defenders read, admins edit
                import eppolicy
                return self._json({**eppolicy.view(), "can_edit": role == "admin"})
            if path == "/api/endpoints/velociraptor":  # Endpoints page: which hosts run Velociraptor and whether look-ups work
                import vrstats
                return self._json(vrstats.endpoints())
            if path == "/api/aireview/velociraptor":  # monitoring: Velociraptor host look-ups (vrstats, REQ LLM-20)
                import vrstats
                try:
                    dys, tzm = int((q.get("days") or ["1"])[0]), int((q.get("tz") or ["0"])[0])
                except ValueError:
                    dys, tzm = 1, 0
                return self._json(vrstats.view(dys, tzm))
            if path == "/api/aireview/esplanner":  # monitoring: Elasticsearch planner searches, tokens and use in verdicts (esplanner)
                import esplanner
                try:
                    dys, tzm = int((q.get("days") or ["1"])[0]), int((q.get("tz") or ["0"])[0])
                except ValueError:
                    dys, tzm = 1, 0
                out = esplanner.view(dys, tzm, corr_llm.es_planner_target())
                try:  # the admin's weekly grades of the planner (esqgrade), shown as two KPIs
                    import esqgrade
                    out["grades"] = esqgrade.stats()[-12:]
                except Exception as e:  # noqa: BLE001 - the card works without them
                    print(f"esqgrade stats: {type(e).__name__}: {e}", file=sys.stderr)
                return self._json(out)
            if path == "/api/aireview/tokens":  # monitoring: tokens per hour/day of the decision model + event reviewer (aiusage)
                import aiusage
                try:
                    dys, tzm = int((q.get("days") or ["30"])[0]), int((q.get("tz") or ["0"])[0])
                except ValueError:
                    dys, tzm = 30, 0
                return self._json(aiusage.view(dys, tzm))
            if path == "/api/aireview/clef":  # monitoring page: decision-model numbers, loaded on their own (health check ~1 s)
                return self._json({"clef": corr_llm._clef_ov_safe()})
            if path == "/api/aireview":  # ?rows=0: no verdict rows (paged by /verdicts); ?clef=0: no decision-model numbers (/clef)
                s_ = snapshots()
                sid = s_[-1]["id"] if s_ else ""
                base, sid = correlation_recent(sid) if sid else (None, sid)  # never waits on a rebuild (see correlation_recent)
                base = base or {}
                ov = {**corr_llm.overview(base.get("events") or {}, corr_llm.apply(base), with_rows=(q.get("rows") or ["1"])[0] != "0",
                                          with_clef=(q.get("clef") or ["1"])[0] != "0"), "snapshot": sid, "admin": admin, "can_limit": role in ("admin", "defender"),
                      "provider_names": {p["provider"]: p["name"] for p in llm_providers.public()}}
                ov["review"] = review_job()
                ov["research"] = research_settings()
                ov["limits"] = corr_llm.limits_view(base)
                ov["chat"] = corr_llm.config()["chat"]
                ov["lookback"] = lookback.get()
                try:
                    ov["notes_consolidate"] = notes_consolidate.view()
                except Exception as e:  # noqa: BLE001
                    ov["notes_consolidate"] = {"error": str(e)[:200]}
                try:
                    ov["review_status"] = enrich.status((base.get("events") or {}).keys())
                except Exception as e:  # noqa: BLE001 - the event reviewer view must not depend on the review job status
                    ov["review_status"] = {"error": str(e)[:200]}
                return self._json(ov)
            if path == "/api/correlate":
                sid = (q.get("id") or ["latest"])[0]
                if sid == "latest":
                    s_ = snapshots()
                    sid = s_[-1]["id"] if s_ else ""
                corr_llm.want(sid)  # the LLM event reviewer also covers snapshots people are looking at
                res_ = kb.apply(enrich.apply(corr_llm.apply(correlation(sid))))
                if res_:
                    res_ = {k: v for k, v in res_.items() if k != "items"}
                    try:
                        import eventseen
                        res_ = dict(res_, seen=eventseen.view(res_.get("events")))
                    except Exception as e:  # noqa: BLE001
                        print(f"eventseen: view failed: {e}", file=sys.stderr)
                return self._json(res_ or {"error": "not found"}, 200)
            if path == "/api/accounts":  # Network > Users: accounts seen and their patterns (?user= adds that account's breakdown + events)
                import accounts
                u = (q.get("user") or [""])[0]
                res = accounts.overview(u or None, len(snapshots()))
                if u:
                    sl = snapshots()
                    c_ = (correlation(sl[-1]["id"]) or {}).get("events") or {} if sl else {}
                    res["events"] = [{"id": i, "type": e["type"], "label": e["label"], "link": e["link"], "t0": e["t0"], "sev": e["sev"]} for i, e in c_.items()
                                     if any(a[0] == "user" and a[1].lower() == u.lower() for a in e.get("arts") or [])][:60]
                return self._json(res)
            if path == "/api/kb/host":  # notes for one device / endpoint / domain: ?s=mac:..,ip:..,host:..,dom:..
                subs = [s.strip() for s in (q.get("s") or [""])[0].split(",") if s.strip()][:20]
                return self._json({"notes": kb.host_notes(subs)})
            if path == "/api/kb/pods":  # Kubernetes page: {subject: note count} for every pod-creating object with notes
                return self._json({"counts": kb.pod_note_counts()})
            if path == "/api/kb/resolve":  # canonical subject for ?ip= / ?mac= / ?host= / ?dom=
                try:
                    s_, label = kb.resolve(ip=(q.get("ip") or [None])[0], mac=(q.get("mac") or [None])[0],
                                            host=(q.get("host") or [None])[0], dom=(q.get("dom") or [None])[0])
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                return self._json({"subject": s_, "label": label})
            if path == "/api/kb/covering":  # notes on wider scopes that also apply: ?dom= -> parent domains, ?ip= -> CIDR ranges holding it
                dom_, ip_ = (q.get("dom") or [""])[0].strip().lower().strip("."), (q.get("ip") or [""])[0].strip()
                if dom_:
                    rows = [{"scope": d, "subject": n["subject"], "note": n} for _nm, d, n, exact in kb.dns_notes_for([dom_], 30, ai=False) if not exact]
                else:
                    rows = [{"scope": r_, "subject": n["subject"], "note": n} for r_, n in kb.net_subjects_for(ip_, ai=False)] if ip_ else []
                return self._json({"covering": rows})
            if path == "/api/kb/dns":  # Network > Internet notes: DNS notes by domain / subdomain
                return self._json({"domains": kb.dns_notes((q.get("q") or [""])[0])})
            if path == "/api/kb/internet":  # Network > Internet notes: every external IP that has notes
                return self._json({"ips": kb.internet_notes((q.get("q") or [""])[0])})
            if path == "/api/kb/ports":  # Network artifacts: every port (port:<n>/<proto>) that has notes
                return self._json({"ports": kb.port_notes((q.get("q") or [""])[0])})
            if path == "/api/kb/certs":  # Network artifacts: every TLS certificate (art:cert:<sha256>) that has notes
                return self._json({"certs": kb.cert_notes((q.get("q") or [""])[0])})
            if path == "/api/research/running":  # header microscope: is an event being researched right now
                try:
                    r = research_cfg.status().get("running") or {}
                    return self._json({"running": bool(r) and time.time() - float(r.get("started") or 0) < 7200})
                except Exception:  # noqa: BLE001
                    return self._json({"running": False})
            if path == "/api/suppress":  # Configuration page: suppress rules + what they hid
                import suppress
                ce, ca = suppress.counts()
                return self._json({"rules": [{**r, "events": ce.get(r["id"], 0), "alerts": ca.get(r["id"], 0)} for r in store.suppress_list()],
                                   "seg_rules": store.seg_suppress_list(), "ids_rules": store.ids_suppress_list(), "hits": suppress.item_hits(), "can_edit": role in ("admin", "defender")})
            if path == "/api/suppress/suggest":  # the correlation event behind a check-off item: label + every artifact of it and of its correlated events
                t, k = (q.get("type") or [""])[0], (q.get("key") or [""])[0]
                sl = snapshots()
                base = (correlation(sl[-1]["id"]) or {}) if sl else {}
                E = base.get("events") or {}
                for eid, ev in E.items():
                    if t == "alert":  # a watcher alert: found by its text
                        if not (eid.startswith("alert|") and str(ev.get("label") or "") == k[:160]):
                            continue
                    elif (t, k) not in corr_llm._ack_keys(eid):
                        continue
                    out, seen = [], set()

                    def put(typ, val, src, rel="", *, seen=seen, out=out):
                        val = str(val).strip()
                        if val and (typ, val.lower()) not in seen:
                            seen.add((typ, val.lower()))
                            out.append({"type": typ, "value": val, "from": src, "rel": rel[:80]})
                    for src, e2, name in [("event", ev, "")] + [("correlated", E[r["id"]], E[r["id"]].get("label") or "") for r in (base.get("related") or {}).get(eid, []) if r["id"] in E]:
                        for i in (e2.get("ips") or []) + (e2.get("dst_ips") or []):
                            put("ip", i, src, name)
                        for a in e2.get("arts") or []:
                            put({"dns": "domain"}.get(a[0], a[0]), a[1], src, name)
                        for pt in store._PORT_RE.findall(e2.get("label") or ""):
                            put("port", pt, src, name)
                    return self._json({"eid": eid, "label": ev.get("label"), "artifacts": out[:80]})
                return self._json({"eid": "", "label": "", "artifacts": []})
            if path == "/api/kb/signatures":  # Security > Event notes: people's notes grouped by the signature they apply to
                return self._json({"signatures": kb.signature_notes(), "types": kb.SIG_TYPES, "verdicts": list(kb.VERDICTS), "scope_verdicts": list(kb.SCOPE_VERDICTS)})
            if path == "/api/kb/pinned":  # Security > Pinned notes: every pinned note (hosts, domains, executables / artifacts, signatures, events) + AI proposals
                return self._json({**kb.pinned_view(), "benign_rules": kb.benign_rules(), "flags": kb.FLAG_TEXT, "flag_kinds": kb.FLAGS,
                                   "kinds": ["host", "domain", "executable", "artifact", "signature", "rule", "event"]})
            if path == "/api/kb/all":  # every host note + event note (API; the Notes page was removed)
                return self._json({"host_notes": kb.host_notes(), "event_notes": kb.all_event_notes()})
            if path == "/api/mitre":
                sid = (q.get("id") or ["latest"])[0]
                if sid == "latest":
                    sl = snapshots()
                    sid = sl[-1]["id"] if sl else ""
                res = snapshot(sid)
                if not res:
                    return self._json({"error": "not found"}, 404)
                if ROOT not in sys.path:
                    sys.path.append(ROOT)
                import mitre
                return self._json(mitre.map_all(res["raw"], res.get("analysis"), res.get("triage"), issue_tracker(), read_acks()))
            if path == "/api/registry":
                return self._json(registry())
            if path == "/api/push/key":
                return self._json({"key": pushsvc.public_key(), "status": pushsvc.status()})
            if path == "/api/alerts/mutes":  # saved alert mute rules + how many alerts each has cleared (admin / defender)
                if role == "user":
                    return self._json({"error": "forbidden"}, 403)
                cnt = store.mute_counts()
                return self._json({"mutes": [{**m, "cleared": cnt.get(m["id"], 0)} for m in store.mute_list()]})
            if path == "/api/alerts":
                try:
                    lim = max(1, min(int((q.get("limit") or ["100"])[0]), 2000))
                except ValueError:
                    return self._json({"error": "limit must be a whole number (1-2000)"}, 400)
                ids = watch_ids(user, role)
                if role == "user":  # only their devices' alerts ever leave the server; private read marker
                    upto = auth.read_upto(user)
                    rows = [dict(r, mine=True, read=1 if r["id"] <= upto else 0) for r in store.alerts_recent(2000) if store.alert_for(r, ids)][:lim]
                    try:  # the event reviewer's paragraph (label, reason, cited pages) on the user's own alerts - nothing else of the AI extras
                        import eventstore
                        rows, ex = eventstore.alert_view(rows, related=False, art_limit=0)
                        CL, AD = (ex or {}).get("classes") or {}, (ex or {}).get("advice") or {}
                        for r in rows:
                            if AD.get(r.get("eid")):  # the analyst's advice for the device owner: what to do
                                r["advice"] = {k: AD[r["eid"]].get(k) for k in ("action", "label", "headline", "message", "steps", "target", "at")}
                            c = CL.get(r.get("eid"))
                            if c:
                                r["review"] = {"label": c.get("label"), "reason": c.get("reason"), "at": c.get("at"), "model": c.get("model"),
                                               "sources": [{k: x.get(k) for k in ("url", "title", "id")} for x in (c.get("sources") or []) if isinstance(x, dict)]}
                    except Exception as e:  # noqa: BLE001 - the plain feed still works
                        print(f"alerts (user): review unavailable: {e}", file=sys.stderr)
                    import plainmsg  # a User reads the analyst's model-written note; the signature text stays with admins / defenders
                    preg = store.registry_load()
                    import pushgate  # an alarm reaches a User only once its final verdict is suspicious
                    rows = [dict(r, text=plainmsg.user_text(r, preg)) for r in pushgate.user_visible(rows)]  # the analyst's note, written by the model
                    n = sum(1 for r in rows if not r["read"])
                    return self._json({"alerts": rows, "unread": n, "unread_mine": n, "mode": "some"})
                if (q.get("cleared") or [""])[0] and role != "user":  # alerts a mute rule cleared (Show cleared)
                    mn = {m["id"]: m for m in store.mute_list()}
                    rows = store.alerts_recent(lim, cleared=True)
                    for r in rows:
                        m = mn.get(r.get("cleared_rule")) or {}
                        r["mine"], r["rule"] = store.alert_for(r, ids), (m.get("name", "") + (" @ " + m["host"] if m.get("host") else "")) if m else "(rule removed)"
                    return self._json({"alerts": rows, "cleared": True})
                if (q.get("held") or [""])[0]:  # held detections (not promoted to alarms) with verdicts + verdict counts
                    import eventstore
                    v_ = (q.get("v") or [""])[0]
                    res = eventstore.detections(min(lim, 500), v_ if v_ in (*eventstore.VERDICTS, "pending", "unreviewed") else None)
                    for r in res["alerts"]:
                        r["mine"] = store.alert_for(r, ids)
                    return self._json(res)
                rows = store.alerts_recent(lim)
                for r in rows:
                    r["mine"] = store.alert_for(r, ids)
                extra = None
                if (q.get("extra") or [""])[0]:  # Alerts page: verdicts, research, people's notes, notes on artifacts
                    import eventstore
                    rows, extra = eventstore.alert_view(rows)
                return self._json({"alerts": rows, "extra": extra, "unread": sum(1 for r in rows if not r["read"]),
                                   "unread_mine": sum(1 for r in rows if not r["read"] and r["mine"]),
                                   "mode": "all" if ids is None else "some"})
            if path == "/api/push/prefs":
                if role == "user":
                    return self._json({"prefs": store.prefs_get(user), "devices": assigned_devices(user), "locked": True})
                return self._json({"prefs": store.prefs_get(user), "devices": device_catalog()})
            if path in ("/esqgrade", "/esqgrade/"):  # Elasticsearch planner grading page; admins only
                if not admin:
                    return self._send(403, "admins only", "text/plain")
                with open(os.path.join(STATIC, "esqgrade.html"), "rb") as f:
                    return self._send(200, f.read(), MIME[".html"], "no-store")
            if path in ("/esqtesting", "/esqtesting/"):  # syn-esquery testing report (written by ~/syn-distill/esq/esqtest_report.py); admins only
                if not admin:
                    return self._send(403, "admins only", "text/plain")
                try:
                    with open(os.path.join(STATE, "syn-esquery-testing.html"), "rb") as f:
                        return self._send(200, f.read(), MIME[".html"], "no-store")
                except FileNotFoundError:
                    return self._send(404, "report not written yet", "text/plain")
            if path in ("/esqreview", "/esqreview/"):  # Elasticsearch planning review page; admins only
                if not admin:
                    return self._send(403, "admins only", "text/plain")
                with open(os.path.join(STATIC, "esqreview.html"), "rb") as f:
                    return self._send(200, f.read(), MIME[".html"], "no-store")
            if path in ("/training", "/training/"):  # old address of the training status page: now the dashboard view #/training; admins only
                if not admin:
                    return self._send(403, "admins only", "text/plain")
                self.send_response(302)
                self.send_header("Location", "/#/training")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return None
            if path in ("/", "/index.html"):
                path = "/index.html"
            fn = os.path.normpath(os.path.join(STATIC, path.lstrip("/")))
            if fn.startswith(STATIC) and os.path.isfile(fn):
                with open(fn, "rb") as f:
                    ext = os.path.splitext(fn)[1]
                    body = f.read()
                    if path == "/sw.js":  # never cache the service worker; scope = whole site
                        self._extra_headers = [("Service-Worker-Allowed", "/")]
                        return self._send(200, body, MIME[".js"], "no-cache")
                    if ext == ".html":  # stamp asset URLs with the build hash so browsers / Cloudflare never serve stale JS/CSS
                        body = ASSET_RE.sub(lambda m: m.group(1) + "?v=" + BUILD + '"', body.decode()).encode()
                        return self._send(200, body, MIME[".html"], "no-store")
                    versioned = "v=" in (u.query or "")
                    return self._send(200, body, MIME.get(ext, "application/octet-stream"),
                                      "public, max-age=31536000, immutable" if versioned else "no-cache")
            return self._send(404, "not found", "text/plain")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            import traceback
            print("error", e, "".join(traceback.format_exc(limit=8)), file=sys.stderr)  # the stack, so a 500 can be fixed
            return self._json({"error": str(e)}, 500)


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == "set-role":
        # recovery: docker exec -it netmon-dashboard python /app/server.py set-role <user> admin|defender|user
        err = auth.set_role(sys.argv[2], sys.argv[3], actor=None)
        audit.action("console", "users.role", outcome="failure" if err else "success", category="iam", target=f"username={sys.argv[2]}; role={sys.argv[3]}",
                     message=f"console (docker exec) set-role {sys.argv[2]} {sys.argv[3]}: {err or 'ok'}")
        audit.flush(drain=False)
        print(err or "ok")
        sys.exit(1 if err else 0)
    if len(sys.argv) >= 3 and sys.argv[1] in ("set-password", "add-user"):
        # recovery: docker exec -it netmon-dashboard python /app/server.py set-password <user>
        #           docker exec -it netmon-dashboard python /app/server.py add-user <user> [admin|defender|user]  (default admin)
        import getpass
        name, pw = sys.argv[2], getpass.getpass(f"new password for {sys.argv[2]}: ")
        role = sys.argv[3] if len(sys.argv) >= 4 else "admin"
        err = auth.add(name, pw, role) if sys.argv[1] == "add-user" or name not in auth.load() else auth.set_password(name, pw)
        audit.action("console", "users.add" if sys.argv[1] == "add-user" else "users.password", outcome="failure" if err else "success", category="iam",
                     target=f"username={name}", message=f"console (docker exec) {sys.argv[1]} {name}: {err or 'ok'}")
        audit.flush(drain=False)
        print(err or "ok")
        sys.exit(1 if err else 0)
    if auth.bootstrap(USER, PASS):
        print(f"seeded users.json with {USER!r} from DASH_USER/DASH_PASS", flush=True)
    mig = auth.migrate_roles()
    if mig:
        print(f"access control: existing accounts made admins: {', '.join(sorted(mig))}", flush=True)
    try:  # audit log writer (Elasticsearch logs-syn); spools to /state while ES is unreachable
        audit.start()
        print(f"audit log -> {integrations.es_url() or '(no ES URL)'}/{audit.index()}.YYYY.MM.DD (key {'set' if integrations.audit_key() else 'NOT set - spooling'})", flush=True)
    except Exception as e:  # noqa: BLE001
        print("audit log disabled:", e, flush=True)
    try:
        pushsvc.start()
        print(f"web push enabled ({len(store.push_subs())} subscribers)", flush=True)
    except Exception as e:
        print("web push disabled:", e, flush=True)
    try:  # local-LLM review of correlation candidates (corr_llm.py); no-op when NETMON_LLM=off
        corr_llm.start(correlation, lambda: (snapshots() or [{"id": ""}])[-1]["id"])
        print(f"correlation review: local LLM at {corr_llm.URL} ({'on' if corr_llm.ENABLED else 'off'})", file=sys.stderr)
    except Exception as e:  # noqa: BLE001
        print(f"correlation review disabled: {e}", file=sys.stderr)
    def _ingest():  # backfill the stored events from every review run (oldest first), keep the newest current, then fold + prune runs
        import eventstore
        done = False
        while True:
            try:
                ss = snapshots()
                if not done:  # resume where the last run left off (marker in the docs table): a restart must not re-walk every run
                    mark = (store.doc_get("state/ingest_backfill", {}) or {}).get("sid") or ""
                    seed = not corr_llm.links_recorded()  # first start with the 24 h link counts: record every kept snapshot
                    for sn in ss:
                        if sn["id"] <= mark and sn is not ss[-1] and not seed:
                            continue
                        corr_llm.record_links(correlation(sn["id"]))
                        if sn["id"] > mark or sn is ss[-1]:
                            store.doc_put("state/ingest_backfill", {"sid": sn["id"]})
                    done = True
                elif ss:
                    corr_llm.record_links(correlation(ss[-1]["id"]))  # Review limits: candidate links per type pair, last 24 h
                    store.doc_put("state/ingest_backfill", {"sid": ss[-1]["id"]})
            except Exception as e:  # noqa: BLE001
                print(f"eventstore ingest: {e}", file=sys.stderr)
            try:  # review runs are pipeline input only: once folded into the tables their documents go (runarchive.py)
                runs_sync()
                issue_tracker()
                mark = (store.doc_get("state/ingest_backfill", {}) or {}).get("sid") or ""
                gone = runarchive.prune([x["id"] for x in snapshots()], mark, data_dir=DATA)
                if gone:
                    print(f"review runs: deleted the documents of {len(gone)} folded run(s), {gone[0]} .. {gone[-1]}", file=sys.stderr)
            except Exception as e:  # noqa: BLE001
                print(f"review run prune: {e}", file=sys.stderr)
            def _autoclose(trigger):  # apply AI verdicts; people's Expected / Benign calls also close later repeats
                try:
                    inp = autoclose_inputs()
                    if inp:
                        autoclose.run(*inp, trigger=trigger)
                except Exception as e:  # noqa: BLE001
                    print(f"autoclose {trigger}: {e}", file=sys.stderr)
            vmark = corr_llm.verdict_mark()
            _autoclose("timer")
            mark, end = corr_llm._wake_mark(), time.time() + 300
            while time.time() < end:  # every 5 min, or within 10 s of a new alert (stream.py): open events and the reviewer see it at once
                time.sleep(10)
                if corr_llm._wake_mark() != mark:
                    break
                vm = corr_llm.verdict_mark()
                if vm != vmark:  # a verdict was just stored: close what it allows now, not on the next 5-minute pass
                    vmark = vm
                    _autoclose("verdict")
    threading.Thread(target=_ingest, daemon=True, name="eventstore-ingest").start()

    def _notes_nightly():  # host note consolidation at the time set on AI review (notes_consolidate.py) + hourly expiry of unused host notes
        last_purge = 0.0
        while True:
            try:
                notes_consolidate.tick()
            except Exception as e:  # noqa: BLE001
                print(f"notes consolidation timer: {e}", file=sys.stderr)
            if time.time() - last_purge >= 3600:
                last_purge = time.time()
                try:
                    gone = kb.purge_expired()
                    if gone:
                        print(f"kb: deleted {len(gone)} host note(s) unused for {kb.expire_days()} days: "
                              + ", ".join(f"{i} ({str(s_)[:40]})" for i, s_ in gone[:20]), file=sys.stderr)
                except Exception as e:  # noqa: BLE001
                    print(f"host note expiry: {e}", file=sys.stderr)
            time.sleep(60)
    threading.Thread(target=_notes_nightly, daemon=True, name="notes-consolidate-timer").start()

    def _ai_usage():  # token chart: fill history from the audit log once, then write the hourly buckets every minute
        import aiusage
        aiusage.backfill()
        while True:
            time.sleep(60)
            aiusage.flush()
    threading.Thread(target=_ai_usage, daemon=True, name="ai-usage").start()

    def _open_warm():  # Open events: re-group the ~60k stored events once after each change, not in the first visitor's request
        import eventstore
        while True:
            try:
                eventstore.warm()
            except Exception as e:  # noqa: BLE001
                print(f"open events warm-up: {e}", file=sys.stderr)
            time.sleep(15)
    threading.Thread(target=_open_warm, daemon=True, name="open-events-warm").start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)  # handshake on first read, in the request thread, not the accept loop
    srv.daemon_threads = True
    print(f"Syn dashboard on https://0.0.0.0:{PORT} (data {ROOT}, users={len(auth.load())})",
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
