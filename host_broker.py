#!/usr/bin/env python3
"""Syn host broker: the two things the locked-down dashboard container needs the host for.

The dashboard has no Elasticsearch key and cannot run the collectors. This small loopback-only HTTP service runs on
the host (systemd user unit netmon-broker.service, plain /usr/bin/python3, stdlib only) and offers exactly:

  POST /range     {start, end} (UTC ISO, whole minutes) -> background `collect.py --start --end --out` +
                  `analyze.py --readonly` into dashboard/state/ranges/<id>.json (the dashboard's time range picker).
                  Progress: <id>.status.json.
  POST /section   {id, name} -> one section of a time range (collect.py --section: queries Elasticsearch/UniFi cache directly, a
                  second or two each) into dashboard/state/ranges/<id>.sec.<name>.json; name "analysis" assembles every
                  section into <id>.json and runs analyze.py --readonly. The page loads sections one by one.
  POST /section {name: "lateral"} -> the lateral-movement report's data for a period (internal flows, admin sessions, violations).
  POST /clef      {action: status | save | start | stop | restart | enable | disable, settings...} -> the decision-model
                  server (systemd user unit netmon-clef, clef.sh): status, model/runtime choice, start/stop (clef_server.py).
  POST /k8s       {action: overview | pod, minutes, end, ns, pod, text, container, stream, size, before} -> Devices >
                  Kubernetes (k8s.py): read-only Security Onion queries (container logs, k8s events, API server
                  metrics, SO alerts). Overview cached 60 s; at most 600 calls per hour.
                  {action: clusters | map | cis | cis_run, cluster} -> the configured clusters, the Kubernetes map
                  (kube_map.py) and the CIS benchmark (kube_cis.py) through the read-only Kubernetes API accounts (GET only).
                  {action: images | image | images_run} -> container image updates + CVEs (kube_images.py; images_run
                  starts a background scan, Trivy in a container).
  POST /esquery   {query, anchor} -> one bounded, read-only Elasticsearch search for the event reviewer
  POST /velociraptor {action: clients | collect | test, ...} -> Velociraptor host look-ups for the event reviewer
                  (velociraptor.py): the enrolled hosts, or one collection of ALLOWED read-only artifacts from one host
                  (no VQL; only the validated parameters velociraptor.PARAMS allows, FORCED values always win). At most 120 collections per hour.
  POST /iochunt   {iocs: [{kind, value}], days} -> indicators from a threat report the AI read: seen here in the last
                  30 days? (es_context.hunt: one aggregation, DSL built from validated values). At most 120 per hour.
                  (es_context.py builds it from a structured request; the model never sends DSL). At most 600 per hour.
  POST /evtime    {items} -> Posture: look up when the events of a time range happened (Elasticsearch record times,
                  evtime.py) in the background into the event_times table. -> {queued, pending}.
  GET  /health

Every request needs "Authorization: Bearer <NETMON_BROKER_KEY>" (dashboard/.env).
"""
import hmac, json, os, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NM = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, NM)
import store  # noqa: E402
HOST, PORT = "127.0.0.1", int(os.environ.get("NETMON_BROKER_PORT", "8650"))
PY = os.environ.get("NETMON_PYTHON") or "/usr/bin/python3"
ES_RATE = (600, 3600)  # event reviewer Elasticsearch look-ups per hour (each one is also capped per event by the dashboard)
_lock, _es_sent = threading.Lock(), []
RANGES = os.path.join(NM, "dashboard", "state", "ranges")
RANGE_MAX_H, RANGE_MAX_AGE_D, RANGE_KEEP = 31 * 24, 120, 30


def _key():
    for line in open(os.path.join(NM, "dashboard", ".env")):
        if line.startswith("NETMON_BROKER_KEY="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("NETMON_BROKER_KEY missing in dashboard/.env")


KEY = _key()


def esquery(b):
    import es_context
    with _lock:
        now = time.time()
        _es_sent[:] = [t for t in _es_sent if now - t < ES_RATE[1]]
        if len(_es_sent) >= ES_RATE[0]:
            raise ValueError("rate limit: too many event reviewer Elasticsearch queries this hour")
        _es_sent.append(now)
    t = time.time()
    out = es_context.run(b.get("query"), b.get("anchor"))
    out["seconds"] = round(time.time() - t, 2)
    return out


_vr_sent = []
VR_RATE = (120, 3600)  # Velociraptor collections per hour (each is also capped per event by the dashboard)


def vr_ctl(b):
    """Velociraptor host look-ups (velociraptor.py). clients -> the enrolled hosts; collect {client_id, artifacts, focus} ->
    one collection; test {api_config} -> reach the API with an unsaved API client config (Integrations > Test)."""
    import velociraptor as vr
    a = b.get("action")
    if a == "test":
        return vr.test(str(b.get("api_config") or ""))
    if a == "clients":
        return {"clients": vr.clients(force=bool(b.get("force"))), "artifacts": vr.catalog()}
    if a == "collect":
        with _lock:
            now = time.time()
            _vr_sent[:] = [t for t in _vr_sent if now - t < VR_RATE[1]]
            if len(_vr_sent) >= VR_RATE[0]:
                raise ValueError("rate limit: too many Velociraptor collections this hour")
            _vr_sent.append(now)
        arts = b.get("artifacts")
        focus = b.get("focus")
        if not isinstance(arts, list) or (focus is not None and not isinstance(focus, list)):
            raise ValueError("artifacts / focus: lists")
        arts = [x if isinstance(x, dict) else str(x) for x in arts[:10]]  # names or {name, params}: velociraptor.normalize() validates
        return vr.collect(str(b.get("client_id") or ""), arts, [str(x)[:120] for x in (focus or [])[:40]])
    raise ValueError("unknown action")


_ioc_sent = []
IOC_RATE = (120, 3600)  # indicator hunts per hour (one aggregation each; the dashboard caches results per indicator)


def iochunt(b):
    """Indicators named in a threat report the AI read -> have they ever been seen here (last 30 days)? es_context.hunt."""
    import es_context
    with _lock:
        now = time.time()
        _ioc_sent[:] = [t for t in _ioc_sent if now - t < IOC_RATE[1]]
        if len(_ioc_sent) >= IOC_RATE[0]:
            raise ValueError("rate limit: too many indicator hunts this hour")
        _ioc_sent.append(now)
    iocs = b.get("iocs")
    if not isinstance(iocs, list):
        raise ValueError("iocs: a list of {kind, value}")
    return es_context.hunt(iocs, b.get("days"))


_evt_lock, _evt_queue = threading.Lock(), {}


def evtime_req(b):
    """Posture event times: queue {items: [{eid, type, label, t0, t1, host_ips, item}]} (events of one time range whose
    Elasticsearch record times are not cached yet); one background thread looks them up (evtime.window_times) into
    the event_times table, which the dashboard reads. -> {queued, pending}."""
    items = b.get("items") or []
    if not isinstance(items, list):
        raise ValueError("items: a list")
    with _evt_lock:
        for it in items[:2000]:
            if isinstance(it, dict) and it.get("eid") and it.get("t1") is not None:
                _evt_queue[(str(it["eid"]), it.get("t0"), it.get("t1"))] = it
        while len(_evt_queue) > 5000:
            _evt_queue.pop(next(iter(_evt_queue)))
        pending = len(_evt_queue)

    def work():
        import evtime
        while True:
            with _evt_lock:
                batch = list(_evt_queue.values())[-100:]  # newest requests first
            if not batch:
                return
            evtime.window_times(batch, budget=120, log=lambda m: print(m, file=sys.stderr))
            with _evt_lock:
                for it in batch:
                    _evt_queue.pop((str(it["eid"]), it.get("t0"), it.get("t1")), None)
    _bg("evtime", work)
    return {"queued": len(items), "pending": pending}


_k8s_lock, _k8s_sent, _k8s_cache = threading.Lock(), [], {}
_bg_threads = {}


def _bg(name, fn):
    """Run fn in one background thread per name (a second request while it runs is a no-op)."""
    t = _bg_threads.get(name)
    if t and t.is_alive():
        return False
    def run():
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
    _bg_threads[name] = threading.Thread(target=run, daemon=True, name=name)
    _bg_threads[name].start()
    return True


def _bg_running(name):
    t = _bg_threads.get(name)
    return bool(t and t.is_alive())


def k8s_ctl(b):
    import k8s
    act = str(b.get("action") or "overview")
    try:
        minutes = max(15, min(int(b.get("minutes") or 1440), 7 * 1440))
    except (TypeError, ValueError):
        raise ValueError("minutes must be a number") from None
    end = str(b.get("end") or "")[:40] or None
    with _k8s_lock:
        now = time.time()
        _k8s_sent[:] = [t for t in _k8s_sent if now - t < 3600]
        if len(_k8s_sent) >= 600:
            raise ValueError("rate limit: too many Kubernetes page queries this hour")
        _k8s_sent.append(now)
        ck = (act, minutes, end, str(b.get("cluster") or ""))
        if act == "overview" and ck in _k8s_cache and now - _k8s_cache[ck][0] < 60 and not b.get("force"):
            return _k8s_cache[ck][1]
        k8s.set_end(end)
        if act in ("overview", "pod"):
            k8s.set_cluster(str(b.get("cluster") or "") or None)
        try:
            if act == "overview":
                out = k8s.overview(minutes)
                _k8s_cache.clear()
                _k8s_cache[ck] = (now, out)
                return out
            if act in ("map", "cis", "cis_run", "clusters", "images", "image", "images_run"):  # read-only Kubernetes API accounts
                import kube_api
                cl = str(b.get("cluster") or "") or None
                try:
                    if act == "clusters":
                        import integrations
                        return {"clusters": [{"name": c["name"], "usable": c["usable"], "cis": c.get("cis")} for c in integrations.kube_clusters()]}
                    if act == "map":
                        import kube_map
                        return kube_map.build(cluster=cl)
                    if act in ("images", "image", "images_run"):
                        import kube_images
                        if act == "image":
                            return kube_images.image_detail(str(b.get("image") or ""), str(b.get("digest") or ""))
                        if act == "images_run":
                            _bg("k8simages", kube_images.scan)
                        d = kube_images.latest()
                        d["running"] = _bg_running("k8simages")
                        return d
                    import kube_cis
                    cl = cl or kube_api.INTEG.kubernetes()["name"]
                    return kube_cis.run_and_save(cl) if act == "cis_run" else (kube_cis.latest(cl) or kube_cis.run_and_save(cl))
                except kube_api.NotConfigured as e:
                    return {"not_configured": True, "error": str(e)}
            if act == "pod":
                return k8s.pod(str(b.get("ns") or ""), str(b.get("pod") or ""), minutes, text=str(b.get("text") or ""),
                               container=str(b.get("container") or ""), stream=str(b.get("stream") or ""),
                               size=b.get("size") or 200, before=str(b.get("before") or ""), owner=str(b.get("owner") or "")[:20])
        finally:
            k8s.set_end(None)
            k8s.set_cluster(None)
    raise ValueError("unknown action")


def clef_ctl(b):
    import clef_server as CS
    act = str(b.get("action") or "status")
    if act == "status":
        return CS.status()
    if act == "save":  # save the settings and restart the server with them
        before = CS.settings().get("backend")
        s = CS.save(b.get("settings") or {}, str(b.get("user") or "dashboard")[:80])
        if s.get("backend") == "patapsco":
            if before != "patapsco":  # moving to the cluster: free the GPU held by the host llama-server
                CS._ctl("disable", "--now", CS.UNIT, timeout=60)
            CS.control("start")  # replicas 1 (no-op when already running)
        else:
            CS.control("restart")
        return CS.status()
    CS.control(act)
    return CS.status()


def _utc(s):
    import datetime as dt
    t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if not t.tzinfo:
        raise ValueError("start/end need a UTC offset")
    return t.astimezone(dt.timezone.utc).replace(second=0, microsecond=0)


def range_id(s, e):
    return "r" + s.strftime("%Y%m%dT%H%MZ") + "-" + e.strftime("%Y%m%dT%H%MZ")


def _rstatus(rid, **kw):
    p = os.path.join(RANGES, rid + ".status.json")
    cur = store.jload(p, {}) or {}
    cur.update(kw, updated=time.time())
    store.jdump(cur, p)
    return cur


def _prune():
    """Keep the RANGE_KEEP newest ranges people picked; the pre-collected default ranges (range_warm.py) are its own business."""
    warm = set((store.doc_get("state/range_warm", {}) or {}).get("ids") or [])
    files = sorted(store.jglob(RANGES, "r*.json"), key=store.jmtime)
    ids = []
    for f in files:
        b = os.path.basename(f).split(".")[0]
        if b not in ids and b not in warm:
            ids.append(b)
    for b in ids[:-RANGE_KEEP]:
        for f in store.jglob(RANGES, b + ".*"):
            store.jdelete(f)


def range_start(b, warm=False):
    import datetime as dt
    s, e = _utc(b.get("start")), _utc(b.get("end"))
    now = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)
    e = min(e, now)
    if e <= s:
        raise ValueError("the end must be after the start (and not in the future)")
    if (e - s).total_seconds() < 15 * 60:
        raise ValueError("the range must be at least 15 minutes")
    if (e - s).total_seconds() > RANGE_MAX_H * 3600:
        raise ValueError(f"the range can be at most {RANGE_MAX_H // 24} days")
    if (now - s).days > RANGE_MAX_AGE_D:
        raise ValueError(f"the start can be at most {RANGE_MAX_AGE_D} days ago")
    rid = range_id(s, e)
    if store.jexists(os.path.join(RANGES, rid + ".analysis.json")):
        return {"id": rid, "status": "done"}
    # sections are collected on demand (POST /section) as the page asks for them: just record the window
    meta = {"id": rid, "start": s.isoformat(), "end": e.isoformat(), "generated": e.isoformat(),
            "hours": round((e - s).total_seconds() / 3600, 3)}
    mp = os.path.join(RANGES, rid + ".meta.json")
    store.jdump(meta, mp)
    _rstatus(rid, status="sections", start=s.isoformat(), end=e.isoformat(), error="")
    if not warm:
        _prune()
    return {"id": rid, "status": "sections"}


SECTIONS = ["unifi", "totals", "devices", "alerts", "detections", "notices", "dns_tunnel", "threat_intel", "beacons", "internal",
            "admin_access", "iot_dest", "files", "tls", "hosts", "mitre_ids", "k8s"]
_sec_sem = threading.Semaphore(3)
_sec_locks, _sec_locks_guard = {}, threading.Lock()


def _sec_path(rid, name):
    return os.path.join(RANGES, f"{rid}.sec.{name}.json")


def _run_section(rid, name):
    out = _sec_path(rid, name)
    if store.jexists(out):
        return
    meta = store.jload(os.path.join(RANGES, rid + ".meta.json"))
    with _sec_sem:
        p = subprocess.run([PY, os.path.join(NM, "collect.py"), "--start", meta["start"], "--end", meta["end"], "--section", name, "--out", out],  # noqa: S603 - fixed argv, validated names/times
                           capture_output=True, text=True, timeout=900, cwd=NM)
    if p.returncode or not store.jexists(out):
        raise RuntimeError(f"{name}: " + (p.stderr or p.stdout or "collect failed")[-300:])


def section(b):
    import re
    rid, name = str(b.get("id") or ""), str(b.get("name") or "")
    if not re.match(r"^r\d{8}T\d{4}Z-\d{8}T\d{4}Z$", rid) or not store.jexists(os.path.join(RANGES, rid + ".meta.json")):
        raise ValueError("unknown time range")
    if name != "analysis" and name != "lateral" and name not in SECTIONS:
        raise ValueError("unknown section")
    with _sec_locks_guard:
        lk = _sec_locks.setdefault((rid, name), threading.Lock())
    t = time.time()
    with lk:  # two requests for the same piece share one run
        if name != "analysis":
            _run_section(rid, name)
        elif not store.jexists(os.path.join(RANGES, rid + ".analysis.json")):
            meta = store.jload(os.path.join(RANGES, rid + ".meta.json"))
            raw = {"generated": meta["generated"], "hours": meta["hours"], "range": {"start": meta["start"], "end": meta["end"]}}
            for n in SECTIONS:
                _run_section(rid, n)  # normally all done already; computes any the page has not asked for yet
                raw.update(store.jload(_sec_path(rid, n)))
            out = os.path.join(RANGES, rid + ".json")
            store.jdump(raw, out)
            p = subprocess.run([PY, os.path.join(NM, "analyze.py"), out, "--readonly"],  # noqa: S603 - fixed argv
                               capture_output=True, text=True, timeout=900, cwd=NM)
            if p.returncode:
                raise RuntimeError((p.stderr or p.stdout or "analyze failed")[-300:])
            for n in SECTIONS:  # the assembled files now hold everything
                try:
                    store.jdelete(_sec_path(rid, n))
                except OSError:
                    pass
            _rstatus(rid, status="done", step="")
    return {"ok": True, "seconds": round(time.time() - t, 2)}


_ev_proc = [None]


def research_event(b):
    """Start research of one event now (research.py --event; a person clicked Send to research). One at a time; the dashboard keeps the request queued otherwise."""
    eid = str(b.get("eid") or "")
    if not eid or len(eid) > 300 or "\x00" in eid:
        raise ValueError("eid required")
    if _ev_proc[0] and _ev_proc[0].poll() is None:
        return {"started": False, "reason": "another single-event research is running"}
    log = open(os.path.join(NM, "logs", "research-event.log"), "a")
    _ev_proc[0] = subprocess.Popen([PY, os.path.join(NM, "research.py"), "--event", eid, "--trigger", "event:" + str(b.get("user") or "")[:40]],  # noqa: S603
                                   cwd=NM, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    return {"started": True}


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        print("broker:", fmt % a, file=sys.stderr)

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _auth(self):
        h = self.headers.get("Authorization", "")
        return hmac.compare_digest(h.encode(), f"Bearer {KEY}".encode())

    def do_GET(self):
        if not self._auth():
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/health":
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return self._send(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 200_000:
                return self._send(413, {"error": "too large"})
            b = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/range":
                return self._send(200, range_start(b))
            if self.path == "/section":
                return self._send(200, section(b))
            if self.path == "/research-event":
                return self._send(200, research_event(b))
            if self.path == "/esquery":
                return self._send(200, esquery(b))
            if self.path == "/iochunt":
                return self._send(200, iochunt(b))
            if self.path == "/velociraptor":
                return self._send(200, vr_ctl(b))
            if self.path == "/evtime":
                return self._send(200, evtime_req(b))
            if self.path == "/clef":
                return self._send(200, clef_ctl(b))
            if self.path == "/k8s":
                return self._send(200, k8s_ctl(b))
            return self._send(404, {"error": "not found"})
        except ValueError as e:
            return self._send(400, {"error": str(e)[:300]})
        except Exception as e:  # noqa: BLE001
            return self._send(502, {"error": f"{type(e).__name__}: {str(e)[:300]}"})


if __name__ == "__main__":
    print(f"Syn host broker on http://{HOST}:{PORT}", file=sys.stderr)
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
