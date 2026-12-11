"""Event pipeline profiler: records how the next N event reviews go through the AI pipeline, step by step.

Armed with `python3 evprof.py arm N` (inside the container) or evprof.arm(N). While armed, every event review started by
the worker opens a trace; each model call (_complete), host-broker call (Elasticsearch / Velociraptor) and web look-up made
on that worker thread becomes a span with its time, model, tokens in / out and the decision it returned. The trace ends
with the event's label. Stored in corr_llm.db (prof_traces, prof_spans); report.py-style HTML from evprof_report.py.
Never changes what the pipeline does: every hook is wrapped so a profiler failure is ignored.
"""
import json
import os
import sqlite3
import sys
import threading
import time

DB = os.path.join(os.environ.get("STATE_DIR", "/state"), "corr_llm.db")
_tl = threading.local()
_lock = threading.Lock()


def _db():
    c = sqlite3.connect(DB, timeout=30)
    c.execute("CREATE TABLE IF NOT EXISTS prof_cfg (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("""CREATE TABLE IF NOT EXISTS prof_traces (id INTEGER PRIMARY KEY, run TEXT, eid TEXT, label TEXT, kind TEXT, members INTEGER,
                 queued REAL, settled REAL, t0 REAL, t1 REAL, status TEXT, verdict TEXT, confidence REAL, reason TEXT, model TEXT, info TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS prof_spans (id INTEGER PRIMARY KEY, trace INTEGER, depth INTEGER, step TEXT, purpose TEXT,
                 provider TEXT, model TEXT, t0 REAL, secs REAL, prompt INTEGER, completion INTEGER, decision TEXT, detail TEXT, error TEXT)""")
    return c


def arm(n, run=None):
    with _lock, _db() as c:
        c.execute("INSERT OR REPLACE INTO prof_cfg VALUES ('remaining', ?)", (str(int(n)),))
        c.execute("INSERT OR REPLACE INTO prof_cfg VALUES ('run', ?)", (run or time.strftime("%Y%m%d-%H%M%S"),))


def _take():
    """Claim one trace slot; None when not armed."""
    with _lock, _db() as c:
        r = dict(c.execute("SELECT k, v FROM prof_cfg").fetchall())
        n = int(r.get("remaining") or 0)
        if n <= 0:
            return None
        c.execute("UPDATE prof_cfg SET v=? WHERE k='remaining'", (str(n - 1),))
        return r.get("run") or "run"


def active():
    return getattr(_tl, "trace", None)


def context():
    """The open trace of this thread, to bind in a worker thread (parallel member reviews)."""
    return (_tl.trace, getattr(_tl, "depth", 0)) if active() else None


def bind(ctx):
    if ctx:
        _tl.trace, _tl.depth = ctx
    else:
        _tl.trace, _tl.depth = None, 0


def start(eid, ev, kind, members, settled=None):
    """Open a trace for this worker thread (nested reviews of group members join the open one). Returns a token for end()."""
    try:
        if active():
            _tl.depth = getattr(_tl, "depth", 0) + 1
            span("member review", "member-review", detail={"eid": eid, "label": str((ev or {}).get("label") or eid)[:300]}, secs=0)
            return ("nested", None)
        run = _take()
        if not run:
            return None
        with _lock, _db() as c:
            cur = c.execute("INSERT INTO prof_traces (run, eid, label, kind, members, queued, settled, t0, status, info) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (run, eid, str((ev or {}).get("label") or eid)[:500], kind, members, (ev or {}).get("t0"), settled, time.time(), "running",
                             json.dumps({"type": (ev or {}).get("type"), "sev": (ev or {}).get("sev"), "ips": (ev or {}).get("ips")})))
            _tl.trace, _tl.depth = cur.lastrowid, 0
        return ("top", _tl.trace)
    except Exception as e:  # noqa: BLE001
        print(f"evprof: start failed: {e}", file=sys.stderr)
        return None


def end(tok, eid, ok, cls=None, clef=None):
    if not tok:
        return
    try:
        if tok[0] == "nested":
            _tl.depth = max(0, getattr(_tl, "depth", 1) - 1)
            return
        cls = cls or {}
        info = None
        if clef:
            span("decision model (clef) - computed earlier in the correlation pass", "clef", model=clef.get("model"), secs=0,
                 decision=clef.get("text"), detail=clef)
        with _lock, _db() as c:
            if info is None:
                c.execute("UPDATE prof_traces SET t1=?, status=?, verdict=?, confidence=?, reason=?, model=? WHERE id=?",
                          (time.time(), "done" if ok else "failed", cls.get("label"), cls.get("confidence"), str(cls.get("reason") or "")[:4000],
                           cls.get("model"), tok[1]))
    except Exception as e:  # noqa: BLE001
        print(f"evprof: end failed: {e}", file=sys.stderr)
    finally:
        if tok[0] == "top":
            _tl.trace = None


def _decision(purpose, text):
    """A short plain-English summary of what a model answer decided."""
    try:
        i = str(text).find("{")
        d = json.JSONDecoder().raw_decode(str(text)[i:])[0] if i >= 0 else {}
    except ValueError:
        return str(text or "")[:300]
    out = []
    if isinstance(d, dict):
        for h in d.get("hosts") or []:
            if isinstance(h, dict):
                arts = [a if isinstance(a, str) else f'{a.get("name")}({", ".join(f"{p.get("name")}={p.get("value")}" for p in a.get("params") or [] if isinstance(p, dict))})'
                        for a in h.get("artifacts") or [] if isinstance(a, (str, dict))]
                out.append(f'collect on {h.get("host")}: {"; ".join(arts)} - {h.get("why") or ""}')
        if "hosts" in d and not d.get("hosts"):
            out.append("no host look-ups needed")
        for q in d.get("queries") or []:
            if isinstance(q, dict):
                out.append(f'search {q.get("source")}: {q.get("why") or ""}')
        for w in d.get("web") or []:
            if isinstance(w, dict):
                out.append(f'web {w.get("search") or w.get("url")}: {w.get("why") or ""}')
        for x in d.get("decisions") or []:
            if isinstance(x, dict):
                lab = x.get("label") or ("related" if x.get("related") else "not related" if "related" in x else "")
                out.append(f'{x.get("id") or ""} -> {lab}' + (f' ({round(float(x["confidence"]) * 100)}%)' if isinstance(x.get("confidence"), (int, float)) else "")
                           + (f': {str(x.get("reason") or x.get("relation") or "")[:240]}' if x.get("reason") or x.get("relation") else ""))
        for x in d.get("findings") or []:
            if isinstance(x, dict):
                out.append(f'finding {x.get("n")}: {str(x.get("summary") or "")[:200]}')
        if not out and "queries" in d and not d.get("queries"):
            out.append("no searches needed")
        if not out:
            out.append(json.dumps(d)[:300])
    return "\n".join(out)[:3000]


def span(step, purpose, provider=None, model=None, secs=None, t0=None, usage=None, decision=None, detail=None, error=None, text=None):
    tr = active()
    if not tr:
        return
    try:
        u = usage or {}
        if decision is None and text is not None:
            decision = _decision(purpose, text)
        with _lock, _db() as c:
            c.execute("INSERT INTO prof_spans (trace, depth, step, purpose, provider, model, t0, secs, prompt, completion, decision, detail, error) "
                      "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (tr, getattr(_tl, "depth", 0), step, purpose, provider, model, t0 if t0 is not None else time.time() - (secs or 0), secs,
                       u.get("prompt"), u.get("completion"), decision, json.dumps(detail, default=str)[:6000] if detail is not None else None,
                       str(error)[:500] if error else None))
    except Exception as e:  # noqa: BLE001
        print(f"evprof: span failed: {e}", file=sys.stderr)


def _step(system, user, actor):
    s, u = str(system or ""), str(user or "")
    if "Velociraptor endpoint agent (which program" in s or "Answer with the host look-ups" in u:
        return "Velociraptor planner: pick host look-ups"
    if "collected the current" in s and "Velociraptor" in s:
        return "Velociraptor findings summary"
    if "ran the Elasticsearch searches below" in s:
        return "Elasticsearch findings summary"
    if "Elasticsearch planner" in str(actor or ""):
        return "Elasticsearch planner: write searches"
    if "STEP 1 of 2" in u:
        return "event reviewer: plan look-ups"
    if "<es_result" in u or "<host_result" in u or "<web_result" in u:
        return "event reviewer: decide (with look-up results)"
    return "event reviewer: decide"


def llm(purpose, target, user, out=None, secs=None, error=None, t0=None, system=None, actor=None):
    if not active():
        return
    span(_step(system, user, actor), purpose, target.get("provider"), target.get("model"), secs=secs, t0=t0,
         usage=out[1] if out else None, text=out[0] if out else None, error=error,
         detail={"prompt_chars": len(str(user or "")), "system_chars": len(str(system or ""))})


def broker(path, body, res=None, secs=None, error=None, t0=None, note=None):
    if not active():
        return
    b = body or {}
    if path == "/esquery":
        q = b.get("query") or {}
        step, det = "Elasticsearch query", {"source": q.get("source"), "why": q.get("why"), "match": q.get("match"), "group_by": q.get("group_by")}
        dec = (f'{(res or {}).get("total")} hits' if res else "") + (f' - {q.get("why")}' if q.get("why") else "")
    elif path == "/velociraptor":
        step = "Velociraptor " + str(b.get("action") or "")
        det = {"artifacts": b.get("artifacts"), "client": b.get("client_id")}
        rs = (res or {}).get("results") or []
        dec = "; ".join(f'{x.get("artifact")}: {x.get("rows")} rows' + (" (cached)" if x.get("cached") else "") for x in rs) if rs else \
            (f'{len((res or {}).get("clients") or [])} clients' if b.get("action") == "clients" else "")
    else:
        step, det, dec = "broker " + path, {k: str(v)[:200] for k, v in b.items()}, ""
    if note:
        step, dec = step + " (reused)", (dec + " - " if dec else "") + note
    span(step, path.strip("/"), "host broker", None, secs=secs, t0=t0, decision=dec or None, detail=det, error=error)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "arm":
        arm(int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
        print("armed", sys.argv[2])
    else:
        with _db() as c:
            print(dict(c.execute("SELECT k, v FROM prof_cfg").fetchall()), c.execute("SELECT COUNT(*) FROM prof_traces").fetchone())
