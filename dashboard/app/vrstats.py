"""AI pipeline monitoring > Velociraptor (GET /api/aireview/velociraptor; REQ LLM-20).

Numbers for the Velociraptor host look-ups of the event reviewer (Velociraptor planner) and of Ask AI, from corr_llm.db
`vr_lookups` (one row per host per review / chat call), the planner's tokens (aiusage step "velociraptor") and the
enrolled clients (host broker, cached 5 min): look-ups per hour / day split by caller and outcome, time per collection,
failures, cache hits, rows, per artifact and per host, and the newest look-ups.
"""
import json
import re
import time

import aiusage
import corr_llm

_NAME = re.compile(r"^([A-Za-z0-9_.]+)")


def _base(a):
    m = _NAME.match(str(a or ""))
    return m.group(1) if m else str(a)[:80]


def _pct(a, b):
    return round(100 * a / b) if b else None


def _p95(xs):
    xs = sorted(x for x in xs if x is not None)
    return round(xs[min(len(xs) - 1, int(0.95 * len(xs)))], 1) if xs else None


def _avg(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 1) if xs else None


def _kpi(rows, reviews=None):
    fresh = [r for r in rows if not r["cached"] and not r["error"]]
    n = len(rows)
    errs = sum(1 for r in rows if r["error"])
    rev = [r for r in rows if r["src"] == "reviewer"]
    ev = len({r["anchor"] for r in rev})
    return {"lookups": n, "reviewer": len(rev), "chat": n - len(rev), "errors": errs, "error_pct": _pct(errs, n),
            "cached": sum(1 for r in rows if r["cached"]), "cache_pct": _pct(sum(1 for r in rows if r["cached"]), n),
            "avg_seconds": _avg([r["seconds"] for r in fresh]), "p95_seconds": _p95([r["seconds"] for r in fresh]),
            "rows": sum(r["rows"] or 0 for r in rows), "hosts": len({r["host"] for r in rows}), "events": ev,
            "pct_reviews": _pct(ev, reviews) if reviews else (0 if reviews == 0 else None),
            "artifacts": sum(len(r["artifacts"]) for r in rows)}


def view(days=1, tz_min=0):
    days = max(1, min(int(days), 90))
    off = max(-14 * 60, min(int(tz_min), 14 * 60)) * 60
    hourly = days <= 2
    now = time.time()
    since = now - days * 86400
    with corr_llm._db() as c:
        raw = c.execute("SELECT ts, anchor, host, artifacts, rows, seconds, cached, error, model, why FROM vr_lookups WHERE ts > ? ORDER BY ts",
                        (min(since, now - 86400),)).fetchall()
        rev_day, = c.execute("SELECT COUNT(*) FROM review_events WHERE ts > ? AND prompt + completion > 0", (now - 86400,)).fetchone()
        rev_per, = c.execute("SELECT COUNT(*) FROM review_events WHERE ts > ? AND prompt + completion > 0", (since,)).fetchone()
        first, = c.execute("SELECT MIN(ts) FROM vr_lookups").fetchone()
    rows = []
    for ts, anchor, host, arts, nrows, secs, cached, err, model, why in raw:
        try:
            al = json.loads(arts or "[]")
        except ValueError:
            al = []
        rows.append({"ts": ts, "anchor": anchor or "", "host": host or "", "artifacts": [str(a) for a in al], "rows": nrows or 0,
                     "seconds": secs, "cached": bool(cached), "error": err or "", "model": model or "", "why": why or "",
                     "src": "chat" if str(anchor or "").startswith("chat|") else "reviewer"})
    per = [r for r in rows if r["ts"] > since]
    hour = [r for r in rows if r["ts"] > now - 3600]
    day = [r for r in rows if r["ts"] > now - 86400]

    # buckets in the browser's time zone
    out, order = {}, []
    step = 3600 if hourly else 86400
    t = int((since + off) // step * step)
    while t <= now + off:
        k = time.strftime("%Y-%m-%d %H:00" if hourly else "%Y-%m-%d", time.gmtime(t))
        out[k] = {"t": k, "reviewer": 0, "chat": 0, "errors": 0, "cached": 0, "rows": 0, "secs": [], "prompt": 0, "completion": 0, "calls": 0}
        order.append(k)
        t += step
    for r in per:
        k = time.strftime("%Y-%m-%d %H:00" if hourly else "%Y-%m-%d", time.gmtime(r["ts"] + off))
        b = out.get(k)
        if not b:
            continue
        b["errors" if r["error"] else r["src"]] += 1
        b["cached"] += r["cached"]
        b["rows"] += r["rows"]
        if not r["cached"] and not r["error"] and r["seconds"] is not None:
            b["secs"].append(r["seconds"])
    # planner tokens (aiusage, hour buckets)
    aiusage.flush()
    tok_hour = {"prompt": 0, "completion": 0, "calls": 0}
    tok_day = {"prompt": 0, "completion": 0, "calls": 0}
    models = set()
    with aiusage._db() as c:
        for h, model, pi, po, n in c.execute("SELECT hour, model, prompt, completion, calls FROM ai_usage WHERE step = 'velociraptor' AND hour >= ?",
                                             (min(since, now - 86400) - 3600,)).fetchall():
            models.add(model)
            if h >= since - 3600:
                k = time.strftime("%Y-%m-%d %H:00" if hourly else "%Y-%m-%d", time.gmtime(h + off))
                if k in out:
                    out[k]["prompt"] += pi or 0
                    out[k]["completion"] += po or 0
                    out[k]["calls"] += n or 0
            for agg, lim in ((tok_hour, now - 3600), (tok_day, now - 86400)):
                if h + 3600 > lim:
                    agg["prompt"] += pi or 0
                    agg["completion"] += po or 0
                    agg["calls"] += n or 0
    buckets = []
    for k in order:
        b = out[k]
        b["avg_seconds"] = _avg(b.pop("secs"))
        buckets.append(b)

    # per artifact / per host (selected period)
    arts = {}
    for r in per:
        for a in r["artifacts"]:
            x = arts.setdefault(_base(a), {"artifact": _base(a), "n": 0, "errors": 0, "with_params": 0, "chat": 0})
            x["n"] += 1
            x["errors"] += bool(r["error"])
            x["with_params"] += "(" in a
            x["chat"] += r["src"] == "chat"
    hosts = {}
    for r in per:
        x = hosts.setdefault(r["host"], {"host": r["host"], "n": 0, "errors": 0, "secs": [], "rows": 0, "last": 0, "last_error": ""})
        x["n"] += 1
        x["errors"] += bool(r["error"])
        x["rows"] += r["rows"]
        if not r["cached"] and not r["error"] and r["seconds"] is not None:
            x["secs"].append(r["seconds"])
        x["last"] = max(x["last"], r["ts"])
        if r["error"]:
            x["last_error"] = r["error"][:200]
    # enrolled clients (host broker, 5-min cache): online = seen in the last 5 minutes
    clients, cerr = [], None
    try:
        clients = corr_llm._vr_clients()
    except Exception as e:  # noqa: BLE001 - the card works without them
        cerr = str(e)[:200]
    enrolled = []
    for cl in clients:
        h = hosts.get(cl["hostname"]) or {}
        enrolled.append({"host": cl["hostname"], "os": cl["os"], "addresses": cl["ips"][:4], "online": cl.get("online") is True,
                         "last_seen": cl.get("last_seen"), "lookups": h.get("n", 0)})
    for h in hosts.values():
        h["avg_seconds"] = _avg(h.pop("secs"))
    cfg = corr_llm.config()
    recent = [{k: r[k] for k in ("ts", "src", "host", "artifacts", "rows", "seconds", "cached", "error", "model", "why", "anchor")}
              for r in reversed(rows[-40:])]
    return {"hourly": hourly, "days": days, "buckets": buckets,
            "kpi": {"hour": {**_kpi(hour), **{"tok_" + k: v for k, v in tok_hour.items()}},
                    "day": {**_kpi(day, rev_day), **{"tok_" + k: v for k, v in tok_day.items()}},
                    "period": _kpi(per, rev_per)},
            "artifacts": sorted(arts.values(), key=lambda x: -x["n"]),
            "hosts": sorted(hosts.values(), key=lambda x: -x["n"]),
            "enrolled": sorted(enrolled, key=lambda x: x["host"]), "clients_error": cerr,
            "errors": [{"ts": r["ts"], "host": r["host"], "src": r["src"], "error": r["error"][:300]} for r in reversed(rows) if r["error"]][:5],
            "recent": recent, "since": first,
            "config": {"reviewer": cfg["velociraptor"], "chat": cfg["chat_vr"], "planner": cfg["vr_planner"]},
            "planner_models": sorted(m for m in models if m)}


def endpoints(now=None):
    """Endpoints page > Velociraptor (GET /api/endpoints/velociraptor): every enrolled client with whether it runs
    Velociraptor now and how its look-ups went in the last 24 h. status: working = running and its newest look-up
    succeeded (or none yet), failing = running but its newest look-up failed, offline = enrolled but not seen for
    velociraptor.ONLINE_S (stopped / uninstalled; never collected from). Hosts are matched to look-ups by name."""
    import velociraptor as vrmod
    now = now or time.time()
    cfg = corr_llm.config()
    integ = bool(cfg["velociraptor"].get("integration"))
    out = {"integration": integ, "reviewer": bool(cfg["velociraptor"].get("enabled")), "chat": bool((cfg.get("chat_vr") or {}).get("enabled")),
           "online_s": vrmod.ONLINE_S, "clients": [], "error": None}
    if not integ:
        return out
    try:
        cl = corr_llm._vr_clients(force=True)
    except Exception as e:  # noqa: BLE001
        cl, out["error"] = [], str(e)[:200]
    if not cl and not out["error"]:
        out["error"] = "no clients: the host broker could not reach the Velociraptor server, or no client is enrolled"
    with corr_llm._db() as c:
        rows = c.execute("SELECT ts, host, rows, seconds, cached, error FROM vr_lookups WHERE ts > ? ORDER BY ts",
                         (now - 86400,)).fetchall()
    per = {}
    for ts, host, nrows, secs, cached, err in rows:
        x = per.setdefault(str(host or "").lower(), {"n": 0, "errors": 0, "rows": 0, "secs": [], "last": None})
        x["n"] += 1
        x["errors"] += bool(err)
        x["rows"] += nrows or 0
        if not cached and not err and secs is not None:
            x["secs"].append(secs)
        x["last"] = {"ts": ts, "ok": not err, "error": (err or "")[:200]}
    for h in cl:
        x = per.get(h["hostname"].lower()) or {"n": 0, "errors": 0, "rows": 0, "secs": [], "last": None}
        run = h.get("online") is True
        last = x["last"]
        out["clients"].append({"host": h["hostname"], "os": h["os"], "client_id": h["client_id"], "addresses": h["ips"][:4],
                               "last_seen": h.get("last_seen"), "running": run,
                               "status": "offline" if not run else ("failing" if last and not last["ok"] else "working"),
                               "lookups": x["n"], "errors": x["errors"], "rows": x["rows"], "avg_seconds": _avg(x["secs"]), "last": last})
    out["clients"].sort(key=lambda r: ({"failing": 0, "offline": 1, "working": 2}[r["status"]], r["host"]))
    return out
