"""Weekly grading of the Elasticsearch planner (admin page /esqgrade).

Each ISO week Syn picks about 20 real events the planner wrote searches for (the riskiest first: suspicious verdicts,
plans whose searches all came back empty, new devices; the rest at random) and shows, per event, the event, the
planned searches with what they found, and the event reviewer's verdict. The admin answers three questions:
  place  - did it look in the right place?            up / down
  missed - what did it miss?                           free text (optional)
  same   - would you make the same call with these results?   yes / no / unsure
Events from the with/without replay (syn-esquery testing, part 2) whose verdict changed when the searches were on are
added as kind "replay" with both verdicts; the admin picks which one is right (better: with / without / neither).

Storage: state/esq_grade.db (SQLite, 0600). Reads corr_llm.db (es_queries, event_class) and netmon.db (events)
read-only. The weekly KPIs (right-search %, same-call %) are shown on the page, on the AI review page and in the
syn-esquery testing report.
"""
import datetime
import hashlib
import json
import os
import sqlite3
import threading
import time

STATE = os.environ.get("STATE_DIR", "/state")
DB = os.path.join(STATE, "esq_grade.db")
CORR = os.path.join(STATE, "corr_llm.db")
NETMON = os.environ.get("NETMON_DB") or os.path.join(STATE, "netmon.db")
_lock = threading.Lock()
WEEKLY = 20
MAX_MISSED = 600
PLACE = ("up", "down")
SAME = ("yes", "no", "unsure")
BETTER = ("with", "without", "neither")


def week_of(ts=None):
    d = datetime.datetime.fromtimestamp(time.time() if ts is None else ts, datetime.timezone.utc).isocalendar()
    return f"{d[0]}-W{d[1]:02d}"


def _db():
    new = not os.path.exists(DB)
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, week TEXT, ord INTEGER, kind TEXT, eid TEXT, why TEXT,
                 data TEXT, place TEXT, missed TEXT DEFAULT '', same TEXT, better TEXT, by TEXT, at REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS items_week ON items(week, ord)")
    if new:
        os.chmod(DB, 0o600)
    return c


def _ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)


def _event(eid):
    try:
        with _ro(NETMON) as c:
            r = c.execute("SELECT type, label, sev, t0 FROM events WHERE eid=?", (eid,)).fetchone()
    except sqlite3.Error:
        r = None
    return {"type": r[0], "label": r[1], "sev": r[2], "t0": r[3]} if r else {"type": eid.split("|")[0], "label": eid, "sev": "", "t0": None}


def _searches(c, eid, since, planner):
    out = []
    for q, total, err, writer, ts in c.execute(
            "SELECT query, total, error, writer, ts FROM es_queries WHERE anchor=? AND ts>? ORDER BY id", (eid, since)):
        try:
            qd = json.loads(q or "{}")
        except ValueError:
            qd = {}
        why = str(qd.pop("why", ""))[:400]
        for k in ("es_index", "size"):
            qd.pop(k, None)
        out.append({"why": why, "query": qd, "total": total, "error": (err or "")[:200], "writer": writer or "",
                    "planner": (writer or "") in planner, "ts": ts})
    return out


def planner_models():
    """Model names that count as the planner (the configured one, plus syn-esquery-* for history)."""
    names = {"syn-esquery-12b", "syn-esquery-flash"}
    try:
        with _ro(CORR) as c:
            names |= {w for (w,) in c.execute("SELECT DISTINCT model FROM es_planner_runs") if w}
    except sqlite3.Error:
        pass
    return names


def make_week(week=None, now=None):
    """Pick this week's events (idempotent: an existing week is left alone)."""
    week = week or week_of(now)
    with _lock, _db() as g:
        if g.execute("SELECT 1 FROM items WHERE week=? AND kind='live' LIMIT 1", (week,)).fetchone():
            return 0
    now = time.time() if now is None else now
    since = now - 7 * 86400
    planner = planner_models()
    with _ro(CORR) as c:
        eids = [a for (a,) in c.execute(
            "SELECT anchor FROM es_queries WHERE ts>? AND writer IN (SELECT value FROM json_each(?)) GROUP BY anchor",
            (since, json.dumps(sorted(planner))))]
        cls = {e: (lab, conf, reason, model) for e, lab, conf, reason, model in c.execute(
            "SELECT eid, label, confidence, reason, model FROM event_class WHERE eid IN (SELECT value FROM json_each(?))", (json.dumps(eids),))}
        info = {}
        for e in eids:
            s = _searches(c, e, since, planner)
            info[e] = s
    with _db() as g:
        graded = {e for (e,) in g.execute("SELECT eid FROM items WHERE kind='live'")}
    pool = [e for e in eids if e in cls and e not in graded and info[e]]
    pool.sort(key=lambda e: hashlib.sha256(f"{week}|{e}".encode()).hexdigest())  # a stable weekly order: same pick on every run of the week
    pick, why = [], {}

    def take(pred, n, label):
        for e in pool:
            if len([p for p in pick if why[p] == label]) >= n or len(pick) >= WEEKLY:
                break
            if e not in why and pred(e):
                pick.append(e)
                why[e] = label
    take(lambda e: cls[e][0] == "suspicious", 8, "suspicious verdict")
    take(lambda e: all(not (s["total"] or 0) for s in info[e] if s["planner"]), 5, "searches found nothing")
    take(lambda e: e.split("|")[1:2] in (["new-device"], ["new-device-unknown"]) or "new device" in _event(e)["label"].lower(), 3, "new device")
    take(lambda e: True, WEEKLY, "random")
    with _lock, _db() as g:
        for n, e in enumerate(pick, 1):
            lab, conf, reason, model = cls[e]
            data = {"event": _event(e), "searches": info[e][:16],
                    "verdict": {"label": lab, "confidence": conf, "reason": (reason or "")[:4000], "model": model}}
            g.execute("INSERT OR IGNORE INTO items (id, week, ord, kind, eid, why, data) VALUES (?,?,?,?,?,?,?)",
                      (f"{week}|{e}", week, n, "live", e, why[e], json.dumps(data)))
    return len(pick)


def add_replay(recs, week=None):
    """Replay events whose verdict changed with the searches on: [{eid, event, with: {...}, without: {...}, truth}]."""
    week = week or week_of()
    with _lock, _db() as g:
        base = g.execute("SELECT COALESCE(MAX(ord),0) FROM items WHERE week=?", (week,)).fetchone()[0]
        n = 0
        for r in recs:
            iid = f"replay|{r['eid']}"
            if g.execute("SELECT 1 FROM items WHERE id=?", (iid,)).fetchone():
                continue
            n += 1
            g.execute("INSERT INTO items (id, week, ord, kind, eid, why, data) VALUES (?,?,?,?,?,?,?)",
                      (iid, week, base + n, "replay", r["eid"], "verdict changed with searches on", json.dumps(r)))
    return n


def _row(r):
    iid, week, o, kind, eid, why, data, place, missed, same, better, by, at = r
    return {"id": iid, "week": week, "ord": o, "kind": kind, "eid": eid, "why": why, "data": json.loads(data or "{}"),
            "place": place, "missed": missed or "", "same": same, "better": better, "by": by, "at": at}




def view(week=None):
    week = week or week_of()
    try:
        make_week(week)
    except sqlite3.Error as e:  # no planner data yet: the page still shows the history
        print(f"esqgrade: {e}")
    with _lock, _db() as g:
        items = [_row(r) for r in g.execute("SELECT id, week, ord, kind, eid, why, data, place, missed, same, better, by, at FROM items WHERE week=? ORDER BY kind DESC, ord", (week,))]
        open_replay = [_row(r) for r in g.execute("SELECT id, week, ord, kind, eid, why, data, place, missed, same, better, by, at FROM items WHERE kind='replay' AND at IS NULL AND week<>? ORDER BY ord", (week,))]
    return {"week": week, "items": items + open_replay, "weeks": stats()}


def save(iid, place=None, missed=None, same=None, better=None, user=""):
    if place not in (None, "", *PLACE) or same not in (None, "", *SAME) or better not in (None, "", *BETTER):
        raise ValueError("bad answer")
    missed = str(missed or "")[:MAX_MISSED]
    with _lock, _db() as g:
        if not g.execute("SELECT 1 FROM items WHERE id=?", (iid,)).fetchone():
            raise KeyError("no such item")
        g.execute("UPDATE items SET place=?, missed=?, same=?, better=?, by=?, at=? WHERE id=?",
                  (place or None, missed, same or None, better or None, user, time.time(), iid))
        return _row(g.execute("SELECT id, week, ord, kind, eid, why, data, place, missed, same, better, by, at FROM items WHERE id=?", (iid,)).fetchone())


def stats():
    """Per week: graded, right-search % (place up / graded), same-call % (yes / yes+no), replay: with / without / neither."""
    out = {}
    with _db() as g:
        for week, kind, place, same, better in g.execute("SELECT week, kind, place, same, better FROM items"):
            w = out.setdefault(week, {"week": week, "items": 0, "graded": 0, "up": 0, "down": 0, "yes": 0, "no": 0, "unsure": 0,
                                      "replay": 0, "with": 0, "without": 0, "neither": 0})
            w["items"] += 1
            if kind == "replay":
                w["replay"] += 1
                if better:
                    w[better] += 1
                continue
            if place or same:
                w["graded"] += 1
            if place:
                w[place] += 1
            if same:
                w[same] += 1
    for w in out.values():
        w["right_search_pct"] = round(100 * w["up"] / (w["up"] + w["down"]), 1) if w["up"] + w["down"] else None
        w["same_call_pct"] = round(100 * w["yes"] / (w["yes"] + w["no"]), 1) if w["yes"] + w["no"] else None
    return sorted(out.values(), key=lambda w: w["week"])


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] == ["week"]:
        print(make_week())
    elif sys.argv[1:2] == ["stats"]:
        print(json.dumps(stats(), indent=1))
