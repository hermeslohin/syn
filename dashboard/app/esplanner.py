"""Monitoring of the Elasticsearch planner (the small model that writes the event reviewer's look-ups-first searches, e.g.
syn-esquery-12b): searches per hour, its tokens, how fast it plans, how often its searches find something, how often it
fails (the reviewer then plans instead) and how often its search results were used in the verdict.

Storage: table es_planner_runs in corr_llm.db, one row per planning call (corr_llm._ask_full records it, then marks what
the verdict did with the results). Searches come from es_queries (a planner-written search has a writer that is neither
"syn" nor the reviewer model, so the history from before this table is counted too); tokens from ai_usage (per hour).

"Used in the verdict" is a heuristic, decided when the verdict is written:
  quoted   - the verdict (reason / artifacts) contains a value that appears in the planner's search results and NOT in
             the prompt the reviewer got (an IP, domain, path, hash, top value or a count of 10+), so it can only have
             come from those results;
  mentions - the verdict talks about searches / log results ("the searches found", "zeek ssl logs show", "returned no
             results") without quoting a new value - this also covers searches that found nothing.
"""
import json
import os
import re
import sqlite3
import sys
import threading
import time

DB = os.path.join(os.environ.get("STATE_DIR", "/state"), "corr_llm.db")
KEEP_DAYS = 90
_lock = threading.Lock()
_schema_done = [False]

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOM = re.compile(r"\b(?:[a-z0-9_-]+\.)+[a-z]{2,24}\b")
_PATH = re.compile(r"(?:/[\w.@+-]+){2,}")
_HEX = re.compile(r"\b[0-9a-f]{32,64}\b")
_VAL = re.compile(r'"(?:value|key|key_as_string)"\s*:\s*"([^"]{3,120})"')
_CNT = re.compile(r'"(?:total|count|doc_count|value)"\s*:\s*(\d{2,})\b')
_MENTION = re.compile(
    r"\b(?:search(?:es|ed)?|quer(?:y|ies)|look-?ups?|elasticsearch|returned (?:no|zero|\d)|no (?:matching )?(?:results|records|events|hits) (?:were )?found|"
    r"(?:zeek|suricata|endpoint|auth|dns|conn|ssl|http|ssh|firewall|network|fleet|elastic agent)(?:\s+\w+)? (?:logs?|records?|data|alerts?) "
    r"(?:show|showed|shows|confirm|confirms|confirmed|indicate|indicates|reveal|reveals|contain|found|list)|logs? (?:show|confirm|indicate|reveal))", re.I)
_SKIP_VAL = {"true", "false", "null", "none", "tcp", "udp", "icmp", "unknown", "other"}


def _db():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("PRAGMA temp_store=MEMORY")
    if not _schema_done[0]:
        c.execute("""CREATE TABLE IF NOT EXISTS es_planner_runs (id INTEGER PRIMARY KEY, ts REAL, anchor TEXT, provider TEXT, model TEXT,
                     ok INTEGER, planned INTEGER, prompt INTEGER, completion INTEGER, seconds REAL, error TEXT,
                     decided INTEGER DEFAULT 0, searches INTEGER, hits INTEGER, failed INTEGER, quoted INTEGER, mentions INTEGER, label TEXT)""")
        c.execute("CREATE INDEX IF NOT EXISTS es_planner_runs_ts ON es_planner_runs(ts)")
        c.commit()
        import aiusage  # its token table is read by view()
        aiusage._db().close()
        _schema_done[0] = True
    return c


def record_plan(anchor, provider, model, ok, planned=0, usage=None, seconds=None, error=None):
    """One planning call -> row id (None on failure; never raises)."""
    try:
        u = usage or {}
        with _lock, _db() as c:
            cur = c.execute("INSERT INTO es_planner_runs (ts, anchor, provider, model, ok, planned, prompt, completion, seconds, error) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (time.time(), str(anchor or "")[:300], str(provider or ""), str(model or ""), 1 if ok else 0, int(planned or 0),
                             int(u.get("prompt") or 0), int(u.get("completion") or 0), float(seconds or 0), (str(error)[:300] if error else None)))
            c.execute("DELETE FROM es_planner_runs WHERE ts < ?", (time.time() - KEEP_DAYS * 86400,))
            return cur.lastrowid
    except Exception as e:  # noqa: BLE001 - monitoring must never break a review
        print(f"esplanner: record failed: {e}", file=sys.stderr)
        return None


def _body(r):
    """<es_result ...>{json}</es_result> -> (body text, failed?)."""
    head, _, rest = str(r).partition(">")
    return rest.rsplit("</es_result>", 1)[0], ' error="' in head


def _values(body):
    v = set()
    low = body.lower()
    for rx in (_IP, _DOM, _HEX):
        v.update(m.group(0) for m in rx.finditer(low))
    v.update(m.group(0).lower() for m in _PATH.finditer(body))
    v.update(x.lower().strip() for x in _VAL.findall(body))
    v = {x for x in v if _IP.fullmatch(x) or (len(x) >= 3 and x not in _SKIP_VAL and not re.fullmatch(r"[\d.:tz+-]+", x))}
    return v, {int(n) for n in _CNT.findall(body) if int(n) >= 10}


def _verdict_text(decisions):
    ds = decisions if isinstance(decisions, list) else [decisions]
    keep = [{k: v for k, v in d.items() if k not in ("queries", "web", "id")} if isinstance(d, dict) else d for d in ds]
    return json.dumps(keep, default=str, ensure_ascii=False)


def use_check(prompt, results, decisions):
    """results: the planner's <es_result> strings. -> {searches, hits, failed, quoted, mentions}."""
    text, low_prompt = _verdict_text(decisions), str(prompt or "").lower()
    low = text.lower()
    hits = failed = 0
    vals, nums = set(), set()
    for r in results:
        body, bad = _body(r)
        if bad:
            failed += 1
            continue
        m = re.search(r'"total"\s*:\s*(\d+)', body)
        if m and int(m.group(1)) > 0:
            hits += 1
        v, n = _values(body)
        vals |= v
        nums |= n
    new = [x for x in vals if x not in low_prompt]
    quoted = any(x in low for x in new) or any(
        str(n) not in low_prompt and re.search(rf"(?<![\d.,]){n}(?![\d.,]\d)|(?<![\d.,]){n:,}(?![\d.,]\d)", text) for n in nums)
    return {"searches": len(results), "hits": hits, "failed": failed, "quoted": 1 if quoted else 0,
            "mentions": 1 if (not quoted and _MENTION.search(text)) else 0}


def _label(decisions):
    ds = [d for d in (decisions if isinstance(decisions, list) else [decisions]) if isinstance(d, dict)]
    an = [d for d in ds if d.get("id") == "anchor" and d.get("label")]  # the event's own label (candidates may only say "link")
    if an:
        return str(an[0]["label"]).lower()[:60]
    labs = sorted({str(d["label"]).lower() for d in ds if d.get("label") and str(d["label"]).lower() != "link"})
    if labs:
        return ",".join(labs)[:60]
    if any("related" in d for d in ds):
        return "related" if any(d.get("related") for d in ds) else "not related"
    return ""


def mark_use(row_id, prompt, results, decisions):
    """The verdict is written: record what it did with the planner's search results (never raises)."""
    if not row_id:
        return
    try:
        u = use_check(prompt, results, decisions)
        with _lock, _db() as c:
            c.execute("UPDATE es_planner_runs SET decided=1, searches=?, hits=?, failed=?, quoted=?, mentions=?, label=? WHERE id=?",
                      (u["searches"], u["hits"], u["failed"], u["quoted"], u["mentions"], _label(decisions), row_id))
    except Exception as e:  # noqa: BLE001
        print(f"esplanner: mark_use failed: {e}", file=sys.stderr)


def _planner_models(c):
    """Models that ever planned: the configured planner, the run table, and es_queries writers that are neither Syn nor the reviewer."""
    ms = {m for m, in c.execute("SELECT DISTINCT model FROM es_planner_runs") if m}
    ms |= {w for w, in c.execute("SELECT DISTINCT writer FROM es_queries WHERE writer IS NOT NULL AND writer NOT IN ('', 'syn') AND writer != COALESCE(model,'')") if w}
    return ms


def view(days=1, tz=0, current=None):
    """Hourly (days <= 2) or daily buckets for the monitoring card plus last-hour / 24 h KPIs.
    tz: minutes east of UTC (bucket in the browser's zone); current: {provider, model} of the configured planner or None."""
    days = max(1, min(int(days or 1), 90))
    now = time.time()
    hourly = days <= 2
    step = 3600 if hourly else 86400
    off = int(tz or 0) * 60
    end = (int(now + off) // step + 1) * step - off
    start = end - (days * 86400 if not hourly else days * 24 * 3600)
    keys = list(range(int(start), int(end), step))
    B = {k: {"t": "", "queries": 0, "hits": 0, "empty": 0, "errors": 0, "prompt": 0, "completion": 0, "calls": 0,
             "plans": 0, "plan_fail": 0, "decided": 0, "searched": 0, "quoted": 0, "mentions": 0, "std": 0, "reviewer": 0} for k in keys}

    def bk(ts):
        k = int((ts + off) // step * step - off)
        return B.get(k)

    with _db() as c:
        models = _planner_models(c)
        if current and current.get("model"):
            models.add(current["model"])
        ml = sorted(models)
        for ts, wr, m, tot, err in c.execute("SELECT ts, COALESCE(writer,''), COALESCE(model,''), total, error FROM es_queries "
                                             "WHERE COALESCE(source,'reviewer')='reviewer' AND ts >= ?", (start,)):
            b = bk(ts)
            if b is None:
                continue
            if wr in models:
                b["queries"] += 1
                b["errors" if err else "hits" if (tot or 0) > 0 else "empty"] += 1
            elif wr == "syn":
                b["std"] += 1
            else:
                b["reviewer"] += 1
        for h, p, cpl, n in c.execute(f"SELECT hour, SUM(prompt), SUM(completion), SUM(calls) FROM ai_usage WHERE hour >= ? AND model IN (SELECT value FROM json_each(?)) GROUP BY hour",
                                      (start - 3600, json.dumps(ml))):
            b = bk(h + 1)
            if b is not None:
                b["prompt"] += p or 0
                b["completion"] += cpl or 0
                b["calls"] += n or 0
        for ts, ok, dec, srch, q, mn in c.execute("SELECT ts, ok, decided, decided=1 AND searches > 0, quoted, mentions FROM es_planner_runs WHERE ts >= ?", (start,)):
            b = bk(ts)
            if b is None:
                continue
            b["plans"] += 1
            b["plan_fail"] += 0 if ok else 1
            b["decided"] += dec or 0
            b["searched"] += srch or 0
            b["quoted"] += q or 0
            b["mentions"] += mn or 0
        kp = {}
        for name, since in (("hour", now - 3600), ("day", now - 86400)):
            qn, qh, qe, qerr, qs = c.execute(f"SELECT COUNT(*), SUM(COALESCE(total,0) > 0 AND error IS NULL), SUM(COALESCE(total,0) = 0 AND error IS NULL), "
                                             f"SUM(error IS NOT NULL), AVG(seconds) FROM es_queries WHERE ts > ? AND COALESCE(source,'reviewer')='reviewer' AND writer IN (SELECT value FROM json_each(?))",
                                             (since, json.dumps(ml))).fetchone()
            tp, tc, tn = c.execute(f"SELECT SUM(prompt), SUM(completion), SUM(calls) FROM ai_usage WHERE hour >= ? AND model IN (SELECT value FROM json_each(?))",
                                   (int(since // 3600 * 3600), json.dumps(ml))).fetchone()
            pn, pfail, psec, pq, dec, quo, men, srch = c.execute(
                "SELECT COUNT(*), SUM(ok=0), AVG(CASE WHEN ok=1 THEN seconds END), AVG(CASE WHEN ok=1 THEN planned END), SUM(decided), SUM(quoted), SUM(mentions), "
                "SUM(decided=1 AND searches > 0) FROM es_planner_runs WHERE ts > ?", (since,)).fetchone()
            kp[name] = {"queries": qn or 0, "hits": qh or 0, "empty": qe or 0, "errors": qerr or 0,
                        "hit_pct": round(100 * (qh or 0) / qn, 1) if qn else None, "es_seconds": round(qs, 2) if qs is not None else None,
                        "prompt": tp or 0, "completion": tc or 0, "calls": tn or 0,
                        "plans": pn or 0, "plan_fail": pfail or 0, "plan_seconds": round(psec, 1) if psec is not None else None,
                        "per_plan": round(pq, 1) if pq is not None else None,
                        "decided": dec or 0, "with_searches": srch or 0, "quoted": quo or 0, "mentions": men or 0,
                        "used_pct": round(100 * ((quo or 0) + (men or 0)) / srch, 1) if srch else None,
                        "quoted_pct": round(100 * (quo or 0) / srch, 1) if srch else None}
        labels = {}
        for lab, n, q, mn in c.execute("SELECT COALESCE(label,''), COUNT(*), SUM(quoted), SUM(mentions) FROM es_planner_runs WHERE decided=1 AND searches > 0 AND ts > ? GROUP BY 1",
                                       (now - 86400,)):
            labels[lab or "unknown"] = {"reviews": n, "used": (q or 0) + (mn or 0)}
        sources = [{"source": s or "?", "n": n} for s, n in c.execute(
            f"SELECT json_extract(query,'$.source'), COUNT(*) FROM es_queries WHERE ts > ? AND writer IN (SELECT value FROM json_each(?)) GROUP BY 1 ORDER BY 2 DESC LIMIT 8", (now - 86400, json.dumps(ml)))]
        errs = [{"ts": ts, "error": e} for ts, e in c.execute("SELECT ts, error FROM es_planner_runs WHERE ok=0 ORDER BY ts DESC LIMIT 5")]
        since = c.execute("SELECT MIN(ts) FROM es_planner_runs").fetchone()[0]
    out = []
    for k in keys:
        b = B[k]
        lt = time.gmtime(k + off)
        b["t"] = time.strftime("%Y-%m-%d %H:00" if hourly else "%Y-%m-%d", lt)
        out.append(b)
    return {"hourly": hourly, "days": days, "buckets": out, "kpi": kp, "models": ml, "current": current or None, "labels": labels,
            "sources": sources, "plan_errors": errs, "use_since": since}
