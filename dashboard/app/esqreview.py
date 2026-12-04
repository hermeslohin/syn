"""Elasticsearch planning review (admin page /esqreview): 50 events from Syn's history with the searches the teacher models
planned for them (each already run on Elasticsearch), Hermes's notes, and the admin's verdicts.

The admin marks each planned search good / bad and adds searches of his own (run live through the host broker, same path
as the event reviewer). His marks and searches - never Hermes's notes - become training data for syn-esquery-flash.
Storage: state/esq_review.db (SQLite, 0600). Items are loaded by ~/syn-distill/esq/review_import.py."""
import json
import os
import sqlite3
import threading
import time

STATE = os.environ.get("STATE_DIR", "/state")
DB = os.path.join(STATE, "esq_review.db")
_lock = threading.Lock()
MAX_MINE = 10
MAX_NOTE = 4000


def _db():
    new = not os.path.exists(DB)
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, ord INTEGER, anchor REAL, label TEXT, prompt TEXT,
                 plans TEXT, hermes TEXT, marks TEXT DEFAULT '{}', mine TEXT DEFAULT '[]', note TEXT DEFAULT '', by TEXT, at REAL)""")
    cols = {r[1] for r in c.execute("PRAGMA table_info(items)")}
    if "hsug" not in cols:  # Hermes's suggested MISSING searches (validated + run; the admin 👍s the ones to keep; Claude-written: never training data)
        c.execute("ALTER TABLE items ADD COLUMN hsug TEXT DEFAULT '[]'")
    if "suggest" not in cols:  # Hermes's suggested 👍 / 👎 per search (shown pre-selected; NOT the admin's marks, never training data)
        c.execute("ALTER TABLE items ADD COLUMN suggest TEXT DEFAULT '{}'")
    if new:
        os.chmod(DB, 0o600)
    return c


def _row(r, full=False):
    i, o, a, lab, prompt, plans, hermes, marks, mine, note, by, at, suggest, hsug = r
    out = {"id": i, "ord": o, "anchor": a, "label": lab, "plans": json.loads(plans or "[]"), "hermes": hermes or "",
           "marks": json.loads(marks or "{}"), "mine": json.loads(mine or "[]"), "note": note or "", "by": by, "at": at, "suggest": json.loads(suggest or "{}"), "hsug": json.loads(hsug or "[]")}
    if full:
        out["prompt"] = prompt or ""
    return out


COLS = "id, ord, anchor, label, prompt, plans, hermes, marks, mine, note, by, at, suggest, hsug"


def items():
    with _lock, _db() as c:
        rows = [_row(r) for r in c.execute(f"SELECT {COLS} FROM items ORDER BY ord")]
    done = sum(1 for r in rows if r["at"])
    return {"items": rows, "done": done, "total": len(rows)}


def item(iid):
    with _lock, _db() as c:
        r = c.execute(f"SELECT {COLS} FROM items WHERE id=?", (str(iid),)).fetchone()
    return _row(r, full=True) if r else None


def _clean_query(q):
    if not isinstance(q, dict) or not str(q.get("why") or "").strip() or q.get("source") not in ("zeek", "suricata", "detections", "endpoint", "auth"):
        raise ValueError("a search needs a source and a reason (why)")
    s = json.dumps(q)
    if len(s) > 4000:
        raise ValueError("search too large")
    return json.loads(s)


def save(iid, marks, mine, note, user):
    """Store the admin's verdicts on one item. marks: {"<plan>:<n>": "up"|"down"}; mine: [{query, total?, error?}]."""
    cur = item(iid)
    if not cur:
        raise KeyError("no such item")
    keys = {f"{p['source']}:{n}" for p in cur["plans"] for n in range(len(p["queries"]))} | {f"hermes:{n}" for n in range(len(cur["hsug"]))}
    if not isinstance(marks, dict) or any(k not in keys or v not in ("up", "down") for k, v in marks.items()):
        raise ValueError("bad marks")
    if not isinstance(mine, list) or len(mine) > MAX_MINE:
        raise ValueError(f"at most {MAX_MINE} searches of your own")
    clean = []
    for m in mine:
        if not isinstance(m, dict):
            raise ValueError("bad search")
        clean.append({"query": _clean_query(m.get("query")), "writer": str(m.get("writer") or "")[:80] or None, "hn": m.get("hn") if isinstance(m.get("hn"), int) else None, "reason_by": str(m.get("reason_by") or "")[:80] or None, "total": m.get("total") if isinstance(m.get("total"), int) else None,
                      "error": str(m.get("error") or "")[:300] or None})
    with _lock, _db() as c:
        c.execute("UPDATE items SET marks=?, mine=?, note=?, by=?, at=? WHERE id=?",
                  (json.dumps(marks), json.dumps(clean), str(note or "")[:MAX_NOTE], user, time.time(), str(iid)))
    return item(iid)


def run(iid, q):
    """Run one of the admin's searches at the event's time (host broker, read-only, same limits as the event reviewer)."""
    import corr_llm
    cur = item(iid)
    if not cur:
        raise KeyError("no such item")
    q = corr_llm._fix_query(_clean_query(q))
    res = corr_llm.broker("/esquery", {"query": q, "anchor": cur["anchor"]}, timeout=60)
    return {k: res.get(k) for k in ("total", "stats", "top", "histogram", "docs", "query") if k in res}


def translate(iid, text, user="admin"):
    """Admin describes in plain English what to look for -> one search (a local model writes it; the admin can edit / run it).
    Uses the Elasticsearch planner if one is set, else the event reviewer's model. Returns {query, model}."""
    import corr_llm
    cur = item(iid)
    if not cur:
        raise KeyError("no such item")
    text = str(text or "").strip()[:1000]
    if len(text) < 5:
        raise ValueError("describe what to look for")
    sysm = (corr_llm.PLAN_HEAD.split("STEP 1 of 2")[0] + "An analyst describes in plain English what to look for. Turn it into EXACTLY ONE search "
            "(a single query object) that answers it, using the search format below; use the event's hosts, IPs, names and time from the event text. "
            "Put a plain-English reason in \"why\". Answer {\"queries\": [one query], \"web\": []}.\n"
            + corr_llm.ES_SYSTEM.format(left=1, sources=corr_llm.ES_SOURCES))
    usr = (cur["prompt"][:3500] + "\n\nANALYST REQUEST: " + text + "\n\nAnswer ONLY {\"queries\": [one search], \"web\": []}.")
    w = corr_llm.config()["es_writer"]
    if w["provider"] == "claude-app":  # the Claude app on the host, through the broker (no API key in Syn)
        res = corr_llm.broker("/claude-search", {"system": sysm, "prompt": usr}, timeout=170)
        qs = [q for q in (corr_llm._plan_json(res.get("text") or "").get("queries") or []) if isinstance(q, dict)]
        if not qs:
            raise ValueError("Claude could not turn that into a search - try rephrasing")
        return {"query": corr_llm._fix_query(qs[0]), "model": "Claude (app)"}
    target = {"provider": w["provider"], "model": w["model"]} if w["provider"] and w["model"] else (corr_llm.es_planner_target() or corr_llm.config()["correlation"])
    txt, _u, _s = corr_llm._complete(target, sysm, usr, 700, "esq-translate", f"Syn ({user})", queries=True,
                                     schemas=(corr_llm.SCHEMA, corr_llm.PSCHEMA), fmts=(corr_llm.FMT, corr_llm.PFMT))
    qs = [q for q in (corr_llm._plan_json(txt).get("queries") or []) if isinstance(q, dict)]
    if not qs:
        raise ValueError("the model could not turn that into a search - try rephrasing")
    return {"query": corr_llm._fix_query(qs[0]), "model": target["model"]}


def justify(iid, query):
    """A local model (Elasticsearch planner, else the event reviewer's model) writes the plain-English reason for a search the admin
    kept, from the event and the search itself. Returns {why, model}."""
    import corr_llm
    cur = item(iid)
    if not cur:
        raise KeyError("no such item")
    q = {k: v for k, v in _clean_query(query).items() if k != "why"} | {"why": "(to be written)"}
    target = corr_llm.es_planner_target() or corr_llm.config()["correlation"]
    sysm = ("You are a senior SOC analyst. Given a security event and one Elasticsearch search that was run for it, write the reason "
            "for the search for a defender: 1-2 plain-English sentences saying what hypothesis it tests and what a result would show. "
            "Describe what the search actually does (fields, filters, grouping, time). Answer ONLY {\"why\": \"...\"}.")
    usr = cur["prompt"][:3000] + "\n\nSEARCH (source " + str(q.get("source")) + "): " + json.dumps({k: v for k, v in q.items() if k != "why"})[:1500]
    schema = {"type": "object", "properties": {"why": {"type": "string"}}, "required": ["why"]}
    txt, _u, _s = corr_llm._complete(target, sysm, usr, 300, "esq-justify", "Syn (planning review)", queries=True,
                                     schemas=(schema, schema), fmts=('Return ONLY {"why": "..."} - no prose, no code fences.',) * 2)
    why = str((corr_llm._plan_json(txt) or {}).get("why") or "").strip()[:400]
    if len(why.split()) < 6:
        raise ValueError("the model did not write a reason")
    return {"why": why, "model": target["model"]}


def accept_all(user):
    """The admin accepts every suggested thumb at once (the page's top button): for each search that has a suggestion and no verdict of the
    admin's own yet, the suggestion becomes his verdict. Searches he already marked are never changed. -> {events, searches}"""
    ev = n = 0
    with _lock, _db() as c:
        for iid, plans, marks, sug, hsug in c.execute("SELECT id, plans, marks, suggest, hsug FROM items WHERE suggest != '{}'").fetchall():
            keys = {f"{p['source']}:{i}" for p in json.loads(plans) for i in range(len(p["queries"]))}
            cur, s = json.loads(marks or "{}"), json.loads(sug or "{}")
            add = {k: v for k, v in s.items() if k in keys and v in ("up", "down") and k not in cur}
            if add:
                c.execute("UPDATE items SET marks=?, by=?, at=? WHERE id=?", (json.dumps({**cur, **add}), user, time.time(), iid))
                ev += 1; n += len(add)
    return {"events": ev, "searches": n}
