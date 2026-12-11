#!/usr/bin/env python3
"""Pipeline profile report: reads corr_llm.db prof_traces / prof_spans (evprof.py) and writes a dark-mode HTML page.
Usage: evprof_report.py <corr_llm.db> <out.html> [run]   (read-only on the database)"""
import html
import json
import sqlite3
import sys
import time

db, out = sys.argv[1], sys.argv[2]
run = sys.argv[3] if len(sys.argv) > 3 else None
CMP = sys.argv[4].rsplit(":", 1) if len(sys.argv) > 4 else None  # optional "<db>:<run>" to compare step by step
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
run = run or (c.execute("SELECT v FROM prof_cfg WHERE k='run'").fetchone() or [""])[0]
left = int((c.execute("SELECT v FROM prof_cfg WHERE k='remaining'").fetchone() or [0])[0])
T = [dict(r) for r in c.execute("SELECT * FROM prof_traces WHERE run=? ORDER BY id", (run,))]
S = {}
for r in c.execute("SELECT * FROM prof_spans WHERE trace IN (SELECT id FROM prof_traces WHERE run=?) ORDER BY t0, id", (run,)):
    S.setdefault(r["trace"], []).append(dict(r))
e = html.escape


def ts(t):
    return time.strftime("%H:%M:%S", time.gmtime(t)) if t else "-"


def dur(s):
    if s is None:
        return "-"
    return f"{s:.1f}s" if s < 120 else f"{s / 60:.1f}m"


def tps(sp):
    return (sp["completion"] or 0) / sp["secs"] if sp.get("secs") and sp.get("completion") else None


COL = {"Velociraptor": "#c9a24c", "Elasticsearch": "#5aa7d4", "event reviewer": "#b07cf0", "web": "#5fc08a", "decision model": "#e07a5f",
       "member": "#888", "broker": "#999"}


def color(step):
    for k, v in COL.items():
        if step.startswith(k) or k in step:
            return v
    return "#aaa"


# totals
allsp = [s for t in T for s in S.get(t["id"], [])]
llm = [s for s in allsp if s.get("model") and s["purpose"] not in ("clef",)]
by = {}
for s in llm:
    k = (s["step"], s["model"])
    a = by.setdefault(k, {"n": 0, "secs": 0, "p": 0, "c": 0})
    a["n"] += 1
    a["secs"] += s["secs"] or 0
    a["p"] += s["prompt"] or 0
    a["c"] += s["completion"] or 0
brk = {}
for s in allsp:
    if s["provider"] in ("host broker", "web"):
        a = brk.setdefault(s["step"], {"n": 0, "secs": 0})
        a["n"] += 1
        a["secs"] += s["secs"] or 0
done = [t for t in T if t["status"] != "running"]
wall = [t["t1"] - t["t0"] for t in done if t["t1"]]

h = [f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Syn pipeline profile {e(run)}</title><style>
:root{{color-scheme:dark}}body{{background:#111214;color:#e6e6e6;font:14px/1.45 -apple-system,system-ui,sans-serif;margin:0;padding:16px;max-width:1200px}}
h1{{font-size:20px;margin:0 0 4px;color:#e3c77d}}h2{{font-size:16px;margin:22px 0 8px;color:#e3c77d}}.muted{{color:#9a9a9a}}
.kpis{{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}}.kpi{{background:#1b1c20;border:1px solid #2b2c31;border-radius:10px;padding:8px 12px;min-width:120px}}
.kpi b{{display:block;font-size:18px;color:#f3dc8f}}table{{border-collapse:collapse;width:100%;font-size:13px}}th,td{{padding:5px 7px;border-bottom:1px solid #26272b;text-align:left;vertical-align:top}}
th{{color:#bbb;font-weight:600}}td.n{{text-align:right;font-variant-numeric:tabular-nums}}details.ev{{background:#18191c;border:1px solid #2b2c31;border-radius:10px;margin:10px 0;padding:8px 12px}}
summary{{cursor:pointer}}.lab{{padding:1px 8px;border-radius:9px;font-size:12px;font-weight:600}}.suspicious{{background:#5a1e1e;color:#ffb3b3}}.benign{{background:#1e4a2c;color:#a8f0c0}}
.expected{{background:#1e3a5a;color:#a8d4ff}}.none{{background:#333;color:#ccc}}.bar{{position:relative;height:14px;background:#222;border-radius:3px;margin:6px 0 10px}}
.bar span{{position:absolute;top:0;height:14px;border-radius:2px;opacity:.9}}.dec{{white-space:pre-wrap;color:#d8d0b8;font-size:12.5px}}.err{{color:#ff8a8a}}
.step{{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px}}code{{color:#cfcfcf}}</style></head><body>
<h1>Syn AI pipeline profile</h1><div class="muted">run {e(run)} · {len(done)} of {len(T) + left} events finished{f" · {len(T) - len(done)} running" if len(T) > len(done) else ""}{f" · waiting for {left} more" if left else ""} · updated {time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}</div>"""]
tp = sum(s["prompt"] or 0 for s in llm)
tc = sum(s["completion"] or 0 for s in llm)
tsec = sum(s["secs"] or 0 for s in llm)
h.append('<div class="kpis">' + "".join(f'<div class="kpi"><b>{v}</b>{k}</div>' for k, v in [
    ("events profiled", len(done)), ("avg time / event", dur(sum(wall) / len(wall)) if wall else "-"), ("max time / event", dur(max(wall)) if wall else "-"),
    ("model calls", len(llm)), ("tokens in", f"{tp:,}"), ("tokens out", f"{tc:,}"), ("avg tokens in / event", f"{tp // max(1, len(done)):,}"),
    ("output tok/s (overall)", f"{tc / tsec:.1f}" if tsec else "-"), ("time in models", f"{100 * tsec / max(1, sum(wall)):.0f}%" if wall else "-")]) + "</div>")

# group reviews: how each member was run (light = one reviewer call on the main review's evidence, full = whole pipeline)
LIGHT = "member review: main review evidence reused"


def gstats(spans):
    mem = sum(1 for x in spans if x["step"] == "member review")
    lt = sum(1 for x in spans if x["step"] == LIGHT)
    pl = sum(1 for x in spans if x["step"].startswith("Elasticsearch planner"))
    return mem, lt, pl


G = [(t, *gstats(S.get(t["id"], []))) for t in T if (t["members"] or 1) > 1]
mem_all = sum(g[1] for g in G)
lt_all = sum(g[2] for g in G)
h.append('<div class="kpis">' + "".join(f'<div class="kpi"><b>{v}</b>{k}</div>' for k, v in [
    ("group reviews", len(G)), ("events in groups", sum(t["members"] or 1 for t, *_ in G)), ("member reviews", mem_all),
    ("light member reviews", lt_all), ("full member reviews", max(0, mem_all - lt_all)),
    ("biggest group", max((t["members"] or 1 for t, *_ in G), default=0))]) + "</div>")
if G:
    h.append("<h2>Group reviews: how members were run</h2><table><tr><th>Event</th><th class=n>Events in group</th><th class=n>Member reviews</th>"
             "<th class=n>Light</th><th class=n>Full</th><th class=n>ES planner calls</th><th class=n>Time</th></tr>")
    for t, mem, lt, pl in G:
        h.append(f'<tr><td>{e(t["label"][:110])}</td><td class=n>{t["members"]}</td><td class=n>{mem}</td><td class=n>{lt}</td><td class=n>{max(0, mem - lt)}</td>'
                 f'<td class=n>{pl}</td><td class=n>{dur((t["t1"] or time.time()) - t["t0"])}</td></tr>')
    h.append("</table><p class=muted>Light = one event reviewer call on the evidence the group's main review already gathered (no planners, "
             "no new searches or host look-ups). Full = the member's own Velociraptor / Elasticsearch look-ups, summaries and decision.</p>")

h.append("<h2>By step and model</h2><table><tr><th>Step</th><th>Model</th><th class=n>Calls</th><th class=n>Avg time</th><th class=n>Avg tokens in</th><th class=n>Avg tokens out</th><th class=n>Out tok/s</th><th class=n>Share of model time</th></tr>")
for (st, m), a in sorted(by.items(), key=lambda x: -x[1]["secs"]):
    h.append(f'<tr><td><span class=step style="background:{color(st)}"></span>{e(st)}</td><td><code>{e(m or "")}</code></td><td class=n>{a["n"]}</td><td class=n>{dur(a["secs"] / a["n"])}</td>'
             f'<td class=n>{a["p"] // a["n"]:,}</td><td class=n>{a["c"] // a["n"]:,}</td><td class=n>{(a["c"] / a["secs"]) if a["secs"] else 0:.1f}</td><td class=n>{100 * a["secs"] / max(tsec, 1e-9):.0f}%</td></tr>')
for st, a in sorted(brk.items(), key=lambda x: -x[1]["secs"]):
    h.append(f'<tr><td><span class=step style="background:{color(st)}"></span>{e(st)}</td><td class=muted>no model</td><td class=n>{a["n"]}</td><td class=n>{dur(a["secs"] / a["n"])}</td><td></td><td></td><td></td><td></td></tr>')
h.append("</table>")

if CMP:
    cc = sqlite3.connect(f"file:{CMP[0]}?mode=ro", uri=True)
    base = {}
    for st, m, n, secs, p, cp in cc.execute("SELECT step, model, COUNT(*), SUM(secs), SUM(prompt), SUM(completion) FROM prof_spans WHERE trace IN "
                                           "(SELECT id FROM prof_traces WHERE run=?) AND model IS NOT NULL AND purpose!='clef' GROUP BY 1, 2", (CMP[1],)):
        base[(st, m)] = {"n": n, "secs": secs or 0, "p": p or 0, "c": cp or 0}
    bw = [r[0] for r in cc.execute("SELECT t1 - t0 FROM prof_traces WHERE run=? AND t1 IS NOT NULL", (CMP[1],))]
    h.append(f"<h2>Compared with the earlier profile ({e(CMP[1])})</h2><table><tr><th>Step</th><th>Model then / now</th><th class=n>Calls then</th><th class=n>Calls now</th>"
             "<th class=n>Avg time then</th><th class=n>Avg time now</th><th class=n>Avg in then</th><th class=n>Avg in now</th><th class=n>tok/s then</th><th class=n>tok/s now</th></tr>")
    steps = sorted({k[0] for k in base} | {k[0] for k in by})
    for st in steps:
        a = {"n": 0, "secs": 0, "p": 0, "c": 0}; ma = set()
        for (s2, m), v in base.items():
            if s2 == st:
                ma.add(m); [a.__setitem__(k, a[k] + v[k]) for k in a]
        b = {"n": 0, "secs": 0, "p": 0, "c": 0}; mb = set()
        for (s2, m), v in by.items():
            if s2 == st:
                mb.add(m); [b.__setitem__(k, b[k] + v[k]) for k in b]
        f = lambda x, k: (x[k] / x["n"]) if x["n"] else 0
        h.append(f'<tr><td><span class=step style="background:{color(st)}"></span>{e(st)}</td><td><code>{e(", ".join(sorted(m or "" for m in ma)) or "-")} / {e(", ".join(sorted(m or "" for m in mb)) or "-")}</code></td>'
                 f'<td class=n>{a["n"]}</td><td class=n>{b["n"]}</td><td class=n>{dur(f(a, "secs")) if a["n"] else "-"}</td><td class=n>{dur(f(b, "secs")) if b["n"] else "-"}</td>'
                 f'<td class=n>{f(a, "p"):,.0f}</td><td class=n>{f(b, "p"):,.0f}</td><td class=n>{(a["c"] / a["secs"]) if a["secs"] else 0:.1f}</td><td class=n>{(b["c"] / b["secs"]) if b["secs"] else 0:.1f}</td></tr>')
    bg = [r for r in cc.execute("SELECT t.label, t.members, t.t1 - t.t0, (SELECT COUNT(*) FROM prof_spans s WHERE s.trace=t.id AND s.step='member review'), "
                                "(SELECT COUNT(*) FROM prof_spans s WHERE s.trace=t.id AND s.step LIKE 'Elasticsearch planner%') FROM prof_traces t "
                                "WHERE run=? AND members > 1 AND t1 IS NOT NULL ORDER BY members DESC", (CMP[1],))]
    bwm = sorted(bw)
    nw = sorted(wall)
    med = lambda v: v[len(v) // 2] if v else None  # noqa: E731
    h.append(f'</table><p class=muted>Earlier profile: {len(bw)} events, avg {dur(sum(bw) / len(bw)) if bw else "-"}, median {dur(med(bwm))}, max {dur(max(bw) if bw else None)} per event. '
             f'Now: {len(wall)} events, avg {dur(sum(wall) / len(wall)) if wall else "-"}, median {dur(med(nw))}, max {dur(max(wall) if wall else None)} per event.</p>')
    if bg:
        h.append(f"<h3 class=muted>Group reviews in {e(CMP[1])}</h3><table><tr><th>Event</th><th class=n>Events in group</th><th class=n>Member reviews</th><th class=n>ES planner calls</th><th class=n>Time</th></tr>")
        for lab, mm, w_, mr, pl in bg:
            h.append(f'<tr><td>{e(str(lab)[:110])}</td><td class=n>{mm}</td><td class=n>{mr}</td><td class=n>{pl}</td><td class=n>{dur(w_)}</td></tr>')
        h.append("</table>")
h.append("<h2>Events</h2>")
for t in reversed(T):
    sp = S.get(t["id"], [])
    w = (t["t1"] or time.time()) - t["t0"]
    lab = t["verdict"] or ("running" if t["status"] == "running" else "none")
    pin = sum(s["prompt"] or 0 for s in sp)
    pout = sum(s["completion"] or 0 for s in sp)
    wait = (t["t0"] - t["settled"]) if t["settled"] else None
    age = (t["t0"] - t["queued"]) if t["queued"] else None
    h.append(f'<details class=ev><summary><span class="lab {e(lab if lab in ("suspicious", "benign", "expected") else "none")}">{e(lab)}</span>'
             f'{f" {round((t["confidence"] or 0) * 100)}%" if t["confidence"] else ""} <b>{e(t["label"][:160])}</b><br><span class=muted>'
             f'{ts(t["t0"])} UTC · {dur(w)} in the pipeline · {len([s for s in sp if s.get("model") and s["purpose"] != "clef"])} model calls · {pin:,} tokens in / {pout:,} out · '
             f'{e(t["kind"] or "")}{f", {t["members"]} events in group" if (t["members"] or 1) > 1 else ""}</span></summary>')
    h.append(f'<div class=muted style="margin-top:6px">event first seen {ts(t["queued"])} UTC'
             + (f' · {dur(age)} from first seen to review start' if age and age > 0 else "")
             + (f' · waited {dur(wait)} in the queue after its group settled' if wait is not None else "") + f' · <code>{e(t["eid"][:200])}</code></div>')
    bar = []
    for s in sp:
        if s["secs"]:
            l = 100 * max(0, s["t0"] - t["t0"]) / max(w, 1e-9)
            bar.append(f'<span title="{e(s["step"])} {dur(s["secs"])}" style="left:{l:.2f}%;width:{max(0.4, 100 * s["secs"] / max(w, 1e-9)):.2f}%;background:{color(s["step"])}"></span>')
    h.append('<div class=bar>' + "".join(bar) + "</div>")
    h.append("<table><tr><th>+time</th><th>Step</th><th>Model / service</th><th class=n>Time</th><th class=n>In</th><th class=n>Out</th><th class=n>tok/s</th><th>Decision</th></tr>")
    gap_t = 0.0
    prev_end = t["t0"]
    for s in sp:
        off = s["t0"] - t["t0"]
        if s["secs"] and s["t0"] - prev_end > 1:
            g = s["t0"] - prev_end
            gap_t += g
            h.append(f'<tr class=muted><td class=n>+{dur(prev_end - t["t0"])}</td><td colspan=2>Syn code (prompt building, notes, memo, database)</td><td class=n>{dur(g)}</td><td colspan=4></td></tr>')
        r = tps(s)
        h.append(f'<tr><td class=n>+{dur(max(0, off))}</td><td><span class=step style="background:{color(s["step"])}"></span>{"&nbsp;&nbsp;" * (s["depth"] or 0)}{e(s["step"])}</td>'
                 f'<td><code>{e(s["model"] or s["provider"] or "")}</code></td><td class=n>{dur(s["secs"]) if s["secs"] else ""}</td>'
                 f'<td class=n>{f"{s["prompt"]:,}" if s["prompt"] else ""}</td><td class=n>{f"{s["completion"]:,}" if s["completion"] else ""}</td><td class=n>{f"{r:.1f}" if r else ""}</td>'
                 f'<td><div class=dec>{e(s["decision"] or "")}</div>{f"<div class=err>{e(s["error"])}</div>" if s["error"] else ""}</td></tr>')
        if s["secs"]:
            prev_end = max(prev_end, s["t0"] + s["secs"])
    if t["t1"] and t["t1"] - prev_end > 1:
        h.append(f'<tr class=muted><td class=n>+{dur(prev_end - t["t0"])}</td><td colspan=2>Syn code (saving labels, notes, artifacts)</td><td class=n>{dur(t["t1"] - prev_end)}</td><td colspan=4></td></tr>')
    h.append("</table>")
    if t["reason"]:
        h.append(f'<div style="margin-top:8px"><b>Final verdict ({e(t["model"] or "")}):</b> <span class=dec>{e(t["reason"][:1500])}</span></div>')
    h.append("</details>")
h.append("</body></html>")
open(out + ".tmp", "w").write("\n".join(h))
import os
os.replace(out + ".tmp", out)
print(out, len(T), "traces")
