// Open events (#/events): every event nobody has checked off yet that happened in the header time range (any firing of
// any variant inside it; a range ending near now has no upper bound). Server: since / until on /api/events/open.
// Same cards, columns and tools as the Posture page: check-off (+ suppress), Ask AI, Kibana pivot,
// related events, AI research verdicts / classification / your notes (drawn by related.js from window.__oeExtra).
// Server: eventstore.open_events (sqlite table `events`).
(() => {
  const vdT = (e, h) => (typeof vdTap === "function" ? vdTap(e, h) : h);  // tappable AI verdict badge (app.js)
  const TYPES = [
    ["finding", "Baseline findings", "baseline finding", "baseline finding"],
    ["host", "Endpoint (host) findings", "host finding", "host finding"],
    ["ids", "IDS events", "IDS signature", "IDS signature"],
    ["gw", "Gateway events", "gateway event", "gateway"],
    ["admin", "Admin sessions", "admin session", "alarm"],
    ["ti", "Threat intel hits", "threat-intel hit", "alarm"],
    ["alarm", "Triage alarms", "alarm", "alarm"],
  ];
  const OE = { f: { type: "", sev: "" } };
  const parts = (eid) => String(eid).split("|");
  const topKeys = (o, n = 3) => Object.entries(o || {}).sort((a, b) => (b[1]?.conns ?? b[1] ?? 0) - (a[1]?.conns ?? a[1] ?? 0)).slice(0, n).map(([k]) => k);

  // the source row of the event; rebuilt from the event id for rows stored before the source was kept
  function itemOf(x) {
    if (x.item && typeof x.item === "object") return x.item;
    const p = parts(x.eid);
    if (x.type === "finding") return { kind: p[1], device: p[2], detail: p.slice(3).join("|"), severity: x.sev };
    if (x.type === "host") return { key: p.slice(1).join("|"), text: x.label, priority: x.sev === "high" ? "Investigate" : "Review" };
    if (x.type === "ids") return { name: p.slice(1).join("|") };
    if (x.type === "gw") return { key: p[1], message: x.label, time: x.t0 ? new Date(x.t0 * 1000).toISOString() : "" };
    return { title: x.label, who: (x.ips || []).join(" "), evidence: x.label };
  }
  const pivItem = (x) => {
    const it = { ...itemOf(x) };
    if (["admin", "ti", "alert"].includes(x.type)) { it.title = x.label; it.who = (x.ips || []).join(" "); it.evidence = [it.src, it.dst, it.ip, it.domain].filter(Boolean).join(" "); }
    if (x.t0 && x.t1) it._win = [x.t0 * 1000 - 300000, x.t1 * 1000 + 300000];  // Kibana opens on the event's own time, not the loaded snapshot's
    return it;
  };
  const when = (v) => (v ? ft(v) : "");
  // when the activity happened: Elasticsearch record time (et0/et1, epoch s); events with no record behind them
  // (status / inventory findings, or not looked up yet) fall back to when Syn saw them, marked as such
  const occ = (et, seen) => (et ? `<span title="When it happened (Elasticsearch record time)${seen ? "; Syn saw it " + ft(seen) : ""}">${ft(new Date(et * 1000).toISOString())}</span>`
    : seen ? `<span class="muted" title="No Elasticsearch record behind this event (status / inventory finding), or not looked up yet: this is when Syn saw it">${ft(seen)} <span class="small">(seen)</span></span>` : "");
  const occSpan = (a, b) => { if (!a) return ""; const A = ft(new Date(a * 1000).toISOString()), B = b ? ft(new Date(b * 1000).toISOString()) : A; return A === B ? A : `${A} – ${B}`; };

  const ackCell = (x) => {
    const [a, ...more] = x.acks || [];
    if (!a) return "";
    const sup = ["admin", "defender"].includes(S.me?.role) && window.suppressDialog
      ? `<button type="button" class="sup-btn" data-t="${esc(a.type)}" data-k="${esc(a.key)}" data-l="${esc(x.label)}" title="Suppress: hide it like a check-off, but as a rule by signature name (and optionally an artifact). Rules are listed under Settings → Configuration; still correlated." aria-label="Suppress"><i class="ic ic-ban" aria-hidden="true"></i></button>` : "";
    return `<input type="checkbox" class="ack-cb" data-t="${esc(a.type)}" data-k="${esc(a.key)}" data-l="${esc(x.label)}" data-more="${esc(JSON.stringify(more))}" title="Check off${x.repeats > 1 ? ` (all ${x.repeats} variants of this)` : ""}">${sup}`;
  };

  function colsFor(t, askKind, pivKind) {
    const title = (x) => x.label;
    const ack = { k: "_ack", t: "✓", fmt: (v, x) => ackCell(x), sort: () => 0 };
    const verdict = { k: "_verdict", t: "Verdict", fmt: (v, x) => chips(x), sort: (x) => (window.__oeExtra?.classes?.[x.eid]?.label || "~"), text: (x) => { const cl = window.__oeExtra?.classes?.[x.eid]; return cl ? (cl.label === "pending" ? "pending review" : cl.label + (cl.pending ? " pending review" : "")) : ""; } };
    const notes = { k: "_unote", t: "Notes", fmt: (v, x) => noteBtn(x.eid), sort: (x) => (S.corr?.unotes?.[x.eid] || []).length };
    const sev = { k: "sev", t: "Severity", fmt: (v) => badge(v || "low"), sort: (x) => sevRank(x.sev) };
    const seen = { k: "n", t: "Seen", num: true, fmt: (v, x) => `${v}×${x.repeats > 1 ? ` <span class="muted small" title="same condition, different numbers each night">${x.repeats} variants</span>` : ""}` };
    const times = [{ k: "et0", t: "First occurred", fmt: (v, x) => occ(v, x.first_seen), sort: (x) => x.et0 || Date.parse(x.first_seen) / 1000 || 0 },
      { k: "et1", t: "Last occurred", sortT: "Last seen", sortDesc: true, fmt: (v, x) => occ(v, x.last_seen), sort: (x) => x.et1 || Date.parse(x.last_seen) / 1000 || 0 }, seen];
    const label = { k: "label", t: "Event", fmt: (v) => linkifyIps(v) };
    const hosts = { k: "ips", t: "Hosts", fmt: (v) => (v || []).slice(0, 3).map((ip) => ipLink(ip)).join(" "), sort: (x) => (x.ips || [])[0] || "~" };
    const by = {
      finding: [{ k: "kind", t: "Kind", fmt: (v, x) => esc(itemOf(x).kind || ""), sort: (x) => itemOf(x).kind || "" }, { k: "device", t: "Device", fmt: (v, x) => { const it = itemOf(x); return devCell(it.device, findHostIp(it), it.name); }, sort: (x) => { const it = itemOf(x); return `${devNameFor(it.device, findHostIp(it), it.name) || "~"} ${it.device || ""}`; } },
        { k: "detail", t: "Detail", fmt: (v, x) => linkifyIps(itemOf(x).detail || x.label), sort: (x) => itemOf(x).detail || "" }],
      host: [hfHostCol((x) => x.eid), hfToCol((x) => x.eid, (x) => itemOf(x).text || x.label), { k: "text", t: "Finding", fmt: (v, x) => linkifyIps(itemOf(x).text || x.label), sort: (x) => itemOf(x).text || "" }],
      ids: [{ k: "name", t: "Signature", fmt: (v, x) => esc(itemOf(x).name || x.label), sort: (x) => itemOf(x).name || "" },
        { k: "count", t: "Count", num: true, fmt: (v, x) => fn(itemOf(x).count || 0), sort: (x) => itemOf(x).count || 0 },
        { k: "src", t: "From", fmt: (v, x) => topKeys(itemOf(x).src).map((ip) => ipLink(ip)).join(" "), sort: (x) => topKeys(itemOf(x).src, 1)[0] || "~" },
        { k: "dst", t: "To", fmt: (v, x) => topKeys(itemOf(x).dst).map((ip) => ipLink(ip)).join(" "), sort: (x) => topKeys(itemOf(x).dst, 1)[0] || "~" }],
      gw: [{ k: "time", t: "Time", fmt: (v, x) => when(itemOf(x).time), sort: (x) => itemOf(x).time || "" }, { k: "evt", t: "Event", fmt: (v, x) => linkifyIps(`${itemOf(x).key || ""}: ${itemOf(x).message || x.label}`) }],
      admin: [label, hosts],
      ti: [label, hosts],
      alert: [label, hosts],
    }[t] || [label, hosts];
    return [ack, sev, verdict, notes, ...by, ...times];
  }


  // suspicious / benign labels shown on the row; the row opens the detail window (click anywhere but the check box)
  const vcls = (v) => String(v || "").replace(/[^a-z-]/g, "");
  const rcy = (ru) => (ru && typeof recycleBadge === "function" ? recycleBadge(ru) : "");  // golden recycle logo (app.js)
  function chips(x) {
    const X = window.__oeExtra || {}, c = X.classes?.[x.eid], n = X.notes?.[x.eid], rn = X.related_n?.[x.eid] || 0;
    return vdT(x.eid, c?.label === "pending" ? pendBadge(c) : c?.label === "unreviewed" ? unrevBadge(c) : c ? `<span class="note-v v-${vcls(c.label)}" title="AI classification: ${esc(c.reason || "")}">${esc(c.label)}</span>${rcy(c.reuse)}${c.pending ? " " + pendBadge(c, true) : ""}` : "") + (c ? " " : "")
      + (c?.sources?.length ? `<span class="small" title="the event reviewer cited ${c.sources.length} web page${c.sources.length === 1 ? "" : "s"} (open the event to see them)">🌍${c.sources.length}</span> ` : "")
      + (n && n.verdict ? `<span class="note-v v-${vcls(n.verdict)}" title="Research note verdict">📝 ${esc(n.verdict)}</span> ` : "")
      + (rn ? `<span class="muted small" title="related events">${rn} related</span>` : "");
  }
  // your notes on an event (kbnotes.js popover: add a note or a verdict, send to research); also used in the detail window
  function noteBtn(eid) {
    const ns = S.corr?.unotes?.[eid] || [], n = ns.length, p = ns.some((x) => x.status === "pending");
    return `<button type="button" class="unote-btn${n ? " has" : ""}" data-unote="${esc(eid)}" title="Add a note or verdict on this event (the AI reads approved notes)"><i class="ic ic-note" aria-hidden="true"></i>${n ? ` ${n}${p ? " ⏳" : ""}` : ""}</button>`;
  }
  const kindOf = (t) => TYPES.find((r) => r[0] === t) || [];

  // one block per time the event fired (recorded one per report): what happened, then that event's related events, the artifacts
  // (with their note buttons) and the Elasticsearch queries the AI used for it. Related lists are keyed by event id, so
  // firings of the same id show the same links.
  // IPs (and ports) among a firing's artifacts: the event's host / destination IPs, the event reviewer's ip artifacts of its related events
  function fireArts(d, f, w) {
    const me = (d.events || {})[f.eid] || {}, rel = (d.by_event || {})[f.eid] || [], ips = [...(me.host_ips || []), ...(me.dst_ips || [])], ports = [];
    for (const a of rel.flatMap((r) => r.llm_artifacts || []).filter((a) => !w || (a.at != null && a.at >= w[0] && a.at < w[1]))) { if (a.kind === "ip" && /^\d+\.\d+\.\d+\.\d+$/.test(a.value)) ips.push(a.value); else if (a.kind === "port" && +a.value > 0) ports.push(+a.value); }
    return { ips: [...new Set(ips)], ports };
  }
  // Velociraptor collections run while reviewing these event ids (win = one firing's span): a dropdown under the Elasticsearch
  // queries, one line per host collection with what it found (shown only when there were any)
  // Endpoint policy (eppolicy.py): for the event's latest review, whether Elasticsearch / Velociraptor ran and why not,
  // plus agent warnings (no Elastic Agent / no Velociraptor agent on a device of the event)
  function policyBlock(d, eids) {
    const P = eids.map((e) => (d.policy || {})[e]).filter(Boolean).sort((a, b) => (b.at || 0) - (a.at || 0))[0];
    if (!P) return "";
    const ln = (icon, name, x) => !x ? "" : `<li>${icon} <b>${name}:</b> ${x.run ? "ran" + (x.hosts?.length ? ` on ${esc(x.hosts.join(", "))}` : "") : `<span class="bad">not run</span> — ${esc(x.why || "no reason recorded")}`}${x.warn ? `<div class="ep-warn">⚠ ${esc(x.warn)}</div>` : ""}</li>`;
    const g = (P.groups || []).length ? ` · group${P.groups.length === 1 ? "" : "s"}: ${P.groups.map((x) => `<a href="#/devgroups">${esc(x)}</a>`).join(", ")}` : " · no internal device";
    return `<div class="ep-why small"><div><img src="/ep-policy.svg" alt="" class="ep-ico"> <b>Endpoint policy</b> (latest review, ${esc(when((P.at || 0) * 1000))})${g}</div>
      <ul style="margin:2px 0 0 1.2em;padding:0">${ln("🔍", "Elasticsearch", P.es)}${ln('<img src="/vr-raptor.svg" alt="" class="ep-ico">', "Velociraptor", P.vr)}</ul></div>`;
  }
  function vrBlock(d, eids, win) {
    const V = eids.flatMap((e) => (d.vr || {})[e] || []).filter((q) => !win || (q.ts != null && q.ts >= win[0] && q.ts < win[1])).sort((a, b) => (b.ts || 0) - (a.ts || 0));
    if (!V.length) return "";
    return `<details class="oe-det oe-sub"><summary>${V.length} Velociraptor ${V.length === 1 ? "query" : "queries"} used</summary>
      <div class="small muted">Host state Syn collected through the Velociraptor agent before the event reviewer decided, newest first.</div>
      <ul class="small" style="margin:2px 0 0 1.2em;padding:0">${V.map((q) => `<li><b>${esc(q.host || "?")}</b> · ${esc((q.artifacts || []).join(", "))} · ${esc(when(q.ts * 1000))}${q.rows != null ? ` · ${fn(q.rows)} rows` : ""}${q.seconds != null ? ` · ${(+q.seconds).toFixed(1)}s` : ""}${q.cached ? ` <span class="muted">(cached)</span>` : ""}
        ${q.why ? `<div>${q.model ? `<span class="q-by" title="Model that chose this collection and wrote its Why">✍️ planned by ${esc(q.model)}</span> ` : ""}<i>Why:</i> ${esc(q.why)}</div>` : ""}
        <div class="q-found"${q.error ? ' style="color:var(--bad)"' : ""}><b>Findings:</b> ${esc(q.found || "")}${q.found_by ? ` <span class="q-by" title="Model that read the collected rows and wrote this summary">· summarized by ${esc(q.found_by)}</span>` : ""}</div></li>`).join("")}</ul></details>`;
  }
  // related events, artifacts and Elasticsearch queries for a set of event ids (one firing, or every variant for the window header)
  // win = [lo, hi) epoch seconds: only what the reviewer found in that span (one firing); omitted = everything (cumulative)
  function relBlock(d, eids, openRel, win, noQ) {  // noQ: leave out the queries row (a variant lists its own)
    const U = window.relUi || {}, EV = d.events || {}, BY = d.by_event || {};
    const byId = new Map(), inW = (t) => !win || (t != null && t >= win[0] && t < win[1]);
    for (const e of eids) for (const r0 of BY[e] || []) {
      const r = win ? { ...r0, llm_artifacts: (r0.llm_artifacts || []).filter((a) => inW(a.at)) } : r0;
      if (win && !r.llm_artifacts.length && !(r0.llm_ats || []).some(inW)) continue;
      const o = byId.get(r.id);
      const sp = o?.span && r.span ? [Math.min(o.span[0], r.span[0]), Math.max(o.span[1], r.span[1])] : r.span || o?.span || null;
      if (o) o.span = sp;
      if (!o || (r.llm === "yes" && (o.llm !== "yes" || (r.llm_conf || 0) > (o.llm_conf || 0)))) byId.set(r.id, { ...r, span: sp, llm_artifacts: [...(o?.llm_artifacts || []), ...(r.llm_artifacts || [])] });
      else o.llm_artifacts = [...(o.llm_artifacts || []), ...(r.llm_artifacts || [])]; }
    const rel = [...byId.values()].sort((a, b) => (b.llm === "yes") - (a.llm === "yes") || (b.llm_conf || 0) - (a.llm_conf || 0));
    const own = U.ipArts ? eids.flatMap((e) => U.ipArts(EV[e] || {}, [])) : [];  // artifacts read from the event itself
    const seenA = new Set(), arts = [], qs = [], webs = [];
    for (const a of [...own, ...rel.flatMap((r) => r.llm_artifacts || [])]) { const k = a.kind + ":" + a.value; if (seenA.has(k)) continue; seenA.add(k); (a.kind === "query" ? qs : a.kind === "web" ? webs : arts).push(a); }
    const relHtml = rel.length ? rel.map((r) => { const e = EV[r.id] || { label: r.id, type: "", link: "" };
      const conf = r.llm === "yes" ? `<span class="rel-ai yes" title="Confirmed link (confidence ${Math.round((r.llm_conf || 0) * 100)}%)">✓ ${Math.round((r.llm_conf || 0) * 100)}%</span>` : `<span class="rel-ai pend">pending</span>`;
      const sp = r.span || (e.et0 || e.t0 ? [e.et0 || e.t0, e.et1 || e.t1 || e.et0 || e.t0] : null);
      const tm = sp ? `<span class="rel-time small muted" title="When it happened (Elasticsearch record times when known, else the event's own time)">🕒 ${esc(occSpan(sp[0], sp[1]))}</span>` : (e.type === "vuln" ? `<span class="rel-time small muted">🕒 ongoing (no event time)</span>` : "");
      return `<div class="oe-rel"><span class="rel-l">${esc(e.label.length > 140 ? e.label.slice(0, 138) + "…" : e.label)}</span>${tm}
        <span class="rel-tags"><span class="badge">${esc(e.type || "")}</span> ${conf}${e.link ? ` <a class="small" href="${esc(e.link)}" title="Open this event's source page">open ↗</a>` : ""}${r.variants > 1 ? ` <span class="small muted">${Number(r.variants)} occurrences</span>` : ""}</span>
        ${r.llm_reason ? `<span class="rel-why small">${esc(r.llm_reason)}</span>` : ""}</div>`; }).join("") : `<div class="small muted">${win ? "None linked during this firing." : "None yet - the event reviewer adds them as it links events."}</div>`;
    return `<details class="oe-det oe-sub"${openRel ? " open" : ""}><summary>${rel.length} related event${rel.length === 1 ? "" : "s"}</summary>${rel.length ? `<div class="rel-story">${relHtml}</div>` : relHtml}</details>
      <details class="oe-det oe-sub"><summary>${arts.length} artifact${arts.length === 1 ? "" : "s"}</summary>${arts.length && U.artifactsHtml ? U.artifactsHtml(arts, "Click 📝 on an artifact to add a note") : `<div class="small muted">None yet.</div>`}</details>
      ${noQ ? "" : `<details class="oe-det oe-sub"><summary>${qs.length} Elasticsearch ${qs.length === 1 ? "query" : "queries"} used</summary>${qs.length && U.artifactsHtml ? U.artifactsHtml(qs, "Click a query to open it in Kibana") : `<div class="small muted">None yet.</div>`}</details>${vrBlock(d, eids, win)}${policyBlock(d, eids)}`}
      ${webs.length && U.artifactsHtml ? `<details class="oe-det oe-sub"><summary>${webs.length} web ${webs.length === 1 ? "source" : "sources"} used</summary>${U.artifactsHtml(webs, "Pages the event reviewer relied on")}</details>` : ""}`;
  }
  // the events passed in to the AI determinations (event reviewer label; older decision-model labels) made during win (one firing), or the
  // latest one of each stage (window header)
  // the events passed in to the AI determinations (event reviewer label; older decision-model labels) made during win (one firing), or the
  // latest one of each stage (window header): one collapsed arrow like "N artifacts", each determination collapsed inside
  function inputsBlock(d, eids, win) {
    const U = window.relUi || {}; if (!U.inputsHtml) return "";
    let D = eids.flatMap((e) => (d.decisions || {})[e] || []).sort((a, b) => (b.at || 0) - (a.at || 0));
    if (win) D = D.filter((r) => r.at != null && r.at >= win[0] && r.at < win[1]);
    else D = ["decision", "review"].map((s) => D.find((r) => r.stage === s)).filter(Boolean);
    const n = new Set(D.flatMap((r) => (r.inputs || []).filter((x) => x.sent).map((x) => x.id))).size;
    if (win && !D.length && d.inputs_since && win[1] <= d.inputs_since)
      return `<details class="oe-det oe-sub"><summary>Events passed in to the AI determination: not recorded</summary><div class="small muted" style="padding:4px 14px">Syn has recorded them since ${esc(new Date(d.inputs_since * 1000).toLocaleString())}; this firing is older.</div></details>`;
    return `<details class="oe-det oe-sub"><summary>${n} event${n === 1 ? "" : "s"} passed in to the AI determination${D.length > 1 ? "s" : ""}</summary>
      ${U.inputsHtml(D, d.events || {}, { empty: win ? "No AI determination made during this firing." : "No AI determination recorded yet." })}</details>`;
  }
  function firesHtml(d, x) {
    const U = window.relUi || {}, EV = d.events || {}, BY = d.by_event || {};
    let F = d.fires || [];
    const note = d.fires_since ? `Recorded since ${when(d.fires_since)}.` : "Recording starts now.";
    const earlier = 0;
    const vids = [...new Set((d.occurrences || []).map((o) => o.eid))].reverse(), nv = vids.length, vi = (e) => vids.indexOf(e) + 1;  // oldest variant = 1
    // each firing owns what the reviewer found from it until the next firing of the same event id (first one also takes earlier finds)
    const win = new Map();
    { const by = {}; for (const f of F) (by[f.eid] = by[f.eid] || []).push(f);
      for (const L of Object.values(by)) { L.sort((a, b) => Date.parse(a.seen) - Date.parse(b.seen));
        L.forEach((f, i) => win.set(f, [i ? Date.parse(f.seen) / 1000 : -Infinity, i < L.length - 1 ? Date.parse(L[i + 1].seen) / 1000 : Infinity])); } }
    // a repeat firing of the same event id that was not sent through the AI pipeline: it keeps (recycles) the verdict of the earlier run
    const rpOf = (f) => (d.repeats || {})[`${f.eid}|${f.sid}`] || null;
    const rpTxt = (rp) => `Recycled: a repeat of this event, not sent through the AI pipeline again. It keeps the ${rp.label} verdict of the pipeline run at ${when(new Date(rp.run * 1000).toISOString())}.`;
    const rpBadge = (rp) => `<span class="recyc" role="img" aria-label="verdict recycled" title="${esc(rpTxt(rp))}"></span>`;
    const rpLine = (f) => { const rp = rpOf(f); return rp ? `<div class="oe-recycled small">${rpBadge(rp)}${esc(rpTxt(rp))}</div>` : ""; };
    const body = (f) => rpLine(f) + relBlock(d, [f.eid], false, win.get(f)) + inputsBlock(d, [f.eid], win.get(f));
    // golden recycle logo on the firing whose verdict was recycled from an earlier pipeline run (recycled while it was the latest firing)
    const ruOf = (f) => { const ru = (d.reuse || {})[f.eid], w = win.get(f); return ru && w && ru.at != null && ru.at >= w[0] && ru.at < w[1] ? ru : null; };
    const vHtml = nv > 1 ? `<div class="oe-variants small"><div class="muted">${nv} variants - same condition, different numbers in the text. A variant goes through the AI pipeline on its own unless it repeats an event on the same host (same files, paths and addresses) that went through it in the last 24 h: then it takes that run's verdict (golden recycle logo) and runs again after 24 h. Expand one for its verdict, web research, Elasticsearch queries and artifacts (Show only its firings filters the list below):</div>${vids.map((e) => {
      const o = (d.occurrences || []).find((q) => q.eid === e) || {}, cnt = F.filter((f) => f.eid === e).length;
      return `<details class="oe-vdet" data-v="${esc(e)}"><summary class="oe-vchip"><span class="oe-var">variant ${vi(e)}/${nv}</span> ${esc(o.label || e)} <span class="muted">· ${cnt} firing${cnt === 1 ? "" : "s"}, last ${o.et1 ? occSpan(o.et1) : when(o.last_seen) + " (seen)"}</span> <span class="oe-vlab" data-vl="${esc(e)}">${rcy((d.reuse || {})[e])}</span></summary><div class="oe-vbody small muted">Loading…</div></details>`; }).join("")}</div>` : "";
    return vHtml + (F.length ? F.map((f, i) => `<div class="oe-fire" data-v="${esc(f.eid)}"><div class="oe-fire-h"><b title="When it happened (Elasticsearch record times in this firing's window)">${f.et0 ? occSpan(f.et0, f.et1) : `<span class="muted" title="No Elasticsearch record found for this firing (or not looked up yet): when Syn saw it">${when(f.seen)} (seen)</span>`}</b>${nv > 1 ? ` <span class="oe-var" title="Variant ${vi(f.eid)} of ${nv}: same condition, different numbers in the text">variant ${vi(f.eid)}/${nv}</span>` : ""}
        ${f.et0 ? `<span class="small muted">Syn saw it ${when(f.seen)}</span>` : ""} ${f.sid ? `<span class="small muted">report ${esc(f.sid)}</span>` : ""}${ruOf(f) ? rcy(ruOf(f)) : rpOf(f) ? rpBadge(rpOf(f)) : ""} ${window.pivotBtn ? pivBtn("fire", { label: f.label, ts: f.t1 ? f.t1 * 1000 : Date.parse(f.seen), ...fireArts(d, f, win.get(f)) }) : ""}</div>
        <div class="oe-fire-w">${linkifyIps(f.label)}</div>${body(f)}</div>`).join("") : `<div class="empty">No firings: nothing for this event has been seen in Elasticsearch (inventory, vulnerability, gateway and code-scan events are not counted).</div>`)
      + `<div class="small muted" style="margin-top:3px">${note}${earlier ? ` ${earlier} earlier appearance${earlier > 1 ? "s were" : " was"} counted before individual times were kept.` : ""}</div>`;
  }

  // grouped row ("-> multiple devices"): every instance with its own IPs; each opens to its own firings (loaded on demand)
  function kidsHtml(x) {
    const K = x.children || [];
    if (!K.length) return "";
    return `<h4>Instances (${K.length})</h4><div class="oe-kids">${K.map((k, i) => `<details class="oe-fire oe-kid" data-i="${i}"><summary><b>${k.ips.length ? k.ips.map((ip) => ipLink(ip)).join(" → ") : esc(k.ip || k.dst)}</b>
        <span class="small muted">${esc(k.dst)} · seen ${k.n}× · first ${occ(k.et0, k.first_seen)} · last ${occ(k.et1, k.last_seen)}</span></summary>
        <div class="oe-fire-w">${linkifyIps(k.detail)}</div><div class="oe-kid-b small muted">Loading…</div></details>`).join("")}</div>`;
  }
  function wireKids(root, x) {
    root.querySelectorAll("details.oe-kid").forEach((el) => el.addEventListener("toggle", async () => {
      if (!el.open || el.dataset.done) return; el.dataset.done = "1";
      const k = x.children[+el.dataset.i], b = el.querySelector(".oe-kid-b");
      try { const d = await api("/api/events/detail?e=" + encodeURIComponent(k.eid)); b.className = "oe-kid-b"; b.innerHTML = `<h4>When it fired (${(d.fires || []).length || (d.occurrences || []).length})</h4>${firesHtml(d, k)}`; wireVariants(b); }
      catch (e) { b.textContent = e.message || e; }
    }));
  }

  // research done on the event (research note text, its links and queries), people's notes and verdicts, and notes on the
  // event's artifacts (IPs, domains, processes, users: X.art_notes, filled by the Alerts page)
  const safeUrl = (u) => /^https?:\/\//i.test(String(u || "")) ? u : "";
  const subjBtn = (s) => { const [k, ...r] = String(s || "").split(":"), v = r.join(":");
    return k === "ip" ? `<button type="button" class="extnote-btn" data-extip="${esc(v)}" title="Notes on ${esc(v)}"><i class="ic ic-note" aria-hidden="true"></i></button>`
      : k === "dom" ? `<button type="button" class="extnote-btn" data-extdom="${esc(v)}" title="Notes on ${esc(v)}"><i class="ic ic-note" aria-hidden="true"></i></button>`
      : k === "art" ? `<button type="button" class="extnote-btn" data-extart="${esc(v)}" title="Notes on this artifact"><i class="ic ic-note" aria-hidden="true"></i></button>` : ""; };
  const subjSearch = (s) => { const [k, ...r] = String(s || "").split(":"), v = r.join(":"); if (!window.artSearchBtn) return "";
    return k === "ip" ? artSearchBtn("ip", v) : k === "net" ? artSearchBtn("net", v) : k === "dom" ? artSearchBtn("dns", v) : k === "art" ? artSearchBtn(r[0], r.slice(1).join(":")) : ""; };
  function researchHtml(eid, X) {
    const n = X.notes?.[eid], un = X.unotes?.[eid] || S.corr?.unotes?.[eid] || [], an = X.art_notes?.[eid] || [], AT = X.art_note_text || {};
    let h = "";
    if (n && (n.research || (n.links || []).length || (n.queries || []).length)) {
      const links = (n.links || []).map((l) => (typeof l === "string" ? { url: l } : l)).filter((l) => safeUrl(l.url || ""));
      h += `<details class="oe-det oe-sub" open><summary>Research ${aiFlare({ model: n.model, via: n.via || "event research", at: n.at ? new Date(n.at * 1000).toISOString() : "" })}</summary>
        ${n.research ? `<div class="small oe-research" style="white-space:pre-wrap">${linkifyIps(n.research)}</div>` : ""}
        ${links.length ? `<div class="small" style="margin-top:4px"><b>Links</b><ul style="margin:2px 0 0 1.2em;padding:0">${links.map((l) => `<li><a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc((l.title || l.url).slice(0, 100))}</a></li>`).join("")}</ul></div>` : ""}
        ${(n.queries || []).length ? `<details class="small" style="margin-top:4px"><summary>${n.queries.length} Elasticsearch ${n.queries.length === 1 ? "query" : "queries"} the research ran</summary><ul style="margin:2px 0 0 1.2em;padding:0">${n.queries.map((q) => `<li><code>${esc(String(q.kql || q.q || q.query || JSON.stringify(q)).slice(0, 400))}</code></li>`).join("")}</ul></details>` : ""}</details>`;
    } else if (X.art_notes) h += `<div class="small muted" style="margin:4px 0">No research note yet. Use 📝 → <b>Send to research</b> to have it researched.</div>`;
    const web = X.web?.[eid] || [];
    if (web.length) {
      const own = web.filter((w) => w.own).length, pages = new Map();
      for (const w of web) for (const u of w.urls || []) if (safeUrl(u.url) && !pages.has(u.url)) pages.set(u.url, u.title);
      h += `<details class="oe-det oe-sub" open><summary>🔎 Web research (${web.length} look-up${web.length === 1 ? "" : "s"}${own < web.length ? `, ${web.length - own} while reviewing a related event` : ""}, ${pages.size} page${pages.size === 1 ? "" : "s"})</summary>
        <div class="small muted">Web searches and page reads the event reviewer ran for this event, newest first, with why it ran each one and what came back.</div>
        ${web.map((w) => `<div class="kb-note oe-web"><div class="kb-meta"><span class="badge ${w.kind === "page" ? "sev-low" : "sev-info"}">${w.kind === "page" ? "📄 page read" : "🔎 search"}</span>
          <b class="small">${w.kind === "page" && safeUrl(w.query) ? `<a href="${esc(w.query)}" target="_blank" rel="noopener noreferrer">${esc(w.query.slice(0, 120))}</a>` : esc(w.query)}</b>
          ${aiFlare({ model: w.model, via: "event reviewer web " + (w.kind || "search"), at: new Date(w.ts * 1000).toISOString() })} <span class="muted small">${esc(when(w.ts * 1000))}${w.times > 1 ? ` · run ${w.times}×` : ""}${w.cached ? " · cached" : ""}${w.own ? "" : " · while reviewing a related event"}</span></div>
          ${w.why ? `<div class="small"><i>Why:</i> ${esc(w.why)}</div>` : ""}
          ${w.error ? `<div class="small" style="color:var(--bad)">failed: ${esc(w.error)}</div>`
            : (w.urls || []).length ? `<ul class="small" style="margin:2px 0 0 1.2em;padding:0">${w.urls.filter((u) => safeUrl(u.url)).map((u) => `<li><a href="${esc(u.url)}" target="_blank" rel="noopener noreferrer" title="${esc(u.url)}">${esc((u.title || u.url).slice(0, 110))}</a> <span class="muted">${esc(new URL(u.url).hostname)}</span></li>`).join("")}</ul>`
            : `<div class="small muted">${w.kind === "page" ? "page read" : "no results"}</div>`}</div>`).join("")}</details>`;
    } else if (X.art_notes) h += `<div class="small muted" style="margin:4px 0">🔎 No web research on this event yet.</div>`;
    if (un.length) h += `<details class="oe-det oe-sub" open><summary>${un.length} note${un.length === 1 ? "" : "s"} by people</summary>${un.map((u) => `<div class="kb-note"><div class="kb-meta">${window.kbVBadge ? kbVBadge(u) : ""}${window.kbStBadge ? kbStBadge(u) : ""}<b>${esc(u.author || "")}</b> <span class="muted small">${esc(when(u.ts * 1000))}</span></div><div class="small" style="white-space:pre-wrap">${esc(u.text || "")}</div></div>`).join("")}</details>`;
    if (X.art_notes) h += `<details class="oe-det oe-sub"${an.length ? " open" : ""}><summary>${an.length} note${an.length === 1 ? "" : "s"} on this event's artifacts</summary>${an.length ? an.map((r) => { const t = AT[r.id] || r;
      return `<div class="kb-note"><div class="kb-meta"><span class="mono small">${esc(t.subject || "")}</span> ${subjBtn(t.subject)}${subjSearch(t.subject)} ${t.status === "approved" ? `<span class="badge sev-info" title="Accepted: authoritative for the AI">✓ accepted</span>` : t.status === "rejected" ? `<span class="badge sev-high">✕ rejected</span>` : ""}
        ${t.author === "ai" || t.model ? aiFlare({ model: t.model, via: t.via || "event reviewer" }) : `<b>${esc(t.author || "")}</b>`} <span class="muted small">${esc(t.category || "")}${t.updated ? " · " + esc(when(t.updated * 1000)) : ""}</span> ${window.kbExpiry ? kbExpiry(t) : ""}</div>
        <div class="small" style="white-space:pre-wrap">${linkifyIps(t.text || "")}</div>${(r.matched || []).length ? `<div class="small muted">matched: ${r.matched.map((m) => `<code>${esc(m)}</code>`).join(" ")}</div>` : ""}</div>`; }).join("")
      : `<div class="small muted">No notes on its IPs, domains, TLS certificates, processes or accounts yet. Click 📝 next to an artifact to add one.</div>`}</details>`;
    return h ? `<div class="oe-extra">${h}</div>` : "";
  }

  // one variant expanded: its own AI pipeline run (label, research note, web look-ups, Elasticsearch queries, related events,
  // artifacts, events passed in) from /api/events/variant - never a sibling variant's verdict
  function variantBody(v) {
    const U = window.relUi || {}, c = v.class, e = v.eid;
    const lab = !c ? `<span class="badge">not reviewed yet</span>` : c.label === "pending" ? pendBadge(c) : c.label === "unreviewed" ? unrevBadge(c)
      : `<span class="note-v v-${vcls(c.label)}">${esc(c.label)}</span>${rcy(c.reuse)} <span class="small muted">confidence ${Math.round((c.confidence || 0) * 100)}%</span>`;
    let h = `<div class="oe-verdict"><div><b>This variant's verdict:</b> ${lab}</div>
      ${c && c.reason ? `<div class="small">${c.model ? aiFlare({ model: String(c.model).split(" + ").pop(), via: "event reviewer", at: c.at ? new Date(c.at * 1000).toISOString() : "" }) + " " : ""}${U.reasonHtml ? U.reasonHtml(c.reason, c.sources) : esc(c.reason)}</div>` : ""}
      ${c && U.sourcesHtml ? U.sourcesHtml(c.sources) : ""}${c && U.iocsHtml ? U.iocsHtml(c.iocs, c.sources) : ""}
      ${v.note && v.note.same_event ? `<div style="margin-top:6px"><span class="note-v v-${vcls(v.note.verdict)}">📝 ${esc(v.note.verdict || "note")}</span> <span class="small muted">research note</span>${v.note.summary ? `<div class="small"><b>${esc(v.note.summary)}</b></div>` : ""}</div>` : ""}</div>`;
    h += researchHtml(e, { web: { [e]: v.web || [] }, notes: v.note && v.note.same_event ? { [e]: v.note } : {} });
    if (!(v.web || []).length) h += `<div class="small muted" style="margin:4px 0">🔎 No web look-ups for this variant.</div>`;
    const es = v.es || [], arts = es.filter((q) => q.art).map((q) => q.art);
    h += `<details class="oe-det oe-sub"><summary>${es.length} Elasticsearch ${es.length === 1 ? "query" : "queries"} run for this variant</summary>
      ${es.length ? `<div class="small muted">Searches the event reviewer ran while reviewing this variant${es.some((q) => !q.own) ? " (and while reviewing a related event that had it as a candidate)" : ""}, newest first.</div>
        ${arts.length && U.artifactsHtml ? U.artifactsHtml(arts, "Click a query to open it in Kibana") : ""}
        <ul class="small" style="margin:2px 0 0 1.2em;padding:0">${es.map((q) => `<li>${esc(when(q.ts * 1000))} · ${q.total != null ? fn(q.total) + " hits" : "?"}${q.seconds != null ? ` · ${(+q.seconds).toFixed(1)}s` : ""} · ${esc(q.source || "")} ${q.own ? "" : `<span class="muted">· while reviewing ${esc(String(q.anchor).slice(0, 80))}</span>`}${q.error ? ` <span style="color:var(--bad)">failed: ${esc(q.error)}</span>` : ""}${q.why ? `<div>${q.writer === "syn" ? `<span class="q-by q-std" title="Standard look-up: search and Why written by Syn's code, not a model">🔧 Syn standard look-up</span> ` : q.writer ? `<span class="q-by" title="Model that chose this search and wrote its Why">✍️ planned by ${esc(q.writer)}</span> ` : ""}<i>Why:</i> ${esc(q.why)}</div>` : ""}${!q.art && q.text ? `<code>${esc(q.text)}</code>` : ""}</li>`).join("")}</ul>`
        : `<div class="small muted">None.</div>`}</details>`;
    h += vrBlock(v, [e]);
    h += policyBlock(v, [e]);
    h += relBlock(v, [e], false, null, true) + inputsBlock(v, [e]);
    h += `<div style="margin-top:6px"><button type="button" class="btn small oe-vonly" data-v="${esc(e)}">Show only its firings</button></div>`;
    return h;
  }
  function wireVariants(root) {
    root.querySelectorAll("details.oe-vdet").forEach((el) => el.addEventListener("toggle", async () => {
      if (!el.open || el.dataset.done) return; el.dataset.done = "1";
      const b = el.querySelector(".oe-vbody");
      try { const v = await api("/api/events/variant?e=" + encodeURIComponent(el.dataset.v)); b.className = "oe-vbody"; b.innerHTML = variantBody(v);
        { const ru = v.class && v.class.reuse, sm = el.querySelector("summary"); if (ru && sm && !sm.querySelector(".oe-vreuse")) { const r = document.createElement("span"); r.className = "oe-vreuse muted"; r.append(` verdict recycled from the run at ${new Date(ru.run * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}, runs again ${new Date(ru.next * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}`); sm.append(r); } }
        const c = v.class, s = el.querySelector(".oe-vlab"); if (s && c) s.innerHTML = c.label === "pending" ? pendBadge(c) : c.label === "unreviewed" ? unrevBadge(c) : `<span class="note-v v-${vcls(c.label)}">${esc(c.label)}</span>${rcy(c.reuse)}`; }
      catch (e) { b.textContent = e.message || e; delete el.dataset.done; }
    }));
  }

  async function openDetail(x) {
    document.querySelector(".oe-back")?.remove();
    const X = window.__oeExtra || {}, c = X.classes?.[x.eid], n = X.notes?.[x.eid];
    const [, , askKind, pivKind] = kindOf(x.type);
    const back = document.createElement("div"); back.className = "modal-back oe-back";
    const close = () => { back.remove(); document.removeEventListener("keydown", onKey, true); removeEventListener("hashchange", close); };
    const onKey = (e) => { if (e.key === "Escape" && !document.querySelector(".askdlg-scrim, dialog[open]")) close(); };
    document.addEventListener("keydown", onKey, true); addEventListener("hashchange", close);
    const verdictHtml = (c || n) ? `<div class="oe-verdict">
        ${c?.label === "pending" ? `<div>${vdT(x.eid, pendBadge(c))}<div class="small muted">${esc(pendTitle(c.pending))}</div></div>` : c?.label === "unreviewed" ? `<div>${vdT(x.eid, unrevBadge(c))}</div>` : c ? `<div>${vdT(x.eid, `<span class="note-v v-${vcls(c.label)}">${esc(c.label)}</span>`)}${rcy(c.reuse)} <span class="small muted">AI classification · confidence ${Math.round((c.confidence || 0) * 100)}%</span> ${c.pending ? pendBadge(c) : ""}
          ${c.owner && window.relUi?.ownerHtml ? `<div>${window.relUi.ownerHtml(c)}</div>` : ""}
          ${c.reason ? `<div class="small">${/^Decision model:/.test(c.reason) ? "" : aiFlare({ model: String(c.model || "").split(" + ").pop(), via: "event reviewer", at: c.at ? new Date(c.at * 1000).toISOString() : "" }) + " "}${window.relUi?.reasonHtml ? window.relUi.reasonHtml(c.reason, c.sources) : esc(c.reason)}</div>` : ""}
          ${window.relUi?.sourcesHtml ? window.relUi.sourcesHtml(c.sources) : ""}${window.relUi?.iocsHtml ? window.relUi.iocsHtml(c.iocs, c.sources) : ""}</div>` : ""}
        ${n ? `<div style="margin-top:6px"><span class="note-v v-${vcls(n.verdict)}">📝 ${esc(n.verdict || "note")}</span> <span class="small muted">research note${n.priority ? " · priority " + esc(n.priority) : ""}</span>
          ${n.summary ? `<div class="small"><b>${esc(n.summary)}</b></div>` : ""}</div>` : ""}</div>` : "";
    const advHtml = X.advice?.[x.eid] && window.relUi?.adviceDetails ? window.relUi.adviceDetails(X.advice[x.eid]) : "";
    const extraHtml = researchHtml(x.eid, X);
    const mb = (role, m, cls) => m ? `<span class="oe-ai ${cls || ""}" title="${esc(role)}: ${esc(m)}"><span class="oe-ai-r">${esc(role)}</span>${esc(String(m).replace(/^.*[:/]/, ""))}</span>` : "";
    const aiBadges = [mb("classified by", c?.model), mb("researched by", n?.model, "rs")].filter(Boolean).join("");
    back.innerHTML = `<div class="modal oe-modal" role="dialog" aria-label="Event detail">
      <div class="oe-head"><div style="flex:1;min-width:0"><div class="oe-title">${linkifyIps(x.label)}</div>
        <div class="small muted">${badge(x.sev || "low")} ${esc(kindOf(x.type)[1] || x.type)} · first occurred ${occ(x.et0, x.first_seen)} · last occurred ${occ(x.et1, x.last_seen)} · ${x.rangeOnly && !x.n ? `<span title="This row comes only from the time range's own report: the review job has not stored it as an event, so there is no firing history">not in the event store (this time range only)</span>` : `seen ${x.n}×`}${x.repeats > 1 ? ` · <span class="oe-var" title="Same condition, but the numbers in the text differ between reports (counts, ports, bytes). Each firing below is tagged with its variant.">${x.repeats} variants</span>` : ""}</div></div>
        <div class="oe-tools">${noteBtn(x.eid)}${askBtn(askKind, x.label, itemOf(x))}${pivBtn(pivKind, pivItem(x))}
          ${x.link ? `<a class="small" href="${esc(x.link)}" title="Open the page this event comes from">open source ↗</a>` : ""}
          <button type="button" class="oe-x" aria-label="Close">✕</button></div></div>
      ${aiBadges ? `<div class="oe-ais">${aiBadges}</div>` : ""}
      ${verdictHtml}
      ${advHtml}
      ${extraHtml}
      <div class="oe-sum"></div>
      <div class="oe-body"><div class="loading">Loading…</div></div></div>`;
    document.body.appendChild(back);
    back.onclick = (e) => { if (e.target === back || e.target.closest(".oe-x")) close(); };
    let d;
    try { d = await api("/api/events/detail?e=" + encodeURIComponent(x.eid)); }
    catch (e) { back.querySelector(".oe-body").innerHTML = `<div class="empty">${esc(e.message || e)}</div>`; return; }
    if (!back.isConnected) return;
    { const all = [...new Set([x.eid, ...Object.keys(d.by_event || {}), ...(d.fires || []).map((f) => f.eid)])];
      back.querySelector(".oe-sum").innerHTML = `<div class="oe-sumh small muted">All firings${all.length > 1 ? ` and variants (${all.length})` : ""} together</div>${relBlock(d, all, false)}${inputsBlock(d, all)}`; }
    back.querySelector(".oe-body").innerHTML = `${kidsHtml(x)}<h4>When it fired (${(d.fires || []).length || (d.occurrences || []).length}${(d.fires || []).length >= 1000 ? "+" : ""})</h4>${firesHtml(d, x)}`;
    wireKids(back, x); wireVariants(back);
    back.addEventListener("click", (e) => { const b = e.target.closest(".oe-vonly"); if (!b) return;
      const on = !b.classList.contains("on"), box = b.closest(".oe-body, .oe-kid-b") || back;
      box.querySelectorAll(".oe-vonly").forEach((c) => { const me = c === b && on; c.classList.toggle("on", me); c.textContent = me ? "Show all firings" : "Show only its firings"; });
      box.querySelectorAll(".oe-vdet").forEach((c) => c.classList.toggle("on", on && c.dataset.v === b.dataset.v));
      box.querySelectorAll(".oe-fire[data-v]").forEach((f) => { f.style.display = on && f.dataset.v !== b.dataset.v ? "none" : ""; }); });
  }

  // the header time range as /api/events/open bounds; a range that ends within 45 min of now is open-ended (up to now)
  const winQ = () => { const R = S.range; if (!R?.start) return ""; const s = Date.parse(R.start) / 1000, e = Date.parse(R.end) / 1000;
    return `&since=${Math.floor(s)}${e && Date.now() / 1000 - e > 2700 ? `&until=${Math.ceil(e)}` : ""}`; };
  window.oeWinQ = winQ;
  async function paintCount() {
    try { const r = await api("/api/events/open?limit=0" + winQ()); const n = r.total || 0;
      document.querySelectorAll(".oe-count").forEach((e) => { e.textContent = n > 999 ? "999+" : n; e.style.display = n ? "" : "none"; }); } catch (_) { /* logged out */ }
  }
  window.oePaintCount = paintCount;
  window.oeOpenDetail = openDetail;  // the Alerts page opens its rows in the same window
  // Posture rows open in the same window: look the row's event up in the store (first candidate id found) with its
  // extras; a row with no stored event still opens, from the fallback row the page passes
  window.oeOpenEvent = async (ids, fb) => {
    let r = {};
    try { r = await api("/api/events/one?" + ids.filter(Boolean).map((e) => "e=" + encodeURIComponent(e)).join("&")); } catch (_) { /* fall back */ }
    const x = r.event ? { ...r.event, et0: r.event.et0 || fb?.et0, et1: r.event.et1 || fb?.et1 } : (fb && { n: 0, repeats: 1, members: [], ips: [], acks: [], ...fb });
    if (!x || !x.eid) return;
    const X = (window.__oeExtra = window.__oeExtra || {});
    for (const [k, v] of Object.entries(r.extra || {})) if (v && typeof v === "object" && !Array.isArray(v)) X[k] = { ...(X[k] || {}), ...v };
    S.corr = S.corr || {}; S.corr.events = S.corr.events || {}; S.corr.unotes = { ...(S.corr.unotes || {}), ...(r.extra?.unotes || {}) };
    if (!S.corr.events[x.eid]) S.corr.events[x.eid] = { label: x.label, type: x.type };
    window.__oeMembers = { ...(window.__oeMembers || {}), [x.eid]: x.members || [] };
    openDetail(x);
  };
  setInterval(paintCount, 120000); paintCount();

  V.events = async (el) => {
    el.innerHTML = `<div class="loading">Loading…</div>`;
    let r; try { r = await api("/api/events/open?limit=5000" + winQ()); } catch (e) { el.innerHTML = `<div class="empty">${esc(e.message || e)}</div>`; return; }
    window.__oeExtra = r.extra || {};
    S.corr = S.corr || {}; S.corr.events = S.corr.events || {}; S.corr.unotes = { ...(S.corr.unotes || {}), ...(window.__oeExtra.unotes || {}) };
    for (const x of r.events) if (!S.corr.events[x.eid]) S.corr.events[x.eid] = { label: x.label, type: x.type };  // the notes popover reads the event label from here
    window.__oeMembers = Object.fromEntries(r.events.map((x) => [x.eid, x.members || []]));
    el.innerHTML = "";
    const f = OE.f, c = r.counts || {};
    const qv = (/[?&]v=([a-z]*)/.exec(String(globalThis.location?.hash || "")) || [])[1] ?? null; if (qv != null && f._qv !== qv) { f.v = qv; f._qv = qv; }
    // AI label of a row: the event reviewer's label, "pending" (its correlated group has not settled yet) or "unreviewed"
    const vOf = (x) => { const cl = window.__oeExtra?.classes?.[x.eid]; return cl?.label === "pending" ? "pending" : cl?.label || "unreviewed"; };
    const vc = {}; for (const x of r.events) vc[vOf(x)] = (vc[vOf(x)] || 0) + 1;
    const rows = r.events.filter((x) => (!f.type || x.type === f.type) && (!f.sev || (x.sev || "").toLowerCase() === f.sev) && (!f.v || vOf(x) === f.v));
    el.insertAdjacentHTML("beforeend", `<div class="muted small">${S.range?.start ? `<b>${esc(ft(S.range.start))} – ${Date.now() - Date.parse(S.range.end) > 2700e3 ? esc(ft(S.range.end)) : "now"}</b> (header time range 🕒): ` : ""}events nobody has checked off yet that happened in this time range (any firing of any variant inside it). An event stays open until someone accepts it (checks it off); pick a longer range in the header to see older ones. Fix-list items (vulnerabilities / misconfigurations) are not listed here: they are on the <a href="#/issues">Fix list</a>. Watcher alerts are not listed or counted here either: they are on <a href="#/alerts">Alerts</a>, and most of them also show up here as their own event (endpoint finding, IDS event, threat-intel hit, admin session). Repeats of one condition are collapsed into one row (unlike <a href="#/posture">Posture</a>, which lists what happened in the selected time range, row by row). Click a row for every occurrence and its related events.</div>`);
    el.insertAdjacentHTML("beforeend", kpis([["Open events", fn(+r.total || 0)], ...TYPES.map(([t, name]) => [esc(name.replace(/ \(.*/, "")), fn(+c[t] || 0)]),
      ["Pending review", `<a href="javascript:void 0" class="oe-pend-kpi" title="Events whose correlated group has not settled yet: the event reviewer labels the group once it has">${fn(vc.pending || 0)}</a>`]]));
    const bar = document.createElement("div"); bar.className = "fchips";
    bar.innerHTML = `<select id="oeT"><option value="">All types</option>${TYPES.map(([t, n]) => `<option value="${t}" ${f.type === t ? "selected" : ""}>${esc(n.replace(/ \(.*/, ""))}${c[t] ? " (" + c[t] + ")" : ""}</option>`).join("")}</select> ` +
      `<select id="oeS"><option value="">Any severity</option>${["high", "medium", "low"].map((s) => `<option ${f.sev === s ? "selected" : ""}>${s}</option>`).join("")}</select> ` +
      `<select id="oeV"><option value="">Any AI label</option>${[["suspicious", "Suspicious"], ["benign", "Benign"], ["expected", "Expected"], ["pending", "Pending review"], ["unreviewed", "Not reviewed"]].map(([v, n]) => `<option value="${v}" ${f.v === v ? "selected" : ""}>${n}${vc[v] ? " (" + vc[v] + ")" : ""}</option>`).join("")}</select>`;
    el.appendChild(bar);
    bar.querySelector("#oeT").onchange = (e) => { f.type = e.target.value; V.events(el); };
    bar.querySelector("#oeS").onchange = (e) => { f.sev = e.target.value; V.events(el); };
    bar.querySelector("#oeV").onchange = (e) => { f.v = e.target.value; V.events(el); };
    el.querySelector?.(".oe-pend-kpi")?.addEventListener("click", () => { f.v = "pending"; V.events(el); });
    // every event type keeps its card, empty or not (only the type filter narrows the cards shown), so the page layout
    // does not jump around as events are checked off
    for (const [t, name, askKind, pivKind] of TYPES) {
      if (f.type && f.type !== t) continue;
      const list = rows.filter((x) => x.type === t);
      const empty = c[t] ? "Nothing open of this type matches the severity / AI label filter." : "Nothing open — everything is checked off.";
      const cd = card(`${esc(name)} (${list.length} open)`, list.length ? table(null, colsFor(t, askKind, pivKind), list,
        { filter: true, sort: "sev", dir: 1, onclick: openDetail }) : `<div class="empty">${empty}</div>`);
      if (cd.dataset) cd.dataset.auto = list.length ? "open" : "closed";  // cards.js: boxes with open events start expanded, empty ones collapsed
      el.appendChild(cd);
    }
  };
})();
