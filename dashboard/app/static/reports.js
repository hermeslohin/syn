// Reports page: build AI incident reports (background jobs), then open or download them.
// Deep links: #/reports?eid=<event id>[&eid=...]  (one event, from Open events / Posture rows)
//             #/reports?start=<ISO>&end=<ISO>       (a time range, from the Posture page)
//             #/reports?incident=1                  (the incident queue: every queued event in one report, tied together)
(() => {
  let poll = null;
  const LABELS = [["suspicious", "Suspicious"], ["needs-review", "Needs review"], ["unreviewed", "Not reviewed yet"], ["benign", "Benign"], ["expected", "Expected"]];
  const isoLocal = (t) => { const d = new Date(t); if (isNaN(d)) return ""; const p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; };
  const dur = (s) => (s == null ? "" : s < 90 ? `${Math.round(s)} s` : `${Math.round(s / 60)} min`);
  const evName = (eid) => { const e = (S.corr?.events || S.openEvents || []).find?.((x) => x.eid === eid || x.id === eid); return (e && (e.label || e.text)) || eid; };

  // List rows are built with DOM calls (textContent): report titles, errors and progress come from users and models.
  const mk = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const icon = (name) => { const i = mk("i", "ic ic-" + name); i.setAttribute("aria-hidden", "true"); return i; };
  function statusNode(r) {
    const d = mk("div");
    if (r.status === "done") { d.append(mk("span", "badge sev-low", "ready")); return d; }
    if (r.status === "error") { d.append(mk("span", "badge sev-high", "failed"), mk("div", "small muted", r.error || "")); return d; }
    const el = Math.round(Date.now() / 1000 - (r.started || r.created));
    d.append(mk("span", "badge sev-medium", r.status === "queued" ? "queued" : "building"), " ", mk("span", "small muted", dur(el)), mk("div", "small muted", r.progress || ""));
    return d;
  }
  function rowNode(r) {
    const u = r.usage || {}, o = r.opts || {}, took = r.finished && r.started ? dur(r.finished - r.started) : "", n = (o.eids || []).length;
    const href = `/api/report/file?id=${encodeURIComponent(r.id)}`;
    const meta = [ft(r.created * 1000), r.mode + (r.model ? ` (${r.model})` : ""), o.scope === "events" ? `${n} event${n === 1 ? "" : "s"}` : "time range",
      took, u.total ? `${(+u.total).toLocaleString()} tokens` : "", u.cost_usd ? `$${(+u.cost_usd).toFixed(2)}` : "", r.size ? `${Math.round(r.size / 1024)} KB` : "",
      S.me?.role === "admin" && r.user !== S.me.user ? `by ${r.user}` : ""].filter(Boolean).join(" · ");
    const row = mk("div", "rp-row"), main = mk("div", "rp-main"), act = mk("div", "rp-act");
    main.append(mk("b", "", r.title || ""), mk("div", "small muted", meta), statusNode(r));
    const link = (text, ic, url, dl) => { const a = mk("a", "rp-btn"); a.href = url; if (dl) a.setAttribute("download", ""); else { a.target = "_blank"; a.rel = "noopener"; } if (ic) a.append(icon(ic)); a.append(text); return a; };
    if (r.status === "done") act.append(link("Open", "report", href), link("Download", "download", href + "&dl=1", true));
    else if (r.status !== "error") act.append(link("Watch", "", href));
    if (r.status === "done" && r.has_flow) act.append(link("Attack Flow", "", `/api/report/afb?id=${encodeURIComponent(r.id)}`));
    const del = mk("button", "rp-btn rp-del", r.status === "queued" || r.status === "running" ? "Cancel" : "Delete"); del.type = "button"; del.dataset.id = r.id;
    act.append(del); row.append(main, act); return row;
  }
  function renderList(box, rows) {
    if (!rows.length) { box.replaceChildren(mk("div", "empty", "No reports yet. Build one above; it runs in the background and appears here.")); return; }
    const l = mk("div", "rp-list"); rows.forEach((r) => l.append(rowNode(r))); box.replaceChildren(l);
  }

  // Incident queue: events the user collected (from any event's ⊕ button) to tie together in one report.
  function renderQueue(box, q, max) {
    const head = mk("div", "small muted", q.length ? `${q.length} of ${max} events queued. Build them as one incident: Syn groups them into threads (shared hosts, IPs, domains, processes, accounts, correlation links) and the model writes one report that ties the threads together.`
      : "Empty. Add events with the ⊕ button on any event (Open events, Posture, AI review) to build one report about the whole incident.");
    const parts = [head];
    if (q.length) {
      const l = mk("div", "rp-q");
      q.forEach((x) => { const r = mk("div", "rp-qrow"); r.append(mk("b", "", "•"), mk("span", x.missing ? "muted" : "", x.missing ? `${x.eid} (no longer in the event store)` : String(x.label || x.eid).slice(0, 220)));
        const rm = mk("button", "rp-btn rp-qrm", "Remove"); rm.type = "button"; rm.dataset.eid = x.eid; r.append(rm); l.append(r); });
      const act = mk("div", "actions"), go = mk("a", "rp-btn primary"); go.href = "#/reports?incident=1"; go.append(icon("report"), "Build incident report (" + q.length + ")");
      const clr = mk("button", "rp-btn rp-qclr", "Clear queue"); clr.type = "button"; act.append(go, clr); parts.push(l, act);
    }
    box.replaceChildren(...parts);
  }

  async function refreshList(el) {
    const box = el.querySelector("#rpList"); if (!box || !document.body.contains(box)) { clearInterval(poll); poll = null; return; }
    try {
      const d = await api("/api/reports");
      renderList(box, d.reports || []);
      const busy = (d.reports || []).some((r) => r.status === "queued" || r.status === "running");
      if (busy && !poll) poll = setInterval(() => refreshList(el), 4000);
      if (!busy && poll) { clearInterval(poll); poll = null; }
    } catch (e) { box.replaceChildren(mk("div", "empty", "Could not load reports: " + e.message)); }
  }

  V.reports = async (el) => {
    if (poll) { clearInterval(poll); poll = null; }
    el.innerHTML = `<h1>Reports</h1><div class="sub">Build an AI-written incident report: Syn gathers the events in scope with their AI verdicts, research notes, the events the correlation linked to them, and the Elasticsearch, Velociraptor and web look-ups already made; the chosen model can run its own extra searches before it writes. Reports build in the background (a few minutes) - leave this page and come back, then open or download them.</div>`;
    if (!["admin", "defender"].includes(S.me?.role)) { const c = mk("div", "card"); c.append(mk("div", "empty", "Only an admin or defender can build reports.")); el.append(c); return; }
    const q = hq(), fromQueue = q.get("incident") === "1";
    let eids = q.getAll("eid").filter(Boolean);
    let meta;
    const fail = (t) => { const c = mk("div", "card"); c.append(mk("div", "empty", t)); el.append(c); };
    try { meta = await api("/api/reports" + (eids.length ? "?" + eids.map((e) => "eid=" + encodeURIComponent(e)).join("&") : "")); } catch (e) { fail(e.message); return; }
    if (fromQueue) { eids = (meta.queue || []).filter((x) => !x.missing).map((x) => x.eid); meta.labels = Object.fromEntries((meta.queue || []).map((x) => [x.eid, x.label])); }
    const qc = card("Incident queue", `<div id="rpQueue"></div>`, "span"); el.appendChild(qc);
    renderQueue(qc.querySelector("#rpQueue"), meta.queue || [], meta.queue_max || 25);
    qc.addEventListener("click", async (e) => {
      const rm = e.target.closest(".rp-qrm"), clr = e.target.closest(".rp-qclr"); if (!rm && !clr) return;
      if (clr && !confirm("Remove every event from the incident queue?")) return;
      try { const d = await apiPost("/api/reports", clr ? { action: "queue_clear" } : { action: "queue_remove", eid: rm.dataset.eid }); renderQueue(qc.querySelector("#rpQueue"), d.queue || [], meta.queue_max || 25); window.updQueueBadge?.(d.queue.length); }
      catch (err) { alert(err.message); }
    });
    window.updQueueBadge?.((meta.queue || []).length);
    const M = meta.models || {}, rng = S.range || {};
    const start = q.get("start") || rng.start || new Date(Date.now() - 864e5).toISOString(), end = q.get("end") || rng.end || new Date().toISOString();
    const mOpt = (k, t, hint) => `<label class="rp-radio${M[k]?.ok ? "" : " dis"}"><input type="radio" name="rpMode" value="${k}"${M[k]?.ok ? "" : " disabled"}> <b>${t}</b> <span class="small muted">${M[k]?.ok ? esc(M[k].model) : esc(M[k]?.error || "not configured")} - ${hint}</span></label>`;
    const chk = (name, val, label, on) => `<label class="rp-chk"><input type="checkbox" name="${name}" value="${esc(val)}"${on ? " checked" : ""}> ${esc(label)}</label>`;
    const b = card("New report", `<form id="rpForm" class="rp-form" autocomplete="off">
      <fieldset><legend>Scope</legend>
        <label class="rp-radio"><input type="radio" name="rpScope" value="range"${eids.length ? "" : " checked"}> Time range</label>
        <label class="rp-radio"><input type="radio" name="rpScope" value="events"${eids.length ? " checked" : ""}${eids.length ? "" : " disabled"}> ${fromQueue ? `Incident: the ${eids.length} queued events, tied together` : `Selected event${eids.length === 1 ? "" : "s"}${eids.length ? ` (${eids.length})` : " (open one from Open events or Posture, or build the incident queue)"}`}</label>
        <div class="rp-ev"${eids.length ? "" : " hidden"}>${eids.map((e) => `<div class="chip mono small" title="${esc(e)}">${esc(String((meta.labels || {})[e] || evName(e)).slice(0, 200))}</div>`).join("")}${eids.length && !fromQueue ? `<button type="button" class="rp-btn rp-qadd">⊕ Add ${eids.length === 1 ? "this event" : "these events"} to the incident queue</button>` : ""}</div>
        <div class="rp-range form-grid"><label>From</label><input type="datetime-local" name="start" value="${isoLocal(start)}"><label>To</label><input type="datetime-local" name="end" value="${isoLocal(end)}">
          <label>Device</label><input name="device" placeholder="optional: IP, MAC or host name"></div>
        <div class="rp-range"><div class="small muted" style="margin:6px 0 2px">Include events whose AI verdict is</div><div class="rp-chks">${LABELS.map(([k, t]) => chk("labels", k, t, ["suspicious", "needs-review", "unreviewed"].includes(k))).join("")}</div>
          <div class="form-grid" style="margin-top:6px"><label>Min. severity</label><select name="min_sev"><option value="low">low and up</option><option value="medium">medium and up</option><option value="high">high only</option></select>
          <label>Max. events</label><input type="number" name="max_events" min="1" max="150" value="40"></div></div>
        ${chk("correlated", "1", "Include correlated events (pairs the correlation linked)", true)}
      </fieldset>
      <fieldset><legend>Analyst model</legend>${mOpt("reviewer", "Reviewer", "fast, local")}${mOpt("researcher", "Researcher", "deeper, larger context")}
        <div class="form-grid" style="margin-top:6px"><label>Extra ES searches</label><input type="number" name="es_max" min="0" max="25" value="8"${M.es_allowed ? "" : " disabled title=\"Elasticsearch for Ask AI is switched off (AI pipeline configuration)\""}>
        <label>Web look-ups</label><input type="number" name="web_max" min="0" max="15" value="${M.web_allowed ? 4 : 0}"${M.web_allowed ? "" : " disabled title=\"Web research is switched off for the researcher (AI pipeline configuration)\""}>
        <label>Audience</label><select name="audience"><option value="technical">Technical (defender)</option><option value="executive">Executive (plain language)</option></select></div></fieldset>
      <fieldset><legend>Contents</legend><div class="small muted">Sections the model writes</div><div class="rp-chks">${Object.entries(meta.sections || {}).map(([k, t]) => chk("sections", k, t, true)).join("")}</div>
        <div class="small muted" style="margin-top:6px">Appendices (raw data)</div><div class="rp-chks">${Object.entries(meta.appendices || {}).map(([k, t]) => chk("appendices", k, t, true)).join("")}</div></fieldset>
      <fieldset><legend>Details</legend><div class="form-grid"><label>Title</label><input name="title" maxlength="120" placeholder="automatic"></div>
        <textarea name="notes" maxlength="1500" rows="3" placeholder="optional focus for the analyst, e.g. 'focus on the laptop's traffic to example.com'"></textarea></fieldset>
      <div class="actions"><button type="submit" class="primary"><i class="ic ic-report" aria-hidden="true"></i>Build report</button><span class="small rp-msg"></span></div></form>`, "span");
    el.appendChild(b);
    const lc = card("Reports", `<div id="rpList"><div class="loading inline">loading…</div></div>`, "span"); el.appendChild(lc);
    const f = b.querySelector("#rpForm"), F = (n) => f.elements.namedItem(n);
    const firstOk = ["reviewer", "researcher"].find((k) => M[k]?.ok); if (firstOk) f.querySelector(`input[name=rpMode][value=${firstOk}]`).checked = true;
    const sync = () => { const ev = F("rpScope").value === "events"; f.querySelectorAll(".rp-range").forEach((x) => { x.hidden = ev; }); f.querySelector(".rp-ev").hidden = !ev; };
    f.querySelectorAll("input[name=rpScope]").forEach((r) => { r.onchange = sync; }); sync();
    f.querySelector(".rp-qadd")?.addEventListener("click", async (e) => {
      const btn = e.currentTarget; btn.disabled = true; let d;
      try { for (const x of eids) d = await apiPost("/api/reports", { action: "queue_add", eid: x }); renderQueue(qc.querySelector("#rpQueue"), d.queue || [], meta.queue_max || 25); window.updQueueBadge?.(d.queue.length); btn.textContent = "✓ in the incident queue"; }
      catch (err) { btn.disabled = false; alert(err.message); }
    });
    f.onsubmit = async (ev) => {
      ev.preventDefault();
      const msg = f.querySelector(".rp-msg"), btn = f.querySelector("button[type=submit]"), all = (n) => [...f.querySelectorAll(`input[name=${n}]:checked`)].map((x) => x.value);
      const byEv = F("rpScope").value === "events", s = new Date(F("start").value), e2 = new Date(F("end").value);
      if (!f.querySelector("input[name=rpMode]:checked")) { msg.textContent = "no analyst model is available"; return; }
      const body = { action: "start", mode: f.querySelector("input[name=rpMode]:checked").value, title: F("title").value, notes: F("notes").value,
        correlated: F("correlated").checked, sections: all("sections"), appendices: all("appendices"), audience: F("audience").value,
        es_max: F("es_max").disabled ? 0 : +F("es_max").value, web_max: F("web_max").disabled ? 0 : +F("web_max").value };
      if (byEv) body.eids = eids;
      else Object.assign(body, { start: isNaN(s) ? "" : s.toISOString(), end: isNaN(e2) ? "" : e2.toISOString(), device: F("device").value, labels: all("labels"), min_sev: F("min_sev").value, max_events: +F("max_events").value });
      btn.disabled = true; msg.textContent = "starting…";
      try { await apiPost("/api/reports", body); msg.textContent = "started - it appears below and builds in the background";
        if (byEv && fromQueue) { const d = await apiPost("/api/reports", { action: "queue_clear" }); renderQueue(qc.querySelector("#rpQueue"), d.queue || [], meta.queue_max || 25); window.updQueueBadge?.(0); } refreshList(el); lc.scrollIntoView({ block: "start", behavior: "smooth" }); }
      catch (err) { msg.textContent = "error: " + (err.message || err); }
      finally { btn.disabled = false; }
    };
    lc.addEventListener("click", async (e) => {
      const d = e.target.closest(".rp-del"); if (!d) return;
      if (!confirm(d.textContent === "Cancel" ? "Stop building this report?" : "Delete this report?")) return;
      d.disabled = true;
      try { await apiPost("/api/reports", { action: "delete", id: d.dataset.id }); } catch (err) { alert(err.message); }
      setTimeout(() => refreshList(el), d.textContent === "Cancel" ? 1500 : 0);
    });
    refreshList(el);
  };

  // ⊕ next to the report icon: queue this event for a multi-event incident report.
  window.queueBtn = (eid) => (eid && S.me && ["admin", "defender"].includes(S.me.role)
    ? `<button type="button" class="rep-ic rep-qb" data-eid="${esc(eid)}" title="Add to the incident queue (tie several events into one report)" aria-label="Add to the incident queue">⊕</button>` : "");
  window.updQueueBadge = (n) => { const a = document.querySelector('nav a[data-r="reports"]'); if (!a) return; let b = a.querySelector(".rp-qn");
    if (!n) { b?.remove(); return; } if (!b) { b = mk("span", "rp-qn"); a.append(b); } b.textContent = String(n); b.title = `${n} event${n === 1 ? "" : "s"} in the incident queue`; };
  document.addEventListener("click", async (e) => {
    const b = e.target.closest?.(".rep-qb"); if (!b) return;
    e.preventDefault(); e.stopPropagation(); b.disabled = true;
    try { const d = await apiPost("/api/reports", { action: "queue_add", eid: b.dataset.eid }); b.textContent = "✓"; b.title = `In the incident queue (${d.queue.length}) - build it on Reports`; window.updQueueBadge(d.queue.length); }
    catch (err) { b.disabled = false; alert(err.message); }
  }, true);

  // Small gold report icon for event rows (Open events, Posture): opens the builder for that one event.
  window.reportBtn = (eid) => (eid && S.me && ["admin", "defender"].includes(S.me.role)
    ? `<a class="rep-ic" href="#/reports?eid=${encodeURIComponent(eid)}" title="Build an incident report about this event" aria-label="Build an incident report about this event"><i class="ic ic-report" aria-hidden="true"></i></a>` : "");
})();
