// Weekly grading of the Elasticsearch planner (admin). Data: GET /api/esqgrade, answers: POST /api/esqgrade {action: "save"}.
(() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const api = async (p) => { const r = await fetch(p, { headers: { "X-Netmon": "1" } }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j; };
  const post = async (body) => { const r = await fetch("/api/esqgrade", { method: "POST", headers: { "Content-Type": "application/json", "X-Netmon": "1" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j; };
  const list = document.getElementById("g-list"), kpiBox = document.getElementById("g-kpis"), weekEl = document.getElementById("g-week");
  const num = (v) => esc(Number(v) || 0);
  const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "");
  const qText = (q) => { const o = { ...q }; delete o.source; return `${q.source || ""} ${JSON.stringify(o)}`; };
  const hits = (s) => (s.error ? `<span class="g-err">refused: ${esc(s.error)}</span>` : s.total == null ? `<span class="g-err">no result</span>`
    : s.total ? `<span>${Number(s.total).toLocaleString()} hits</span>` : `<span class="g-zero">0 hits</span>`);
  const who = (s) => (s.writer === "syn" ? "Syn standard look-up" : s.planner ? `planner (${s.writer})` : s.writer ? `reviewer (${s.writer})` : "");
  const searchesHtml = (ss) => (ss || []).map((s, n) => `<div class="g-q"><div><b>${n + 1}.</b> ${esc(s.why || "(no why)")} <span class="small muted">· ${esc(who(s))}</span></div>
      <code>${esc(qText(s.query || {}))}</code><div class="g-hits">${hits(s)}</div></div>`).join("") || `<div class="small muted">No searches.</div>`;
  const verdictHtml = (v, title) => v ? `<div class="small muted">${esc(title)}</div><div class="g-verdict"><span class="g-lab ${esc(v.label)}">${esc(v.label || "no label")}</span>${v.confidence != null || v.conf != null ? ` · confidence ${Number(v.confidence ?? v.conf).toFixed(2)}` : ""}${v.model ? ` · ${esc(v.model)}` : ""}\n${esc(v.reason || "")}</div>` : "";

  function kpis(weeks) {
    const w = weeks[weeks.length - 1] || {};
    const pct = (v) => (v == null ? "–" : esc(Number(v)) + "%");
    const tr = weeks.slice(-8).map((x) => `${x.week.slice(5)} ${x.right_search_pct ?? "–"}/${x.same_call_pct ?? "–"}`).join(" · ");
    kpiBox.innerHTML = `<div class="g-kpi"><span class="small muted">Right search (this week)</span><b>${pct(w.right_search_pct)}</b></div>
      <div class="g-kpi"><span class="small muted">Same call (this week)</span><b>${pct(w.same_call_pct)}</b></div>
      <div class="g-kpi"><span class="small muted">Graded</span><b>${num(w.graded)} / ${num((w.items || 0) - (w.replay || 0))}</b></div>
      <div class="g-kpi"><span class="small muted">Replay: with searches right</span><b>${num(w.with)} / ${num((w.with || 0) + (w.without || 0) + (w.neither || 0))}</b></div>
      <div class="small muted" style="flex-basis:100%">Weeks (right search % / same call %): ${esc(tr) || "none yet"}</div>`;
  }

  function buttons(name, opts, cur) {
    return `<div>${opts.map(([v, t]) => `<button type="button" class="g-btn ${esc(v)}${cur === v ? " on" : ""}" data-k="${esc(name)}" data-v="${esc(v)}">${esc(t)}</button>`).join("")}</div>`;
  }

  function render(it, box, summary) {
    const d = it.data || {}, ev = d.event || {};
    const ans = { place: it.place, missed: it.missed, same: it.same, better: it.better };
    if (it.kind === "replay") {
      box.innerHTML = `<div class="g-body"><div class="small muted">${esc(ev.type || "")} · ${esc(it.eid)}</div>
        <div class="g-cols"><div>${verdictHtml(d.with, "WITH the searches")}<div class="small muted">Searches it ran</div>${searchesHtml(d.with && d.with.searches)}</div>
        <div>${verdictHtml(d.without, "WITHOUT searches")}</div></div>
        ${d.truth ? `<div class="small">Your earlier verdict on this event: <b>${esc(d.truth)}</b></div>` : ""}
        <div class="g-ask">Which verdict is right?</div>${buttons("better", [["with", "With searches"], ["without", "Without"], ["neither", "Neither"]], ans.better)}
        <div class="g-ask">Anything the searches missed? (optional)</div><textarea class="g-missed" rows="2">${esc(ans.missed)}</textarea>
        <div class="small muted g-msg">${it.at ? "saved " + esc(when(it.at)) : ""}</div></div>`;
    } else {
      box.innerHTML = `<div class="g-body"><div class="small muted">${esc(ev.type || "")} · ${esc(ev.sev || "")} · ${esc(when(ev.t0))}</div>
        <div style="margin:6px 0">${esc(ev.label || it.eid)}</div>
        <div class="small muted">Searches (with what they found)</div>${searchesHtml(d.searches)}
        ${verdictHtml(d.verdict, "Event reviewer's verdict")}
        <div class="g-ask">Did it look in the right place?</div>${buttons("place", [["up", "👍 Yes"], ["down", "👎 No"]], ans.place)}
        <div class="g-ask">What did it miss? (optional)</div><textarea class="g-missed" rows="2" placeholder="e.g. should have checked DNS for that host">${esc(ans.missed)}</textarea>
        <div class="g-ask">Would you make the same call with these results?</div>${buttons("same", [["yes", "Yes"], ["no", "No"], ["unsure", "Not sure"]], ans.same)}
        <div class="small muted g-msg">${it.at ? "saved " + esc(when(it.at)) : ""}</div></div>`;
    }
    const msg = box.querySelector(".g-msg");
    let timer = null;
    const save = async () => {
      msg.textContent = "saving…"; msg.style.color = "";
      try { const r = await post({ action: "save", id: it.id, ...ans }); Object.assign(it, r.item); msg.textContent = "✓ saved " + new Date().toLocaleTimeString();
        summary.querySelector(".g-st").innerHTML = '<span class="done">✓ graded</span>'; load(true); }
      catch (e) { msg.textContent = "⚠ NOT saved: " + e.message; msg.style.color = "#f87171"; }
    };
    box.querySelectorAll(".g-btn").forEach((b) => b.onclick = () => {
      const k = b.dataset.k; ans[k] = ans[k] === b.dataset.v ? null : b.dataset.v;
      box.querySelectorAll(`.g-btn[data-k="${k}"]`).forEach((x) => x.classList.toggle("on", ans[k] === x.dataset.v)); save(); });
    const ta = box.querySelector(".g-missed");
    ta.addEventListener("input", () => { ans.missed = ta.value; clearTimeout(timer); timer = setTimeout(save, 1500); });
    ta.addEventListener("blur", () => { if (timer) { clearTimeout(timer); timer = null; save(); } });
  }

  async function load(kpiOnly) {
    const d = await api("/api/esqgrade");
    kpis(d.weeks || []);
    if (kpiOnly) return;
    weekEl.textContent = `week ${d.week} · ${d.items.filter((i) => i.at).length} / ${d.items.length} graded`;
    list.textContent = d.items.length ? "" : "No planner searches in the last 7 days yet.";
    for (const it of d.items) {
      const det = document.createElement("details"); det.className = "g-item";
      const ev = (it.data || {}).event || {};
      det.innerHTML = `<summary><b>${num(it.ord)}.</b> ${esc((ev.label || it.eid).slice(0, 160))} <span class="tag">${esc(it.kind === "replay" ? "replay" : it.why)}</span> <span class="g-st small">${it.at ? '<span class="done">✓ graded</span>' : ""}</span></summary><div></div>`;
      let drawn = false;
      det.addEventListener("toggle", () => { if (det.open && !drawn) { drawn = true; render(it, det.lastElementChild, det.firstElementChild); } });
      list.appendChild(det);
    }
  }
  load().catch((e) => { list.textContent = "error: " + e.message; });
})();
