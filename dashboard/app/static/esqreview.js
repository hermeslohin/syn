// Elasticsearch planning review (admin): mark the teachers' searches, add your own (run live), notes. Data: /api/esqreview.
(() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const api = async (p) => { const r = await fetch(p, { headers: { "X-Netmon": "1" } }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j; };
  const post = async (body) => { const r = await fetch("/api/esqreview", { method: "POST", headers: { "Content-Type": "application/json", "X-Netmon": "1" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j; };
  const list = document.getElementById("eq-list"), count = document.getElementById("eq-count");
  const SRC = { gemma26b: "Teacher: Gemma 4 26B", "gpt-oss-120b": "Teacher: gpt-oss-120b", student: "syn-esquery-flash" };
  const resText = (r) => {
    if (!r) return "";
    if (r.error) return "refused: " + r.error;
    const parts = [`${Number(r.total ?? 0).toLocaleString()} hits`];
    if (r.stats) parts.push("stats " + JSON.stringify(r.stats));
    if (r.top) parts.push("top " + r.top.slice(0, 6).map((t) => `${t.value} (${t.count})`).join(", "));
    if (r.histogram) parts.push(`histogram: ${r.histogram.active}/${r.histogram.buckets} active${r.histogram.gap_cv != null ? ", gap_cv " + r.histogram.gap_cv : ""}${r.histogram.continuous ? ", continuous" : ""}`);
    if (r.docs) parts.push(r.docs.slice(0, 2).join("\n"));
    if (r.result) parts.push(r.result.slice(0, 600));
    return parts.join("\n");
  };
  const qBody = (q) => { const o = { ...q }; delete o.why; return JSON.stringify(o); };

  function render(it, box) {
    let schedule = () => {};
    const marks = { ...it.marks }, mine = [...it.mine], sug = it.suggest || {};
    box.innerHTML = `<div class="eq-body">
      <details><summary class="small">Event and notes the planner saw</summary><div class="eq-prompt"></div></details>
      ${it.hermes ? `<div class="eq-hermes small"><b>Hermes's notes</b> (not training data)\n${esc(it.hermes)}</div>` : ""}
      <div class="eq-plans"></div>
      <div class="eq-src">Your searches (training data)</div><div class="eq-mine"></div>
      <div class="eq-form small" style="margin-top:6px">
        <div class="small muted">Describe in plain English what to look for - Syn writes the search for you:</div>
        <textarea class="f-ask" rows="2" placeholder="e.g. the process on this host that made this change around this time"></textarea>
        <div style="margin:4px 0 8px"><button type="button" class="f-tr">Write the search</button> <span class="f-trmsg small muted"></span></div>
        <select class="f-src"><option>zeek</option><option>suricata</option><option>detections</option><option>endpoint</option><option>auth</option></select>
        <div class="small muted" style="margin:4px 0">Search (JSON, without source / why), e.g. {"match": {"source.ip": "10.0.0.5"}, "group_by": "destination.port", "metrics": {"distinct": ["destination.ip"]}}</div>
        <textarea class="f-q" rows="3" spellcheck="false">{}</textarea>
        <div class="small muted" style="margin:4px 0">Why (plain English: the hypothesis and what a result would show)</div>
        <textarea class="f-why" rows="2"></textarea>
        <div style="margin-top:5px"><button type="button" class="f-run">Run</button> <button type="button" class="f-add">Add to my searches</button> <span class="f-msg small muted"></span></div>
        <pre class="f-out eq-res"></pre>
      </div>
      <div class="eq-src">Your note on this event (optional, training data)</div>
      <textarea class="f-note" rows="2" style="width:100%;box-sizing:border-box">${esc(it.note)}</textarea>
      <div style="margin-top:6px"><button type="button" class="f-save">Save now</button> <span class="f-saved small muted">${it.at ? "saved " + new Date(it.at * 1000).toLocaleString() + (it.by ? " by " + esc(it.by) : "") : "not reviewed yet"}</span></div>
    </div>`;
    api("/api/esqreview?id=" + encodeURIComponent(it.id)).then((full) => { box.querySelector(".eq-prompt").textContent = full.prompt; }).catch(() => {});
    const plans = box.querySelector(".eq-plans");
    if (Object.keys(it.suggest || {}).length) {
      const acc = document.createElement("button"); acc.type = "button"; acc.className = "eq-btn"; acc.style.cssText = "font-size:13px;margin:4px 0";
      acc.textContent = "✓ Accept all of Hermes's thumbs on this event";
      acc.onclick = () => { plans.querySelectorAll(".eq-q[data-sug]").forEach((d) => { const v = d.dataset.sug; const b = v && d.querySelector(`.eq-btn[data-v="${v}"]`); if (b && !b.classList.contains("on-" + v)) b.click(); }); acc.textContent = "✓ Accepted"; };
      plans.before(acc);
    }
    for (const p of it.plans) {
      plans.insertAdjacentHTML("beforeend", `<div class="eq-src">${esc(SRC[p.source] || p.source)} · ${p.queries.length} searches</div>`);
      p.queries.forEach((q, n) => {
        const k = `${p.source}:${n}`, r = (p.results || [])[n];
        const d = document.createElement("div"); d.className = "eq-q";
        d.innerHTML = `<div style="display:flex;gap:8px;align-items:flex-start"><div style="flex:1"><div class="eq-why"><b>Why:</b> ${esc(q.why || "(none)")}${sug[k] ? ` <span class="small" style="color:#a78bfa">· Hermes suggests ${sug[k] === "up" ? "👍" : "👎"}</span>` : ""}</div>
          <code>${esc(q.source)} ${esc(qBody(q))}</code><div class="eq-res">${esc(resText(r))}</div></div>
          <div style="white-space:nowrap"><button type="button" class="eq-btn" data-v="up" title="Good search">👍</button> <button type="button" class="eq-btn" data-v="down" title="Bad search">👎</button></div></div>`;
        d.dataset.sug = sug[k] || "";
        const paint = () => { const hint = !marks[k] && sug[k]; d.querySelectorAll(".eq-btn").forEach((b) => { b.classList.toggle("on-" + b.dataset.v, marks[k] === b.dataset.v); b.classList.toggle("sug", hint === b.dataset.v); }); };
        d.querySelectorAll(".eq-btn").forEach((b) => b.onclick = () => { if (marks[k] === b.dataset.v) delete marks[k]; else marks[k] = b.dataset.v; paint(); schedule(); });
        paint(); plans.appendChild(d);
      });
    }
    // Hermes's suggested MISSING searches (already run): 👍 keeps one as your search, 👎 dismisses it
    const hs = it.hsug || [];
    if (hs.length) {
      plans.insertAdjacentHTML("beforeend", `<div class="eq-src" style="color:#a78bfa">Hermes: searches that look missing · ${hs.length} (already run; 👍 adds one to your searches)</div>`);
      hs.forEach((h, n) => {
        const k = `hermes:${n}`, d = document.createElement("div"); d.className = "eq-q";
        d.innerHTML = `<div style="display:flex;gap:8px;align-items:flex-start"><div style="flex:1"><div class="eq-why"><b>Why:</b> ${esc(h.query.why || "")}</div>
          <code>${esc(h.query.source)} ${esc(qBody(h.query))}</code><div class="eq-res">${esc(resText(h.result || { total: h.total, error: h.error }))}</div></div>
          <div style="white-space:nowrap"><button type="button" class="eq-btn" data-v="up" title="Keep as my search">👍</button> <button type="button" class="eq-btn" data-v="down" title="Dismiss">👎</button></div></div>`;
        const paint = () => d.querySelectorAll(".eq-btn").forEach((b) => b.classList.toggle("on-" + b.dataset.v, marks[k] === b.dataset.v));
        d.querySelectorAll(".eq-btn").forEach((b) => b.onclick = () => {
          const i = mine.findIndex((m) => m.hn === n); if (i >= 0) mine.splice(i, 1);
          if (marks[k] === b.dataset.v) delete marks[k]; else { marks[k] = b.dataset.v; if (b.dataset.v === "up") { const ent = { writer: "Hermes (Claude)", hn: n, query: h.query, total: h.total ?? null, error: h.error || null, reason_by: null }; mine.push(ent);
            // the reason is rewritten by the local model (the search itself stays Hermes's)
            post({ action: "justify", id: it.id, query: h.query }).then((r) => { if (mine.includes(ent)) { ent.query = { ...ent.query, why: r.why }; ent.reason_by = r.model; drawMine(); schedule(); } }).catch(() => {}); } }
          paint(); drawMine(); schedule(); });
        paint(); plans.appendChild(d);
      });
    }
    const mineBox = box.querySelector(".eq-mine");
    const drawMine = () => { mineBox.innerHTML = mine.length ? "" : `<div class="small muted">None yet.</div>`;
      mine.forEach((m, n) => { const d = document.createElement("div"); d.className = "eq-q";
        d.innerHTML = `<div class="eq-why"><b>Why:</b> ${esc(m.query.why)}</div><code>${esc(m.query.source)} ${esc(qBody(m.query))}</code>${m.writer ? ` <span class="small" style="color:#a78bfa">· search by ${esc(m.writer)}${m.reason_by ? `, reason by ${esc(m.reason_by)}` : ""} · not used for training</span>` : ""}
          <div class="eq-res">${esc(m.error ? "refused: " + m.error : m.total != null ? m.total.toLocaleString() + " hits" : "not run")}</div><button type="button" class="eq-btn" title="Remove">✕</button>`;
        d.querySelector("button").onclick = () => { mine.splice(n, 1); drawMine(); schedule(); }; mineBox.appendChild(d); }); };
    drawMine();
    const f = (c) => box.querySelector(c), msg = f(".f-msg");
    const readQ = () => { let o; try { o = JSON.parse(f(".f-q").value || "{}"); } catch (e) { throw new Error("search is not valid JSON"); }
      if (typeof o !== "object" || Array.isArray(o)) throw new Error("search must be a JSON object");
      return { ...o, source: f(".f-src").value, why: f(".f-why").value.trim() }; };
    f(".f-tr").onclick = async () => { const m = f(".f-trmsg"); m.textContent = "writing…";
      try { const r = await post({ action: "translate", id: it.id, text: f(".f-ask").value }); const q = { ...r.query }; const w = q.why || ""; delete q.why; const src = q.source; delete q.source;
        if ([...f(".f-src").options].some((o) => o.value === src)) f(".f-src").value = src; f(".f-q").value = JSON.stringify(q, null, 1); f(".f-why").value = w;
        last_writer = r.model; m.textContent = "written by " + r.model + " - check it, press Run, then Add"; } catch (e) { m.textContent = "error: " + e.message; } };
    let last = null, last_writer = null;
    f(".f-run").onclick = async () => { msg.textContent = "running…"; f(".f-out").textContent = "";
      try { const q = readQ(); const r = await post({ action: "run", id: it.id, query: q }); last = { q, r: r.result }; msg.textContent = "done"; f(".f-out").textContent = resText(r.result); }
      catch (e) { last = { q: (() => { try { return readQ(); } catch { return null; } })(), err: e.message }; msg.textContent = "error: " + e.message; } };
    f(".f-add").onclick = () => { try { const q = readQ(); if (!q.why) throw new Error("add a reason (why)");
        const same = last && last.q && JSON.stringify(last.q) === JSON.stringify(q);
        mine.push({ writer: last_writer, query: q, total: same && last.r ? last.r.total : null, error: same && last.err ? last.err : null }); drawMine(); msg.textContent = "added"; schedule(); }
      catch (e) { msg.textContent = "error: " + e.message; } };
    let timer = null, saving = false, again = false;
    const savedEl = f(".f-saved");
    const doSave = async () => {
      if (saving) { again = true; return; }
      saving = true; savedEl.textContent = "saving…";
      try { const r = await post({ action: "save", id: it.id, marks, mine, note: f(".f-note").value }); Object.assign(it, { at: r.item.at, by: r.item.by, note: r.item.note });
        savedEl.textContent = "✓ saved " + new Date().toLocaleTimeString(); box.closest("details").querySelector(".eq-st").innerHTML = '<span class="done">✓ reviewed</span>'; refreshCount(); }
      catch (e) { savedEl.textContent = "⚠ NOT saved: " + e.message + " (tap Save to retry)"; savedEl.style.color = "#f87171"; return; }
      finally { saving = false; }
      savedEl.style.color = ""; if (again) { again = false; doSave(); }
    };
    schedule = (ms = 600) => { savedEl.textContent = "saving…"; clearTimeout(timer); timer = setTimeout(doSave, ms); };
    f(".f-save").onclick = () => { clearTimeout(timer); doSave(); };
    f(".f-note").addEventListener("input", () => schedule(1500));
    f(".f-note").addEventListener("blur", () => { clearTimeout(timer); if (f(".f-note").value !== it.note) doSave(); });
    window.addEventListener("pagehide", () => { if (timer) { clearTimeout(timer); navigator.sendBeacon && 0; doSave(); } });
  }
  let ALL = [];
  const refreshCount = () => { count.textContent = `${ALL.filter((i) => i.at).length} / ${ALL.length} reviewed`; };
  api("/api/esqreview").then((d) => {
    ALL = d.items; refreshCount(); list.innerHTML = ALL.length ? "" : "No events loaded yet.";
    for (const it of ALL) {
      const det = document.createElement("details"); det.className = "eq-item";
      const nq = it.plans.reduce((a, p) => a + p.queries.length, 0);
      det.innerHTML = `<summary><b>${it.ord}.</b> ${esc(it.label)} <span class="small muted">· ${nq} planned searches</span> <span class="eq-st small">${it.at ? '<span class="done">✓ reviewed</span>' : ""}</span></summary><div></div>`;
      let drawn = false;
      det.addEventListener("toggle", () => { if (det.open && !drawn) { drawn = true; render(it, det.lastElementChild); } });
      list.appendChild(det);
    }
  }).catch((e) => { list.textContent = "error: " + e.message; });

  (function () {  // top button: accept every suggested thumb on every event (searches already marked are left alone)
    const b = document.getElementById("eq-accept-all"), m = document.getElementById("eq-accept-msg");
    if (!b) return;
    b.onclick = async () => {
      if (!confirm("Accept all of Hermes's suggested 👍 / 👎 on every event as YOUR verdicts? Searches you already marked are not changed.")) return;
      b.disabled = true; m.textContent = "accepting…";
      try { const r = await post({ action: "accept_all" }); m.textContent = `✓ accepted ${r.searches} thumbs on ${r.events} events - reloading…`; setTimeout(() => location.reload(), 800); }
      catch (e) { b.disabled = false; m.textContent = "⚠ failed: " + e.message; }
    };
  })();
})();