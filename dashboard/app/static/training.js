/* Model training (admins): Settings ▸ Model training (#/training) and a summary section on Configuration.
   Data: /api/training (state/training.db, written every 30 s on the host by ~/syn-distill/trainstat.py). The page
   refreshes itself every 15 s while open; open details and scroll position are kept. */
(() => {
  const T = { d: null, at: 0 };
  const get = async (force) => { if (force || !T.d || Date.now() - T.at > 10000) { T.d = await api("/api/training"); T.at = Date.now(); } return T.d; };
  const dur = (s) => { if (s == null || !isFinite(s)) return "–"; s = Math.max(0, Math.round(s)); const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); return h ? `${h} h ${m} min` : `${m} min`; };
  const ago = (t, now) => (t ? dur(now - t) + " ago" : "–");
  const day = (t) => (t ? new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "–");
  const pct = (a, b) => (b ? Math.min(100, (100 * a) / b) : 0);
  const BADGE = { live: ["sev-good", "● Live"], standby: ["sev-low", "Standby"], "not used": ["", "Not used"], running: ["sev-medium", "Training"],
    starting: ["sev-medium", "Starting"], queued: ["sev-low", "Queued"], planned: ["", "Planned"], failed: ["sev-high", "Failed"], stopped: ["", "Stopped"] };
  const badgeOf = (k) => { const [c, t] = BADGE[k] || ["", k]; return `<span class="badge ${c}">${esc(t)}</span>`; };

  // loss over steps (training) with the held-out checks as dots; plain SVG themed by the page colours
  function lossChart(loss, evals, w = 320, h = 70) {
    if ((loss || []).length < 2 && (evals || []).length < 2) return "";
    const all = [...(loss || []), ...(evals || [])], lo = Math.min(...all), hi = Math.max(...all), y = (v) => h - 6 - ((v - lo) / (hi - lo || 1)) * (h - 14);
    const line = (vs) => vs.map((v, i) => `${(i / Math.max(1, vs.length - 1)) * (w - 8) + 4},${y(v).toFixed(1)}`).join(" ");
    return `<svg class="tr-chart" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" role="img" aria-label="Loss: training ${loss.length ? loss[0] + " to " + loss[loss.length - 1] : "n/a"}, held-out ${evals.length ? evals[0] + " to " + evals[evals.length - 1] : "n/a"}">
      ${loss.length > 1 ? `<polyline points="${line(loss)}" fill="none" stroke="var(--muted)" stroke-width="1.2" opacity=".7"/>` : ""}
      ${evals.length > 1 ? `<polyline points="${line(evals)}" fill="none" stroke="var(--gold)" stroke-width="2"/>${evals.map((v, i) => `<circle cx="${(i / Math.max(1, evals.length - 1)) * (w - 8) + 4}" cy="${y(v).toFixed(1)}" r="2.5" fill="var(--gold)"/>`).join("")}` : ""}
      <text x="${w - 4}" y="11" text-anchor="end" font-size="10" fill="var(--muted)">${esc(String(hi))}</text><text x="${w - 4}" y="${h - 1}" text-anchor="end" font-size="10" fill="var(--muted)">${esc(String(lo))}</text></svg>
      <div class="small muted"><span style="color:var(--gold)">●</span> held-out loss${evals.length ? ` ${evals[0]} → <b>${evals[evals.length - 1]}</b>` : ""} · <span>—</span> training loss${loss.length ? ` ${loss[0]} → ${loss[loss.length - 1]}` : ""} (lower is better)</div>`;
  }

  function nowCard(d) {
    const now = d.now, act = d.runs.filter((r) => r.state === "running" || r.state === "starting"), st = d.status || {}, units = d.units || {};
    const plan = (d.plan || []).filter((p) => !act.some((r) => r.serves === p.model || r.model === p.title));
    const runHtml = act.map((r) => {
      const p = pct(r.step, r.total), el = now - (r.started || now), stale = now - (r.seen || 0) > 120;
      return `<div class="tr-run"><div class="kb-meta"><b>${esc(r.model)}</b> ${badgeOf(r.state)} <span class="muted small">${esc(r.job || "")}${r.base ? " · base " + esc(r.base) : ""}</span></div>
        ${r.total ? `<div class="bar tr-bar" title="${p.toFixed(1)}%"><span style="width:${p}%"></span></div>
        <div class="small">step <b>${fn(r.step)}</b> of ${fn(r.total)} (${p.toFixed(1)}%) · ${r.sec ? (60 / r.sec).toFixed(1) + " steps/min" : "–"} · running ${dur(el)} · <b>ETA ${r.eta ? dur(r.eta - now) + " (about " + new Date(r.eta * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + ")" : "–"}</b> <span class="muted">(estimated from the current speed)</span></div>`
        : `<div class="small muted">${r.phase ? esc(r.phase[0].toUpperCase() + r.phase.slice(1)) : "Loading the model and data"} - no training steps yet (started ${ago(r.started, now)}).</div>`}
        ${r.total && r.phase ? `<div class="small muted">${esc(r.phase)}</div>` : ""}
        ${lossChart(r.loss, r.evals)}
        <div class="small muted">${esc(r.where_ || "")}${r.data ? " · " + esc(r.data) : ""}${stale ? ` · <span style="color:var(--warn)">⚠ last seen ${ago(r.seen, now)}</span>` : ""}</div></div>`;
    }).join("");
    const planHtml = plan.map((p) => { const q = p.unit && units[p.unit] === "active";
      return `<div class="tr-run"><div class="kb-meta"><b>${esc(p.title)}</b> ${badgeOf(q ? "queued" : "planned")} <span class="muted small">${esc(p.job || "")}${p.est_min ? " · about " + dur(p.est_min * 60) + " (estimate)" : ""}</span></div>
        ${p.note ? `<div class="small">${esc(p.note)}</div>` : ""}${p.unit ? `<div class="small muted">chain ${esc(p.unit)}: ${esc(units[p.unit] || "not started")}</div>` : ""}</div>`; }).join("");
    return `<div class="tr-sec"><h3>Training now</h3>${runHtml || `<div class="muted small">Nothing is training. The GPU is serving Syn's models.</div>`}
      <h3 style="margin-top:14px">Up next</h3>${planHtml || `<div class="muted small">No training is planned or queued.</div>`}</div>`;
  }

  function esqCard(e, now) {
    if (!e || e.err) return `<div class="empty">ES query review unavailable${e?.err ? ": " + esc(e.err) : ""}</div>`;
    const p = pct(e.reviewed, e.total);
    return `<div class="kb-meta"><span class="ic ic-esqcheck" aria-hidden="true" style="margin-right:4px"></span><b>Elasticsearch query review</b> <a class="small" href="/esqreview" target="_blank" rel="noopener">open the review page ↗</a></div>
      <div class="bar tr-bar" title="${p.toFixed(1)}%"><span style="width:${p}%"></span></div>
      <div class="small"><b>${fn(e.reviewed)}</b> of ${fn(e.total)} events reviewed (${p.toFixed(1)}%) · ${fn(e.with_down)} with at least one 👎 · ${fn(e.own_searches)} searches of your own · last saved ${ago(e.last, now)}</div>
      <div class="small ${e.after_build ? "" : "muted"}">${e.after_build ? `⚠ <b>${fn(e.after_build)}</b> events reviewed after the last training set was built (${day(e.dataset_built)}): they are in no model yet.` : `Every review so far is in the newest training set (built ${day(e.dataset_built)}).`}
      Only your 👍 / 👎 and your own searches become training data - never Hermes's suggestions.</div>`;
  }

  function liveKpis(d) {
    const L = d.live || {}, m = d.machine || {};
    return kpis([["Event reviewer", esc(L.reviewer || "–")], ["Event links", esc(L.links || "off")], ["Elasticsearch planner", esc(L.planner || "–")],
      ["Unified memory free", m.mem_avail != null ? `${m.mem_avail} of ${m.mem_total} GB` : "–", m.mem_avail != null && m.mem_avail < 15 ? "warn" : ""],
      ["GPU busy", m.gpu != null ? `${m.gpu}%${m.temp != null ? " · " + m.temp + "°C" : ""}` : "–"]]);
  }

  function priorList(d) {
    const st = d.status || {}, now = d.now;
    const prior = d.runs.filter((r) => r.state !== "running" && r.state !== "starting");
    return prior.map((r) => { const [s, why] = st[r.id] || ["not used", ""]; const k = r.state === "failed" || r.state === "stopped" ? r.state : s;
      const ev = r.evals || [];
      return `<details class="tr-prior" data-id="${esc(r.id)}"><summary><b>${esc(r.model)}</b> ${badgeOf(k)} <span class="muted small">${esc(r.job || "")} · finished ${day(r.finished)}${r.started && r.finished ? " · took " + dur(r.finished - r.started) : ""}${ev.length > 1 ? ` · held-out loss ${ev[0]} → ${ev[ev.length - 1]}` : ""}</span></summary>
        <div class="tr-body">${why ? `<div class="small">${esc(why)}.</div>` : ""}
        ${r.result ? `<div class="small"><b>Result:</b> ${esc(r.result)}</div>` : ""}
        <div class="small"><b>Data:</b> ${esc(r.data || "–")}</div>
        <div class="small muted">Base ${esc(r.base || "–")}${r.total ? ` · ${fn(r.step)} of ${fn(r.total)} steps` : ""} · ${esc(r.where_ || "")} · started ${day(r.started)}</div>
        ${lossChart(r.loss || [], ev)}</div></details>`; }).join("") || `<div class="muted small">No earlier trainings recorded.</div>`;
  }

  function stamp(d) {
    const age = d.now - (d.updated || 0), stale = age > 180;
    return `<div class="small ${stale ? "" : "muted"}" style="${stale ? "color:var(--warn)" : ""}">${stale ? "⚠ " : ""}Collected ${dur(age)} ago on the host (every 30 s) · this page refreshes every 15 s${stale ? " - the collector may have stopped (user unit syn-dash)" : ""}.</div>`;
  }

  async function draw(el, force) {
    let d;
    try { d = await get(force); } catch (e) { el.innerHTML = `<h1><span class="ic ic-brick h1-ic" aria-hidden="true"></span>Model training</h1><div class="empty">${esc(e.message)}</div>`; return; }
    if (!d.ok) { el.innerHTML = `<h1><span class="ic ic-brick h1-ic" aria-hidden="true"></span>Model training</h1><div class="empty">${esc(d.error || "unavailable")}</div>`; return; }
    const open = new Set([...el.querySelectorAll("details[open]")].map((x) => x.dataset.id)), y = scrollY;
    const n = d.runs.filter((r) => r.state !== "running" && r.state !== "starting").length;
    el.innerHTML = `<h1><span class="ic ic-brick h1-ic" aria-hidden="true"></span>Model training</h1><div class="sub">Training of Syn's own models on Patapsco AI (the AI host's GPU), what is live, and the review data that feeds the next training. ${stamp(d)}</div>
      ${liveKpis(d)}
      <div class="card"><h2>Now and next</h2>${nowCard(d)}</div>
      <div class="card"><h2>Training data</h2>${esqCard(d.esq, d.now)}</div>
      <div class="card"><h2>Earlier trainings (${n})</h2><div class="small muted" style="margin-bottom:6px">Newest first. ● Live = Syn uses it now; Standby = deployed but not in use.</div>${priorList(d)}</div>`;
    el.querySelectorAll("details").forEach((x) => { if (open.has(x.dataset.id)) x.open = true; });
    if (!force) scrollTo(0, y);
  }

  V.training = async (el) => {
    if (!isAdmin()) { el.innerHTML = `<h1><span class="ic ic-brick h1-ic" aria-hidden="true"></span>Model training</h1><div class="empty">Admins only.</div>`; return; }
    el.innerHTML = `<h1><span class="ic ic-brick h1-ic" aria-hidden="true"></span>Model training</h1><div class="loading">Loading…</div>`;
    await draw(el, true); window.viewCoreDone?.();
    const tick = setInterval(() => { if (!el.isConnected || curView() !== "training") return clearInterval(tick); if (!document.hidden) draw(el, true); }, 15000);
  };

  // Configuration: a summary section (admins) linking to the full page and the review page
  window.trainingSummary = async (box) => {
    if (!isAdmin()) return;
    box.innerHTML = `<h2 style="margin:18px 0 4px"><span class="ic ic-brick h2-ic" aria-hidden="true"></span>Model training and ES query review</h2><div class="loading inline">Loading…</div>`;
    let d;
    try { d = await get(); } catch (e) { box.querySelector(".loading").outerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
    if (!d.ok) { box.querySelector(".loading").outerHTML = `<div class="empty">${esc(d.error)}</div>`; return; }
    const act = d.runs.filter((r) => r.state === "running" || r.state === "starting"), last = d.runs.find((r) => r.state === "done");
    const c = document.createElement("div"); c.className = "card";
    c.innerHTML = `<div class="small">${act.length ? act.map((r) => `<b>Training:</b> ${esc(r.model)} - ${r.total ? `${pct(r.step, r.total).toFixed(0)}%, ETA ${r.eta ? dur(r.eta - d.now) : "–"}` : "starting"}`).join("<br>") : "Nothing is training right now."}
      ${(d.plan || []).length ? `<br><b>Up next:</b> ${d.plan.map((p) => esc(p.title)).join(", ")}` : ""}${last ? `<br><b>Last finished:</b> ${esc(last.model)}, ${day(last.finished)}` : ""}</div>
      <div style="margin:8px 0">${esqCard(d.esq, d.now)}</div>
      <div class="small"><a href="#/training">Model training page →</a> · <a href="/esqreview" target="_blank" rel="noopener">ES query review ↗</a></div>`;
    box.querySelector(".loading").replaceWith(c);
  };
})();
