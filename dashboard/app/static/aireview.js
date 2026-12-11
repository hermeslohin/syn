// AI pipeline, two pages, each in four parts (Models, Correlation review, Event review, Research review):
//   #/aireview = AI pipeline monitoring (model up/down, decisions, run state, usage; live refresh)
//   #/aiconfig = AI pipeline configuration (models + providers, decision model / limits, look-ups / schedule / notes, research caps)
// Covers the decision model + event reviewer that confirm or reject correlation links (corr_llm.py), the review job
// (review.py) and event research (research.py), and the AI providers / models / cost caps they use.
// Worker health, queue + ETA, throughput, and every verdict with the model's reason; people can override a verdict
// (confirm / reject) or send it back to the model for another look.
(() => {
  const TYPE = { alert: "Alert", finding: "Finding", ids: "IDS", admin: "Admin", host: "Endpoint", ti: "Threat intel", vuln: "Vulnerability", gw: "Gateway",
    f: "Finding", adm: "Admin", hf: "Endpoint", iss: "Vulnerability" };
  const ago = (ts) => { if (!ts) return "never"; const s = Date.now() / 1000 - ts; return s < 90 ? "just now" : s < 5400 ? Math.round(s / 60) + " min ago" : s < 129600 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago"; };

  const aiColors = (cfg) => { const C = { Confirmed: "#6cc287", Rejected: "#e06a5f", "Set by a person": "#7fa8d9" };
    cfg.data.datasets[0].backgroundColor = cfg.data.labels.map((l) => C[l] || "#a3a3a6"); return cfg; };
  // review job (review.py): settings + run state from review_cfg / review_job.json, run log + coverage from enrich.py
  const until = (ts) => { if (!ts) return "—"; const s = ts - Date.now() / 1000; return s < 0 ? "due now" : s < 5400 ? `in ${Math.round(s / 60)} min` : `in ${(s / 3600).toFixed(1)} h`; };
  const dur = (s) => (s == null ? "" : s < 90 ? `${s} s` : `${Math.round(s / 60)} min`);
  const clock = (ts) => (ts ? _FT.format(new Date(ts * 1000)) : "");  // app.js shared formatter (same format)
  // "every 4 h" from the job's interval in minutes
  const every = (_, mins) => { const n = mins;
    return !n ? "scheduled" : n === 720 ? "twice a day" : n === 1440 ? "daily" : n % 60 ? `every ${n} min` : `every ${n / 60} h`; };
  function reviewJobCard(C, D) {  // returns [status box, time/token box (only when usage exists)]
    if (C.error) return [card("Review job", `<div class="bad">Status unavailable: ${esc(C.error)}</div>`)];
    const J = (C.jobs || [])[0], N = C.notes || {}, L = C.links || {}, R = C.runs || [];
    const now = Date.now() / 1000, stale = C.exported && now - C.exported > 3600;
    const lastRun = J && (J.runs || []).find((r) => r.status !== "running" && r.status !== "claimed");
    const health = !J ? ["No job found", "sev-unknown"] : !J.model ? ["No event reviewer model", "sev-medium"] : !J.enabled ? ["Paused", "sev-unknown"] : J.running ? ["Running now", "sev-good"]
      : J.requested ? ["Starting (requested)", "sev-medium"]
      : lastRun && lastRun.status === "failed" ? ["Last run failed", "sev-high"] : J.failure_streak ? ["Failing", "sev-high"] : ["Idle · scheduled", "sev-good"];
    const cov = N.current_events ? Math.round((100 * N.current_with_note) / N.current_events) : 0;
    const sum = J && J.summary ? `<details style="margin-top:10px"><summary>Latest run summary ${aiFlare({ model: J.summary.model || J.model, via: "Review job", at: new Date(J.summary.at * 1000).toISOString() })} <span class="muted small">${esc(ago(J.summary.at))}</span></summary>
        <div class="note-research" style="margin-top:6px">${esc(J.summary.text)}</div></details>` : "";
    const c = card(`Review job (${every(null, J && J.interval_minutes)})`, `
      <div class="small muted" style="margin-bottom:8px">Each run collects and analyzes the logs, then the event reviewer (its model is set under AI pipeline configuration > Models) compares
        new events with earlier notes and copies a matching note. Everything else waits in the <b>Queue</b> for a person. Events are researched only when someone clicks <b>Send to research</b>.</div>
      <div class="idgrid">
        <span class="k">Status</span><span><span class="badge ${health[1]}">${health[0]}</span>${J && J.running ? ` · started ${esc(ago(J.running.started))}${J.running.progress ? `, last activity ${esc(ago(J.running.progress))}` : ""}` : ""}</span>
        ${J ? `<span class="k">Job</span><span>${esc(J.name || J.id)} · <span class="mono">${esc(J.model || "no event reviewer model - pick the event reviewer in the Models box")}</span>${J.provider ? ` <span class="muted small">${esc(PROV[J.provider] || J.provider)} · event reviewer</span>` : ""}</span>
        <span class="k">Schedule</span><span>${esc(every(null, J.interval_minutes))}, on a grid anchored at 05:00 UTC · next run ${J.enabled ? `${esc(until(J.next_run))} (${esc(clock(J.next_run))})` : "paused"}
          ${D.admin ? ` · <button type="button" class="rj-run"${J.running || J.requested ? " disabled" : ""}>Run now</button> <button type="button" class="rj-toggle">${J.enabled ? "Pause" : "Resume"}</button> <span class="small muted rj-msg"></span>` : ""}</span>
        <span class="k">Last run</span><span>${lastRun ? `${esc(ago(lastRun.finished || lastRun.started))} · ${esc(lastRun.status)}${lastRun.duration_s ? ` in ${esc(dur(lastRun.duration_s))}` : ""}` : "never"}${J.failure_streak ? ` · <span class="bad">${fn(J.failure_streak)} failure(s) in a row</span>` : ""}</span>
        ${J.last_error ? `<span class="k">Last error</span><span class="bad">${esc(J.last_error)}</span>` : ""}` : `<span class="k">Job</span><span>Review job status unavailable.</span>`}
        <span class="k">Event notes</span><span>${fn(N.total || 0)} stored · ${fn(N.last_24h || 0)} in the last 24 h${Object.keys(N.by_verdict || {}).length ? " · " + Object.entries(N.by_verdict).map(([k, v]) => `${esc(k)} ${fn(v)}`).join(" · ") : ""}</span>
        <span class="k">Link verdicts</span><span>${fn(L.total || 0)} correlation link verdicts written with notes (${fn(L.related || 0)} related) · ${fn(L.last_24h || 0)} in the last 24 h${L.last ? ` · last ${esc(ago(L.last))}` : ""}</span>
        ${stale && J && J.running ? `<span class="k">Note</span><span class="warn">No progress reported for ${esc(ago(C.exported))} - check logs/review.log on the host.</span>` : ""}
      </div>
      <div style="margin-top:12px"><div class="small muted">Current snapshot: ${cov}% of events have a note (${fn(N.current_with_note || 0)} of ${fn(N.current_events || 0)})</div>
        <div class="bar" style="height:10px;margin-top:4px"><span style="width:${cov}%"></span></div></div>
      ${sum}
      ${J ? `<div class="small muted" style="margin-top:8px">Schedule, Run every and the lookback window: <a href="#/aiconfig?at=ai-review-schedule">AI pipeline configuration > Event review</a>.</div>` : ""}
      <div style="margin-top:12px;display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:12px">
        <div class="cl-runs"><div class="small"><b>Recent runs</b></div></div>
      </div>`);
    c.id = "ai-review-job";
    if (D.admin && J) wireRunButtons(c, J);
    // RV = review runs, U = event research (Send to research), CU = Ask AI chat turns: all counted in the same day totals
    const RV = [], U = (J && J.research_usage) || [], CU = (J && J.chat_usage) || [], AL = [...RV, ...U, ...CU];
    let uc = null;
    USAGE = null;
    if (AL.length) {  // time + token use per day (review job, event research, chat); the researched-events list lives in Research review
      const dayKey = (t) => { const d = new Date(t * 1000); return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`; };
      const days = []; const byDay = {};
      for (const u of AL) { const k = dayKey(u.at); let d = byDay[k]; if (!d) { d = byDay[k] = { at: u.at, runs: [], reviews: [], chat: [], all: [] }; days.push(d); } (u.chat ? d.chat : u.review ? d.reviews : d.runs).push(u); d.all.push(u); }
      days.sort((x, y) => x.at - y.at);
      const split = (u) => u.cache_read != null;
      const sumU = (rs, f) => rs.reduce((a, u) => a + (f(u) || 0), 0);
      for (const d of days) {
        d.fresh = sumU(d.all.filter(split), (u) => u.fresh); d.cache_write = sumU(d.all.filter(split), (u) => u.cache_write);
        d.cache_read = sumU(d.all.filter(split), (u) => u.cache_read); d.nosplit = sumU(d.all.filter((u) => !split(u)), (u) => u.prompt);
        d.completion = sumU(d.all, (u) => u.completion); d.mins = sumU(d.all, (u) => u.duration_s) / 60;
        const priced = d.all.filter((u) => u.cost_usd != null); d.cost = priced.length ? sumU(priced, (u) => u.cost_usd) : null;
        const cp = d.chat.filter((u) => u.cost_usd != null); d.chatCost = cp.length ? sumU(cp, (u) => u.cost_usd) : (d.chat.length ? null : 0);
        d.chatTok = sumU(d.chat, (u) => u.total); d.chatMins = sumU(d.chat, (u) => u.duration_s) / 60;
        d.models = [...new Set(d.all.map((u) => u.model).filter(Boolean))].join(", ");
      }
      // the prompt count sums the whole re-sent conversation over every API call of the run; most of it can be
      // prompt-cache reads (a fraction of the input price) when the provider caches. review.py / research.py record the split.
      const M = (v) => +((v || 0) / 1e6).toFixed(3), sum = (f) => AL.reduce((a, u) => a + (f(u) || 0), 0);
      const mins = sum((u) => u.duration_s) / 60, cost = sum((u) => u.cost_usd), nCost = AL.filter((u) => u.cost_usd != null).length;
      const S = AL.filter(split), nRaw = AL.length - S.length;
      const tokAll = sum((u) => split(u) ? u.fresh + u.cache_write + u.completion : (u.prompt || 0) + (u.completion || 0)), readsAll = sum((u) => u.cache_read);
      const tpm = mins > 0 ? Math.round(tokAll / mins) : 0, tpmR = mins > 0 ? Math.round((tokAll + readsAll) / mins) : 0;
      const work = S.reduce((a, u) => a + u.fresh + u.cache_write + u.completion, 0), reads = S.reduce((a, u) => a + u.cache_read, 0);
      // own box (user request): title is the card h2, the summary line sits under it
      uc = card("Time and tokens: event research and Ask AI chat", "");
      uc.id = "ai-usage";
      const chart = uc;  // header + .chart as direct children so cards.js marks it cc-chart (no phone height cap)
      if (AL.length) {
        const pv = chart.appendChild(Object.assign(document.createElement("div"), { className: "small cost-preview", style: "margin-top:4px" }));
        chart.appendChild(Object.assign(document.createElement("div"), { className: "chart ai-tt" })).appendChild(document.createElement("canvas"));
        const lbl = days.map((d) => new Date(d.at * 1000).toLocaleDateString([], { month: "short", day: "numeric" }));
        const cfg = { type: "bar", data: { labels: lbl, datasets: [
          { label: "New input (M)", data: days.map((d) => M(d.fresh)), backgroundColor: "#7fa8d9", stack: "t", yAxisID: "y" },
          { label: "Cache writes (M)", data: days.map((d) => M(d.cache_write)), backgroundColor: "#e1a948", stack: "t", yAxisID: "y" },
          { label: "Input, no cache split (M)", data: days.map((d) => M(d.nosplit)), backgroundColor: "#a3a3a6", stack: "t", yAxisID: "y" },
          { label: "Output (M)", data: days.map((d) => M(d.completion)), backgroundColor: "#bc8cff", stack: "t", yAxisID: "y" },
          { label: "Cache re-reads (M)", data: days.map((d) => M(d.cache_read)), backgroundColor: "#7fa8d933", stack: "t", yAxisID: "y", hidden: true },
          { label: "Run time (min)", type: "line", data: days.map((d) => +d.mins.toFixed(1)), borderColor: "#6cc287", backgroundColor: "#6cc287",
            pointRadius: 3, tension: 0.2, yAxisID: "y1" },
          { label: "Est. cost ($)", type: "line", data: days.map((d) => (d.cost == null ? null : +d.cost.toFixed(2))), borderColor: "#e06a5f", backgroundColor: "#e06a5f",
            pointRadius: 3, tension: 0.2, yAxisID: "y2" },
          { label: "Ask AI chat cost ($)", type: "line", data: days.map((d) => (d.chat.length && d.chatCost != null ? +d.chatCost.toFixed(2) : null)), borderColor: "#e3b341", backgroundColor: "#e3b341", borderDash: [2, 3],
            pointRadius: 3, tension: 0.2, yAxisID: "y2" },
          { label: "Cost with selected model ($)", type: "line", data: days.map(() => null), borderColor: "#ec7d72", backgroundColor: "#ec7d72", borderDash: [6, 4],
            pointRadius: 2, tension: 0.2, yAxisID: "y2", hidden: true }] },
          options: { interaction: { mode: "index", intersect: false }, scales: { x: { stacked: true, ticks: { maxRotation: 50, autoSkip: true } },
            y: { stacked: true, beginAtZero: true, title: { display: true, text: "tokens per day (millions), review + research + chat" } },
            y1: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: "minutes per day" } },
            y2: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: "US $ per day" }, ticks: { callback: (v) => "$" + v } } },
            plugins: { tooltip: { callbacks: { footer: (it) => { const d = days[it[0].dataIndex];
              const p = USAGE && USAGE.preview, pc = p ? d.runs.reduce((a, u) => a + runCost(u, p.price), 0) : null;
              return `${d.runs.length} researched event${d.runs.length === 1 ? "" : "s"}` + (d.chat.length ? ` · ${d.chat.length} Ask AI turn${d.chat.length === 1 ? "" : "s"} (${fn(d.chatTok)} tokens, ${d.chatMins.toFixed(1)} min${d.chatCost != null ? ", $" + d.chatCost.toFixed(2) : ""})` : "") + (d.cost != null ? ` · est. $${d.cost.toFixed(2)}` : "") +
                ` · ${d.models}${d.runs.some((u) => u.error) ? " · some failed" : ""}` + (pc != null ? `\nWith ${p.model}: ~$${pc.toFixed(2)}` : ""); } } } } } };
        queueChart(chart.querySelector("canvas"), cfg);
        // the chart may not exist yet (queued until the page is laid out): the preview edits this dataset object directly
        const tot = S.reduce((a, u) => a + u.fresh + u.cache_write + u.cache_read, 0);
        const mix = tot ? { fresh: S.reduce((a, u) => a + u.fresh, 0) / tot, cache_write: S.reduce((a, u) => a + u.cache_write, 0) / tot, cache_read: reads / tot } : null;
        USAGE = { U, D: days, mix, canvas: chart.querySelector("canvas"), pv, preview: null, ds: cfg.data.datasets[cfg.data.datasets.length - 1] };
      }
    }
    const runs = (J && J.runs) || [];
    c.querySelector(".cl-runs").appendChild(runs.length ? table(null, [
      { k: "started", t: "Started", fmt: (v) => esc(clock(v)), sort: (r) => r.started || 0 },
      { k: "status", t: "Result", fmt: (v, r) => `<span class="badge ${v === "completed" ? "sev-good" : v === "running" || v === "claimed" ? "sev-medium" : "sev-high"}">${esc(v === "claimed" ? "starting" : v)}</span>${r.error ? ` <span class="small bad">${esc(r.error)}</span>` : ""}` },
      { k: "daily_run", t: "Type", fmt: (v, r) => `${v || r.pdf_run ? "Daily run (24 h)" : "Review"}${r.trigger === "manual" ? ' <span class="muted small">(Run now)</span>' : ""}` },
      { k: "duration_s", t: "Took", num: true, fmt: (v, r) => esc(r.status === "running" ? `${dur(Math.round(now - r.started))} so far` : dur(v)) },
    ], runs, { sort: "started", limit: 12 }) : Object.assign(document.createElement("div"), { className: "empty", textContent: "No runs recorded yet." }));
    return uc ? [c, uc] : [c];
  }

  // Monitoring > Models: "GPU use: local models" - stacked line of how busy the Spark's GPU was per local model over the week
  // (GET /api/aireview/gpu, host sampler gpustat.py: nvidia-smi per-process SM busy %, averaged per 30 min).
  const GPU_COL = { decision: "#7fa8d9", reviewer: "#bc8cff", planner: "#6cc287", other: "#a3a3a6" };
  const gpuUrl = () => `/api/aireview/gpu?days=7&step=30&tz=${-new Date().getTimezoneOffset()}`;
  function gpuCard(R) {
    const c = card("GPU use: local models (this week)", ""); c.id = "ai-gpu";
    const P = R.points || [], A = R.avg || {}, M = R.models || {};
    const pc = (v) => (v == null ? "—" : (v < 10 ? v.toFixed(1) : Math.round(v)) + "%");
    const nm = (k) => (M[k] || []).slice(-1)[0];  // served model name seen this week (newest)
    const PARTS = [["decision", "Decision model"], ["reviewer", "Event reviewer"], ["planner", "Elasticsearch planner"], ["other", "Other GPU work"]];
    const lab = (k, t) => (nm(k) ? `${t} (${nm(k)})` : t);
    const d = A.decision || 0, r = A.reviewer || 0, pl = A.planner || 0, o = A.other || 0;
    const kp = c.appendChild(Object.assign(document.createElement("div"), { className: "kpis" }));  // built as text nodes: no HTML sink
    for (const [l, v, t] of [["Decision model", pc(A.decision), nm("decision")], ["Event reviewer", pc(A.reviewer), nm("reviewer")],
      ["Elasticsearch planner", pc(A.planner), nm("planner")], ["Spark GPU busy, all models + other", pc(d + r + pl + o)],
      ["Avg GPU power", A.power == null ? "—" : Math.round(A.power) + " W"]]) {
      const k = kp.appendChild(Object.assign(document.createElement("div"), { className: "kpi", title: t || "" }));
      k.appendChild(Object.assign(document.createElement("div"), { className: "v", textContent: v }));
      k.appendChild(Object.assign(document.createElement("div"), { className: "l", textContent: l }));
    }
    const top = PARTS.slice(0, 3).map(([k, t]) => [t.toLowerCase(), A[k] || 0]).sort((a, b) => b[1] - a[1]);
    const since = P.length ? new Date(Math.max(P[0].t, Date.now() / 1000 - 7 * 86400) * 1000).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
    c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", style: "margin-top:4px",
      textContent: P.length ? `Average share of the GPU's compute since ${since}` + (top[0][1] ? `: the ${top[0][0]} used the most.` : ".") +
        (R.planner_since ? ` Each model is measured on its own since ${new Date(R.planner_since * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}; before that the Elasticsearch planner, and the decision model once it moved to vLLM, were counted under the event reviewer.` : "") : "" }));
    const box = c.appendChild(Object.assign(document.createElement("div"), { className: "chart ai-tt" }));
    if (!P.length) { box.innerHTML = `<div class="empty">No GPU samples yet: the scheduler's gpu job (gpustat.py) writes one row a minute.</div>`; return c; }
    // the x axis always spans the whole week (30-min slots in the browser's zone, like the server's buckets); slots before
    // sampling started stay empty
    const stp = (R.step_min || 30) * 60, off = -new Date().getTimezoneOffset() * 60, now = Date.now() / 1000;
    const slot = (t) => Math.floor((t + off) / stp) * stp - off, byT = new Map(P.map((p) => [p.t, p])), T = [];
    for (let t = slot(now - (R.days || 7) * 86400) + stp; t <= slot(now); t += stp) T.push(t);
    const PT = T.map((t) => byT.get(t) || null);
    const lbl = T.map((t) => new Date(t * 1000).toLocaleString([], { weekday: "short", hour: "numeric", minute: "2-digit" }));
    const ds = PARTS.map(([k, l]) => ({ label: k === "other" ? l : lab(k, l),
      data: PT.map((p) => (p ? p[k] || 0 : null)), borderColor: GPU_COL[k], backgroundColor: GPU_COL[k] + "66", fill: true, stack: "g",
      pointRadius: (ctx) => { const i = ctx.dataIndex; return PT[i] && !PT[i - 1] && !PT[i + 1] ? 2 : 0; }, borderWidth: 1.5, tension: 0.25 }));
    queueChart(box.appendChild(document.createElement("canvas")), { type: "line", data: { labels: lbl, datasets: ds }, options: {
      interaction: { mode: "index", intersect: false },
      scales: { x: { ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 7, callback(v) { return String(this.getLabelForValue(v)).split(",")[0].replace(/:00/, ""); } } },
        y: { stacked: true, beginAtZero: true, suggestedMax: 5, title: { display: true, text: "% of the Spark GPU busy (30-min average)" }, ticks: { callback: (v) => v + "%" } } },
      plugins: { tooltip: { callbacks: { label: (it) => `${it.dataset.label}: ${pc(it.parsed.y)}`,
        footer: (it) => { const p = PT[it[0].dataIndex]; if (!p) return "not sampled"; const t = (p.decision || 0) + (p.reviewer || 0) + (p.planner || 0) + (p.other || 0);
          const mem = [["decision_gb", "decision model"], ["reviewer_gb", "event reviewer"], ["planner_gb", "planner"]].filter(([k]) => p[k] != null).map(([k, l]) => `${l} ${p[k]} GB`);
          return `Total ${pc(t)} of the GPU` + (p.power != null ? ` · ${Math.round(p.power)} W` : "") +
            (mem.length ? `\nGPU memory: ${mem.join(", ")}` : "") + `\n${p.minutes} min sampled`; } } } } } });
    c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", style: "margin-top:6px",
      textContent: "Approximate: NVIDIA's per-process compute sampling (nvidia-smi pmon every 5 s), each process attributed to the model server it belongs to. Memory is reserved up front by each server, so compute busy % is the measure of use." }));
    return c;
  }

  // Monitoring > Models: "Elasticsearch planner" - the small model that writes the event reviewer's look-ups-first searches
  // (GET /api/aireview/esplanner, server esplanner.py): searches per hour (found / nothing / failed) with its tokens as a line,
  // and how often the verdict used those results (quoted a value only the results had, or talked about the searches).
  const ESP_COL = { hits: "#6cc287", empty: "#a3a3a6", errors: "#e06a5f", tok: "#bc8cff", quoted: "#7fa8d9", mentions: "#e1a948", unused: "#5a5a60" };
  const espSpan = () => { const v = +localStorage.getItem("aiEspDays"); return [1, 2, 7, 30].includes(v) ? v : 1; };
  const espUrl = (d) => `/api/aireview/esplanner?days=${d}&tz=${-new Date().getTimezoneOffset()}`;
  // AI pipeline monitoring > Velociraptor (GET /api/aireview/velociraptor, server vrstats.py; REQ LLM-20): host look-ups by the
  // event reviewer (Velociraptor planner) and Ask AI per hour / day with failures and the planner's tokens, collection time,
  // per artifact and per host, the enrolled hosts (online or not) and the newest look-ups. Text nodes only (no HTML sinks).
  const VR_COL = { reviewer: "#6cc287", chat: "#7fa8d9", errors: "#e06a5f", tok: "#bc8cff", secs: "#e1a948" };
  const vrSpan = () => { const v = +localStorage.getItem("aiVrDays"); return [1, 2, 7, 30].includes(v) ? v : 1; };
  const vrUrl = (d) => `/api/aireview/velociraptor?days=${d}&tz=${-new Date().getTimezoneOffset()}`;
  function vrCard(R) {
    const c = card("Velociraptor host look-ups", ""); c.id = "ai-velociraptor";
    const el = (tag, props, ...kids) => { const e = Object.assign(document.createElement(tag), props || {}); e.append(...kids.filter((k) => k != null)); return e; };
    const k1 = (v) => (v >= 1e4 ? (v / 1e3).toFixed(0) + " k" : fn(v || 0)), pc = (v) => (v == null ? "—" : v + "%"), sec = (v) => (v == null ? "—" : v + " s");
    const head = c.appendChild(el("div", { className: "small muted", style: "margin-bottom:6px" }));
    const kp = c.appendChild(el("div", { className: "kpis" }));
    const bar = c.appendChild(el("div", { className: "small", style: "display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:6px" }));
    const sel = document.createElement("select"); sel.setAttribute("aria-label", "Time span");
    [[1, "Last 24 h (per hour)"], [2, "Last 48 h (per hour)"], [7, "Last 7 days"], [30, "Last 30 days"]].forEach(([v, t]) => sel.add(new Option(t, v, false, v === vrSpan())));
    const sum = el("span", { className: "muted" }); bar.append(sel, sum);
    const box1 = c.appendChild(el("div", { className: "chart", style: "height:250px" }));
    const tabs = c.appendChild(el("div", { style: "display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;margin-top:10px" }));
    const tbl = (title, cols, rows) => {
      const w = el("div", null, el("div", { className: "small", style: "font-weight:600;margin-bottom:4px", textContent: title }));
      if (!rows.length) { w.append(el("div", { className: "small muted", textContent: "nothing yet" })); return w; }
      const t = w.appendChild(el("table", { className: "tbl small" }));
      t.appendChild(el("tr", null, ...cols.map(([h]) => el("th", { textContent: h }))));
      for (const r of rows) t.appendChild(el("tr", null, ...cols.map(([, f, cls]) => { const v = f(r); return v instanceof Node ? el("td", { className: cls || "" }, v) : el("td", { className: cls || "", textContent: v == null ? "" : String(v) }); })));
      return w;
    };
    const when = (ts) => ts ? new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "";
    const draw = (R) => {
      const B = R.buckets || [], H = R.kpi?.hour || {}, Dd = R.kpi?.day || {}, P = R.kpi?.period || {}, C = R.config || {};
      head.textContent = (C.reviewer?.enabled ? `Event reviewer: on, up to ${C.reviewer.max} hosts per event, planner ${C.planner?.model || "the event reviewer's model"}` : "Event reviewer: off")
        + ` · Ask AI: ${C.chat?.enabled ? "on" : "off"}` + (C.reviewer?.integration === false ? " · Configuration > Integrations > Velociraptor is not enabled" : "")
        + `. Enrolled hosts: ${(R.enrolled || []).filter((h) => h.online).length} online of ${(R.enrolled || []).length}.`;
      kp.replaceChildren();
      for (const [l, v, t, bad] of [
        ["Look-ups (last hour)", fn(H.lookups || 0), `${fn(Dd.lookups || 0)} in 24 h: ${fn(Dd.reviewer || 0)} event reviewer, ${fn(Dd.chat || 0)} Ask AI`],
        ["Reviews with host state (24 h)", pc(Dd.pct_reviews), `${fn(Dd.events || 0)} event reviews collected host state`],
        ["Collection time", sec(Dd.avg_seconds), `average of fresh collections in 24 h; 95th percentile ${sec(Dd.p95_seconds)}`],
        ["Failed (24 h)", fn(Dd.errors || 0), `${pc(Dd.error_pct)} of look-ups failed or were refused (offline host, timeout, bad parameter)`, Dd.errors],
        ["From cache (24 h)", pc(Dd.cache_pct), `${fn(Dd.cached || 0)} look-ups answered from the 10-minute cache`],
        ["Rows read (24 h)", k1(Dd.rows), `${fn(Dd.artifacts || 0)} artifacts collected from ${fn(Dd.hosts || 0)} hosts`],
        ["Planner tokens (last hour)", k1((H.tok_prompt || 0) + (H.tok_completion || 0)), `${fn(Dd.tok_prompt || 0)} in / ${fn(Dd.tok_completion || 0)} out in 24 h · ${fn(Dd.tok_calls || 0)} planner calls`]]) {
        const k = kp.appendChild(el("div", { className: "kpi", title: t }));
        k.append(el("div", { className: "v" + (bad ? " sev-high" : ""), textContent: v }), el("div", { className: "l", textContent: l }));
      }
      { const o = box1.querySelector("canvas"); if (o) Chart.getChart(o)?.destroy(); box1.replaceChildren(); }
      const lbl = B.map((b) => R.hourly ? b.t.slice(11) : new Date(b.t + "T12:00").toLocaleDateString([], { month: "short", day: "numeric" }));
      const per = R.hourly ? "hour" : "day";
      sum.textContent = `${fn(P.lookups || 0)} look-ups · ${fn(P.errors || 0)} failed · ${fn(P.rows || 0)} rows in this period`;
      if (!(P.lookups || B.some((b) => b.calls))) box1.append(el("div", { className: "empty", textContent: "No Velociraptor look-ups in this period." }));
      else {
        const ds = [["reviewer", "Event reviewer"], ["chat", "Ask AI"], ["errors", "Failed"]].map(([k, l]) => ({ label: l, data: B.map((b) => b[k]), backgroundColor: VR_COL[k], borderColor: VR_COL[k], stack: "q", yAxisID: "y" }));
        ds.push({ label: "Planner tokens (k)", type: "line", data: B.map((b) => +((b.prompt + b.completion) / 1e3).toFixed(1)), borderColor: VR_COL.tok, backgroundColor: VR_COL.tok, pointRadius: B.length > 40 ? 0 : 2, tension: 0.2, yAxisID: "y1" });
        ds.push({ label: "Avg collection time (s)", type: "line", data: B.map((b) => b.avg_seconds), borderColor: VR_COL.secs, backgroundColor: VR_COL.secs, borderDash: [5, 4], spanGaps: true, pointRadius: B.length > 40 ? 0 : 2, tension: 0.2, yAxisID: "y1" });
        queueChart(box1.appendChild(document.createElement("canvas")), { type: "bar", data: { labels: lbl, datasets: ds }, options: { interaction: { mode: "index", intersect: false },
          scales: { x: { stacked: true, ticks: { maxRotation: 50, autoSkip: true } }, y: { stacked: true, beginAtZero: true, title: { display: true, text: `look-ups per ${per}` } },
            y1: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: "tokens (k) · seconds" } } },
          plugins: { tooltip: { callbacks: { footer: (it) => { const b = B[it[0].dataIndex]; return `${fn(b.rows)} rows · ${fn(b.cached)} from cache · ${fn(b.calls)} planner calls (${fn(b.prompt)} in / ${fn(b.completion)} out)`; } } } } } });
      }
      tabs.replaceChildren(
        tbl("Hosts", [["Host", (h) => h.host], ["OS", (h) => h.os], ["Online", (h) => h.online ? "● yes" : "○ no", ""], ["Look-ups", (h) => fn(h.lookups), "num"], ["Last seen", (h) => when(h.last_seen)]], R.enrolled || []),
        tbl("Artifacts (this period)", [["Artifact", (a) => a.artifact], ["Look-ups", (a) => fn(a.n), "num"], ["With params", (a) => fn(a.with_params), "num"], ["Ask AI", (a) => fn(a.chat), "num"], ["Failed", (a) => fn(a.errors), "num"]], (R.artifacts || []).slice(0, 15)),
        tbl("Per host (this period)", [["Host", (h) => h.host], ["Look-ups", (h) => fn(h.n), "num"], ["Avg time", (h) => sec(h.avg_seconds), "num"], ["Rows", (h) => fn(h.rows), "num"], ["Failed", (h) => fn(h.errors), "num"], ["Last error", (h) => h.last_error, "small muted"]], R.hosts || []));
      const rec = (R.recent || []).slice(0, 15);
      const det = el("details", { style: "margin-top:10px" }, el("summary", { className: "small", textContent: `Newest look-ups (${rec.length})` + ((R.errors || []).length ? ` · last failure: ${R.errors[0].host}: ${R.errors[0].error.slice(0, 90)}` : "") }));
      det.append(tbl("", [["When", (r) => when(r.ts)], ["By", (r) => r.src === "chat" ? "Ask AI" : "event reviewer"], ["Host", (r) => r.host], ["Collected", (r) => r.artifacts.join(", "), "small"],
        ["Rows", (r) => fn(r.rows), "num"], ["Time", (r) => r.cached ? "cache" : sec(r.seconds), "num"], ["Why / error", (r) => r.error || r.why, "small muted"]], rec));
      tabs.after(det);
      c.querySelectorAll(":scope > details").forEach((d) => d !== det && d.remove());
    };
    sel.onchange = async () => { localStorage.setItem("aiVrDays", sel.value); sum.textContent = "loading…"; try { draw(await api(vrUrl(+sel.value))); flushCharts(); } catch (e) { sum.textContent = "error: " + e.message; } };
    draw(R);
    return c;
  }

  function esPlannerCard(R) {
    const c = card("Searches, tokens and use in verdicts", ""); c.id = "ai-esplanner";
    const pc = (v) => (v == null ? "—" : v + "%"), k1 = (v) => (v >= 1e4 ? (v / 1e3).toFixed(0) + " k" : fn(v));
    const head = c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", style: "margin-bottom:6px" }));
    const kp = c.appendChild(Object.assign(document.createElement("div"), { className: "kpis" }));  // text nodes only: no HTML sink
    const kpRow = (H, Dd) => {
      kp.replaceChildren();
      for (const [l, v, t] of [
        ["Searches (last hour)", fn(H.queries), `${fn(Dd.queries)} in 24 h`],
        ["Tokens in (last hour)", k1(H.prompt), `${fn(Dd.prompt)} in 24 h · ${fn(H.calls)} calls this hour`],
        ["Tokens out (last hour)", k1(H.completion), `${fn(Dd.completion)} in 24 h`],
        ["Found results (24 h)", pc(Dd.hit_pct), `${fn(Dd.hits)} found something, ${fn(Dd.empty)} found nothing, ${fn(Dd.errors)} failed`],
        ["Used in verdicts (24 h)", pc(Dd.used_pct), `${fn(Dd.quoted)} verdicts quoted a value only the planner's results had, ${fn(Dd.mentions)} more talked about the searches, out of ${fn(Dd.with_searches)} reviews with planner searches`],
        ["Searches / plan", Dd.per_plan == null ? "—" : String(Dd.per_plan), `${fn(Dd.plans)} plans in 24 h`],
        ["Plan time", Dd.plan_seconds == null ? "—" : Dd.plan_seconds + " s", "average planner answer time, 24 h"],
        ["Planner failed (24 h)", fn(Dd.plan_fail), "each failure: the event reviewer planned the searches itself"]]) {
        const k = kp.appendChild(Object.assign(document.createElement("div"), { className: "kpi", title: t }));
        k.appendChild(Object.assign(document.createElement("div"), { className: "v" + (l.startsWith("Planner failed") && Dd.plan_fail ? " sev-high" : ""), textContent: v }));
        k.appendChild(Object.assign(document.createElement("div"), { className: "l", textContent: l }));
      }
    };
    const bar = c.appendChild(Object.assign(document.createElement("div"), { className: "small", style: "display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:6px" }));
    const sel = document.createElement("select"); sel.setAttribute("aria-label", "Time span");
    [[1, "Last 24 h (per hour)"], [2, "Last 48 h (per hour)"], [7, "Last 7 days"], [30, "Last 30 days"]].forEach(([v, t]) => sel.add(new Option(t, v, false, v === espSpan())));
    const sum = Object.assign(document.createElement("span"), { className: "muted" });
    bar.append(sel, sum);
    const box1 = c.appendChild(Object.assign(document.createElement("div"), { className: "chart", style: "height:260px" }));
    const box2 = c.appendChild(Object.assign(document.createElement("div"), { className: "chart", style: "height:240px;margin-top:10px" }));
    const extra = c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", style: "margin-top:6px" }));
    const draw = (R, first) => {
      const B = R.buckets || [], H = (R.kpi || {}).hour || {}, Dd = (R.kpi || {}).day || {};
      const cur = R.current && R.current.model;
      head.textContent = cur ? `Planner model: ${cur}. It writes the event reviewer's Elasticsearch searches first; the reviewer then decides with the results.`
        : "No Elasticsearch planner is set: the event reviewer plans its own searches (AI pipeline configuration > Models)." + (R.models?.length ? ` Earlier planners: ${R.models.join(", ")}.` : "");
      kpRow(H, Dd);
      {  // your weekly grades of the planner (/esqgrade): right-search % and same-call %, newest week that has grades
        const G = (R.grades || []).filter((w) => w.right_search_pct != null || w.same_call_pct != null).pop();
        for (const [l, v, t] of [["Right search (your grades)", G && G.right_search_pct != null ? G.right_search_pct + "%" : "—", G ? `week ${G.week}: ${G.up} 👍 / ${G.down} 👎 on ${G.graded} graded events` : "no grades yet: grade this week's events on the grading page"],
          ["Same call (your grades)", G && G.same_call_pct != null ? G.same_call_pct + "%" : "—", G ? `week ${G.week}: ${G.yes} yes / ${G.no} no / ${G.unsure} not sure` : "no grades yet"]]) {
          const a = kp.appendChild(Object.assign(document.createElement("a"), { className: "kpi", title: t, href: "/esqgrade" }));
          a.appendChild(Object.assign(document.createElement("div"), { className: "v", textContent: v }));
          a.appendChild(Object.assign(document.createElement("div"), { className: "l", textContent: l }));
        }
      }
      for (const b of [box1, box2]) { const o = b.querySelector("canvas"); if (o) Chart.getChart(o)?.destroy(); b.replaceChildren(); }
      const lbl = B.map((b) => R.hourly ? b.t.slice(11) : new Date(b.t + "T12:00").toLocaleDateString([], { month: "short", day: "numeric" }));
      const per = R.hourly ? "hour" : "day";
      const nq = B.reduce((a, b) => a + b.queries, 0), nt = B.reduce((a, b) => a + b.prompt + b.completion, 0);
      sum.textContent = `${fn(nq)} planner searches · ${fn(nt)} tokens in this period`;
      if (!nq && !nt) { box1.innerHTML = `<div class="empty">No planner searches in this period.</div>`; }
      else {
        const ds = [["hits", "Found results"], ["empty", "Found nothing"], ["errors", "Search failed"]].map(([k, l]) => ({ label: l, data: B.map((b) => b[k]),
          backgroundColor: ESP_COL[k], borderColor: ESP_COL[k], stack: "q", yAxisID: "y" }));
        ds.push({ label: "Planner tokens (k)", type: "line", data: B.map((b) => +((b.prompt + b.completion) / 1e3).toFixed(1)), borderColor: ESP_COL.tok, backgroundColor: ESP_COL.tok,
          pointRadius: B.length > 40 ? 0 : 2, tension: 0.2, yAxisID: "y1" });
        queueChart(box1.appendChild(document.createElement("canvas")), { type: "bar", data: { labels: lbl, datasets: ds }, options: { interaction: { mode: "index", intersect: false },
          scales: { x: { stacked: true, ticks: { maxRotation: 50, autoSkip: true } },
            y: { stacked: true, beginAtZero: true, title: { display: true, text: `planner searches per ${per}` } },
            y1: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: `tokens per ${per} (thousands)` } } },
          plugins: { tooltip: { callbacks: {
            label: (it) => it.dataset.yAxisID === "y1" ? `Tokens: ${fn(Math.round(it.parsed.y * 1e3))}` : `${it.dataset.label}: ${fn(it.parsed.y)}`,
            footer: (it) => { const b = B[it[0].dataIndex];
              return `${fn(b.queries)} planner searches · ${fn(b.std)} Syn standard · ${fn(b.reviewer)} by the reviewer\n${fn(b.calls)} planner calls: ${fn(b.prompt)} in / ${fn(b.completion)} out` +
                (b.plan_fail ? `\n${fn(b.plan_fail)} planner failures (reviewer planned)` : ""); } } } } } });
      }
      const nd = B.reduce((a, b) => a + b.searched, 0);
      if (!nd) { const e0 = document.createElement("div"); e0.className = "empty";
        e0.textContent = `No verdicts with planner searches recorded in this period yet${R.use_since ? "" : " (use in verdicts is recorded from now on)"}.`; box2.replaceChildren(e0); }
      else {
        const ds2 = [["quoted", "Verdict quoted the results"], ["mentions", "Verdict talked about the searches"], ["unused", "Not used"]].map(([k, l]) => ({ label: l,
          data: B.map((b) => k === "unused" ? Math.max(0, b.searched - b.quoted - b.mentions) : b[k]), backgroundColor: ESP_COL[k], borderColor: ESP_COL[k], stack: "u", yAxisID: "y" }));
        ds2.push({ label: "Used %", type: "line", data: B.map((b) => b.searched ? Math.round(100 * (b.quoted + b.mentions) / b.searched) : null), borderColor: "#e8e8ea", backgroundColor: "#e8e8ea",
          borderDash: [6, 4], spanGaps: true, pointRadius: B.length > 40 ? 0 : 2, tension: 0.2, yAxisID: "y1" });
        queueChart(box2.appendChild(document.createElement("canvas")), { type: "bar", data: { labels: lbl, datasets: ds2 }, options: { interaction: { mode: "index", intersect: false },
          scales: { x: { stacked: true, ticks: { maxRotation: 50, autoSkip: true } },
            y: { stacked: true, beginAtZero: true, title: { display: true, text: `verdicts with planner searches per ${per}` } },
            y1: { position: "right", min: 0, max: 100, grid: { drawOnChartArea: false }, title: { display: true, text: "% used" }, ticks: { callback: (v) => v + "%" } } },
          plugins: { tooltip: { callbacks: { label: (it) => it.dataset.yAxisID === "y1" ? `Used: ${it.parsed.y}%` : `${it.dataset.label}: ${fn(it.parsed.y)}` } } } } });
      }
      const L = Object.entries(R.labels || {}).map(([l, v]) => `${l}: ${fn(v.used)} of ${fn(v.reviews)} used`).join(" · ");
      const So = (R.sources || []).map((s) => `${s.source} ${fn(s.n)}`).join(", ");
      const E = (R.plan_errors || [])[0];
      extra.textContent = [So ? `Searched (24 h): ${So}.` : "", Dd.es_seconds != null ? `Average Elasticsearch time per search: ${Dd.es_seconds} s.` : "",
        L ? `Use by verdict (24 h): ${L}.` : "", E ? `Last planner failure ${ago(E.ts)}: ${E.error}.` : "",
        "Used = the verdict quoted a value (IP, domain, path, hash, top value or count) that was in the planner's results but not in the reviewer's prompt, or talked about the searches / logs (this also covers searches that found nothing). A heuristic, recorded" +
        (R.use_since ? ` since ${new Date(R.use_since * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}.` : " from now on.")].filter(Boolean).join(" ");
      if (!first) flushCharts();
    };
    sel.onchange = async () => { localStorage.setItem("aiEspDays", sel.value); sum.textContent = "loading…";
      try { draw(await api(espUrl(sel.value))); } catch (e) { sum.textContent = "error: " + (e.message || e); } };
    draw(R, true);
    return c;
  }

  // Monitoring > Models: "Tokens: correlation and event reviewer" - stacked bars (like Time and tokens) of the tokens the decision model (correlation),
  // the event reviewer and the calls sharing its model used per hour / day (GET /api/aireview/tokens, server aiusage.py),
  // with an estimated cost line when prices are set for those models (AI pipeline configuration > AI providers).
  const TOK_COL = { correlation: "#7fa8d9", "event-review": "#bc8cff", advice: "#e1a948", notes: "#6cc287" };
  const tokDays = () => { const v = +localStorage.getItem("aiTokDays"); return [1, 7, 30, 90].includes(v) ? v : 30; };
  const tokUrl = (d) => `/api/aireview/tokens?days=${d}&tz=${-new Date().getTimezoneOffset()}`;
  function tokenCard(R) {
    const c = card("Tokens: correlation and event reviewer", ""); c.id = "ai-tokens";
    const bar = c.appendChild(Object.assign(document.createElement("div"), { className: "small", style: "display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:4px" }));
    const sel = document.createElement("select"); sel.setAttribute("aria-label", "Time span");
    [[1, "Last 24 h (per hour)"], [7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]].forEach(([v, t]) => sel.add(new Option(t, v, false, v === tokDays())));
    const sum = Object.assign(document.createElement("span"), { className: "muted" });
    bar.append(sel, sum);
    const box = c.appendChild(Object.assign(document.createElement("div"), { className: "chart ai-tt" }));
    const draw = (R, first) => {
      const B = R.buckets || [], steps = Object.keys(R.steps || {}).filter((k) => B.some((b) => b.tokens[k]));
      const old = box.querySelector("canvas"); if (old) Chart.getChart(old)?.destroy();
      box.innerHTML = "";
      if (!B.length) { box.innerHTML = `<div class="empty">No token use recorded in this period yet.</div>`; sum.textContent = ""; return; }
      const tot = (b) => steps.reduce((a, k) => a + (b.tokens[k] || 0), 0), all = B.reduce((a, b) => a + tot(b), 0);
      const big = Math.max(...B.map(tot)) >= 2e6, U = big ? 1e6 : 1e3, un = big ? "M" : "k";
      const usd = (b) => Object.values(b.cost || {}).reduce((a, v) => a + v, 0), cost = B.reduce((a, b) => a + usd(b), 0);
      sum.textContent = `${fn(all)} tokens in total` + (R.priced ? ` · est. $${cost.toFixed(2)}` : " · no prices set for these models, so no cost line");
      const lbl = B.map((b) => R.hourly ? b.t.slice(11) : new Date(b.t + "T12:00").toLocaleDateString([], { month: "short", day: "numeric" }));
      const ds = steps.map((k) => ({ label: R.steps[k], data: B.map((b) => +((b.tokens[k] || 0) / U).toFixed(3)), borderColor: TOK_COL[k] || "#a3a3a6",
        backgroundColor: TOK_COL[k] || "#a3a3a6", stack: "t", yAxisID: "y" }));
      if (R.priced) ds.push({ label: "Est. cost ($)", type: "line", data: B.map((b) => +usd(b).toFixed(4)), borderColor: "#e06a5f", backgroundColor: "#e06a5f", borderDash: [6, 4],
        pointRadius: B.length > 40 ? 0 : 3, tension: 0.2, yAxisID: "y2" });
      const cv = box.appendChild(document.createElement("canvas"));
      queueChart(cv, { type: "bar", data: { labels: lbl, datasets: ds }, options: { interaction: { mode: "index", intersect: false },
        scales: { x: { stacked: true, ticks: { maxRotation: 50, autoSkip: true } },
          y: { stacked: true, beginAtZero: true, title: { display: true, text: `tokens per ${R.hourly ? "hour" : "day"} (${big ? "millions" : "thousands"})` } },
          ...(R.priced ? { y2: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: `US $ per ${R.hourly ? "hour" : "day"}` }, ticks: { callback: (v) => "$" + v } } } : {}) },
        plugins: { tooltip: { callbacks: {
          label: (it) => it.dataset.yAxisID === "y2" ? `Est. cost: $${it.parsed.y.toFixed(2)}` : `${it.dataset.label}: ${fn(Math.round(it.parsed.y * U))} tokens`,
          footer: (it) => { const b = B[it[0].dataIndex];
            return `Total ${fn(tot(b))} tokens (${un === "M" ? (tot(b) / 1e6).toFixed(2) + " M" : (tot(b) / 1e3).toFixed(1) + " k"})` +
              steps.filter((k) => b.calls[k]).map((k) => `\n${R.steps[k]}: ${fn(b.calls[k])} calls, ${fn(b.prompt[k] || 0)} in / ${fn(b.completion[k] || 0)} out` +
                (b.cost && b.cost[k] != null ? `, ~$${b.cost[k].toFixed(2)}` : "")).join(""); } } } } } });
      if (!first) flushCharts();  // first draw: swapIn() draws it once the box is on the page
    };
    sel.onchange = async () => { localStorage.setItem("aiTokDays", sel.value); sum.textContent = "loading…";
      try { draw(await api(tokUrl(sel.value))); } catch (e) { sum.textContent = "error: " + (e.message || e); } };
    const ms = Object.entries(R.models || {}).map(([k, v]) => `${(R.steps || {})[k] || k}: ${v.join(", ")}`).join(" · ");
    c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", style: "margin-top:6px",
      textContent: (ms ? "Models: " + ms + ". " : "") + "The decision model's tokens are counted from when this chart was added; the event reviewer's history comes from the audit log. Costs use the prices entered under AI pipeline configuration > AI providers." }));
    draw(R, true);
    return c;
  }

  // Run now / Pause buttons (.rj-run / .rj-toggle / .rj-msg) of the review job: on the monitoring status box and the schedule box
  function wireRunButtons(c, J) {
    const m = c.querySelector(".rj-msg");
    c.querySelector(".rj-run")?.addEventListener("click", async (ev) => { ev.target.disabled = true; m.textContent = "requesting…";
      try { await apiPost("/api/llm/review", { action: "run" }); m.textContent = "requested - the scheduler starts it within 20 s"; }
      catch (e) { m.textContent = "error: " + e.message; ev.target.disabled = false; } });
    c.querySelector(".rj-toggle")?.addEventListener("click", async (ev) => { ev.target.disabled = true;
      try { const r = await apiPost("/api/llm/review", { enabled: !J.enabled }); J.enabled = r.review.enabled; ev.target.textContent = J.enabled ? "Pause" : "Resume";
        m.textContent = J.enabled ? "resumed" : "paused - no scheduled runs until resumed"; }
      catch (e) { m.textContent = "error: " + e.message; } ev.target.disabled = false; });
  }
  // Configuration > Event review: the review job's schedule (Run every), Run now / Pause and its lookback window
  function reviewScheduleCard(D) {
    const C = D.review_status || {}, J = (C.jobs || [])[0];
    const c = card("Review job schedule", C.error ? `<div class="bad">Status unavailable: ${esc(C.error)}</div>` : !J ? `<div class="small muted">Review job status unavailable.</div>` : `
      <div class="small muted" style="margin-bottom:8px">When the review job runs. Each run collects and analyzes the logs that arrived since the previous run plus one event window; events are labelled continuously by the event reviewer as their correlated groups settle (Decision model card).
        Its runs and results are on <a href="#/aireview?at=ai-review-job">AI pipeline monitoring > Event review</a>.</div>
      <div class="idgrid">
        <span class="k">Schedule</span><span>${esc(every(null, J.interval_minutes))}, on a grid anchored at 05:00 UTC · next run ${J.enabled ? `${esc(until(J.next_run))} (${esc(clock(J.next_run))})` : "paused"}
          ${D.admin ? ` · <button type="button" class="rj-run"${J.running || J.requested ? " disabled" : ""}>Run now</button> <button type="button" class="rj-toggle">${J.enabled ? "Pause" : "Resume"}</button> <span class="small muted rj-msg"></span>` : ""}</span>
        <span class="k">Run every</span><span class="rj-iv" style="display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap"><input class="rj-m" type="number" min="5" max="1440" step="1" value="${J.interval_minutes || 0}" style="width:5.5em"${D.admin ? "" : " disabled"}> <span class="small">minutes</span> <span class="small rj-ivmsg"></span> <span class="small muted">${D.admin ? "5 to 1440 · saves automatically" : "only an admin can change this"}</span></span>
      </div>`);
    c.id = "ai-review-schedule";
    if (!J) return c;
    c.appendChild(lookbackCard(D));  // the lookback is a setting of this job's collect + correlate step
    if (D.admin) {
      wireRunButtons(c, J);
      const mi = c.querySelector(".rj-m"), im = c.querySelector(".rj-ivmsg"), cur = J.interval_minutes || 0; let tm = null;
      mi.oninput = () => { clearTimeout(tm); const t = parseInt(mi.value, 10) || 0; im.className = "small sev-high";
        if (t < 5 || t > 1440) { im.textContent = "between 5 and 1440 minutes"; return; }
        if (t === cur) { im.textContent = ""; return; }
        im.className = "small"; im.textContent = "saving…";
        tm = setTimeout(async () => { try { await apiPost("/api/config/review-schedule", { hours: 0, minutes: t }); im.textContent = "saved ✓"; setTimeout(() => rerender(), 600); }
          catch (e) { im.className = "small sev-high"; im.textContent = String(e.message || e); } }, 800); };
    }
    return c;
  }

  // ---- event research cost preview: re-price the recorded research runs' tokens with the model picked in the Models box
  let USAGE = null;  // {U, canvas, pv, preview} set by reviewJobCard when the usage chart exists
  // $ for one run's tokens at a price {in, out, cache_read, cache_write} per 1 M. A missing cache price falls back to the
  // input price (OpenAI bills cache writes as plain input). Runs without a cache split use the average split of the
  // runs that have one (pricing all their input as new input would overstate them ~10x).
  function runCost(u, p) {
    if (!p) return 0;
    const ip = p.in || 0, cr = p.cache_read ?? ip, cw = p.cache_write ?? ip, op = p.out || 0, mx = USAGE && USAGE.mix;
    const t = u.cache_read != null ? u.fresh * ip + u.cache_write * cw + u.cache_read * cr + u.completion * op
      : mx ? u.prompt * (mx.fresh * ip + mx.cache_write * cw + mx.cache_read * cr) + u.completion * op : u.prompt * ip + u.completion * op;
    return +(t / 1e6).toFixed(2);
  }
  function previewResearchCost(provider, model, M, current) {
    if (!USAGE) return;
    const ch = Chart.getChart(USAGE.canvas), ds = USAGE.ds;
    // The recorded runs may have used another model than the one now configured, so the configured model gets an
    // estimate too; only "no model" hides the preview.
    const same = !model, chosen = !!current && provider === current.provider && model === current.model;
    const grp = (M.custom || []).find((g) => g.provider === provider);
    const price = provider === "lmstudio" ? { in: 0, out: 0 } : ((grp ? grp.models : []).find((m) => m.id === model) || {}).price;
    USAGE.preview = same ? null : { provider, model, price };
    if (same) { USAGE.pv.textContent = ""; }
    else if (!price) { USAGE.pv.innerHTML = `<span class="warn">No price entered for ${esc(model)} (AI providers > edit > Models), so its cost can't be estimated.</span>`; }
    else {
      const v = USAGE.U.map((u) => runCost(u, price)), avg = v.reduce((a, x) => a + x, 0) / (v.length || 1);
      const rec = USAGE.U.filter((u) => u.cost_usd != null), recAvg = rec.length ? rec.reduce((a, u) => a + u.cost_usd, 0) / rec.length : null;
      USAGE.pv.innerHTML = `With <b>${esc(model)}</b>${chosen ? " (the research model)" : ""}: about <b>$${avg.toFixed(2)} per researched event</b>` +
        (recAvg != null ? ` (recorded research averaged $${recAvg.toFixed(2)})` : "") +
        `. <span class="muted">Same token counts as the recorded research re-priced at ` +
        `${esc(model)}'s price ($${price.in}/M in, $${price.out}/M out${price.cache_read != null ? `, $${price.cache_read}/M cache reads` : ""}); ` +
        `a different model would use a different number of tokens, so treat this as a rough guide.${chosen ? "" : ""}</span>`;
    }
    const data = same || !price ? USAGE.D.map(() => null) : USAGE.D.map((d) => +d.runs.reduce((a, u) => a + runCost(u, price), 0).toFixed(2));
    ds.data = data; ds.label = same || !price ? "Cost with selected model ($)" : `Cost with ${model} ($)`; ds.hidden = same || !price;
    if (ch) ch.update();
  }

  // ---- model choice (event reviewer = also the review job's, event research, chat)
  let MODELS = null;
  const loadModels = async () => { MODELS = MODELS || await api("/api/llm/models"); for (const g of MODELS.custom || []) PROV[g.provider] = g.name; return MODELS; };
  // the local server; admin-added API-key providers ("api:<id>") get their names from /api/aireview + /api/llm/models
  const PROV = { lmstudio: "Local server" };
  const optKey = (p, m) => `${p}|${m}`;
  // Settings apply as soon as they are set: the Save button is hidden and fires when the value is committed
  // (checkbox ticked, or number/text entry finished with Enter or by leaving the field).
  function autoApply(btn, inputs, run) {
    btn.style.display = "none";
    for (const i of inputs) i.addEventListener("change", () => { run ? run() : btn.onclick && btn.onclick(); });
  }
  function modelSelect(M, cur, placeholder) {
    const sel = document.createElement("select"); sel.className = "llm-sel";
    if (placeholder) sel.add(new Option(placeholder, ""));
    const groups = [["lmstudio", (M.local || []).map((m) => [m.id, m.id + (m.loaded ? " (loaded)" : "")])], ...(M.custom || []).map((g) => [g.provider, g.models.map((m) => [m.id, m.id])])];
    for (const [prov, items] of groups) {
      if (!items.length) continue;
      items.forEach(([id, label]) => sel.add(new Option(`${label} · ${PROV[prov] || prov}`, optKey(prov, id))));
    }
    if (cur && cur.model) { const k = optKey(cur.provider, cur.model); if (![...sel.options].some((o) => o.value === k)) sel.add(new Option(`${cur.model} (current, unavailable)`, k)); sel.value = k; }
    return sel;
  }
  function modelsCard(D) {
    const c = card("Models", "");
    c.id = "ai-models";
    const body = c.appendChild(document.createElement("div"));
    body.className = "llm-grid";
    const note = c.appendChild(Object.assign(document.createElement("div"), { className: "small muted" }));
    note.textContent = D.admin ? "Event reviewer: decides every proposed link, continuously, and is also used by the review job (copies matching earlier notes onto new events). Cloud models are billed per call; local models are free but need the local model server. Event research: used only when a person clicks Send to research - never on a schedule. It needs a reasoning-capable model (several tool calls per event); give it some extra reasoning tokens on its AI providers row, or pick a local reasoning model on the local model server. Chat: the Ask AI assistant, works on any model. Add cloud models in the AI providers box. Whether each model is up: AI pipeline monitoring > Models."
      : "Only an admin can change models.";
    const rows = [["correlation", "Event reviewer · review job", D.config?.correlation || {}], ["research", "Event research (Send to research only) · needs reasoning", D.research && !D.research.error ? D.research : {}],
      ["chat", "Chat (Ask AI)", D.chat || {}], ["es_planner", "Elasticsearch planner · plans the reviewer's searches", D.config?.es_planner || {}],
      ["vr_planner", "Velociraptor planner · picks the host look-ups", D.config?.vr_planner || {}]];
    loadModels().then((M) => {
      if (!(M.custom || []).length && !(M.local || []).length) note.textContent = "No models available yet: add an AI provider below, or start the local model server (NETMON_LLM_URL). " + note.textContent;
      const reasoningTokens = (provider) => (provider === "lmstudio" ? null : ((M.custom || []).find((g) => g.provider === provider) || {}).reasoning_tokens ?? null);
      for (const [sec, label, cur] of rows) {
        const r = body.appendChild(document.createElement("div")); r.className = "llm-row";
        r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: label }));
        const sel = r.appendChild(modelSelect(M, cur, sec === "correlation" ? null : sec === "es_planner" ? "— none: the event reviewer plans its own searches —" : sec === "vr_planner" ? "— none: the event reviewer's model picks them —" : "— choose a model —")); sel.disabled = !D.admin;
        if (sec === "vr_planner") r.title = "The model that picks which Velociraptor artifacts (processes, sockets, logins, services...) to collect from the hosts an event names, before the Elasticsearch planner and the event reviewer run. Used only when Velociraptor host look-ups are on (Event reviewer look-ups). None = the event reviewer's model.";
        if (sec === "es_planner") r.title = "A small model trained only to plan Elasticsearch searches (e.g. syn-esquery-flash). When set and the event reviewer may search, it writes the look-ups-first searches - each with a plain-English reason shown on the event - and the reviewer then decides with the results. Web look-ups stay with the reviewer. If the planner fails, the reviewer plans as before.";
        const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
        const warn = sec === "research" ? r.appendChild(Object.assign(document.createElement("span"), { className: "small warn" })) : null;
        const showWarn = (provider) => { if (!warn) return; const rt = reasoningTokens(provider);
          warn.textContent = rt === 0 ? " ⚠ this provider has 0 reasoning tokens set (AI providers > edit) - research quality will suffer" : ""; };
        msg.textContent = cur.model ? `now: ${PROV[cur.provider] || cur.provider} · ${cur.model}` : sec === "research" ? (D.research?.error || "not set: Send to research is unavailable until a reasoning-capable model is chosen")
          : sec === "chat" ? "not set: chat is off until a model is chosen" : sec === "es_planner" ? "now: none - the event reviewer plans its own searches" : sec === "vr_planner" ? "now: none - the event reviewer's model picks them" : "now: auto (first model the local server lists)";
        if (sec === "research") showWarn(cur.provider);
        if (sec === "research" && cur.model) previewResearchCost(cur.provider, cur.model, M, cur);
        // picking a model applies it straight away (no Save button)
        sel.onchange = async () => {
          if (!D.admin || (!sel.value && sec !== "es_planner" && sec !== "vr_planner") || sel.value === optKey(cur.provider, cur.model)) return;
          if (!sel.value && !cur.model) return;
          const [provider, ...rest] = sel.value ? sel.value.split("|") : [""], model = rest.join("|");
          if (sec === "research") { previewResearchCost(provider, model, M, cur); showWarn(provider); }
          sel.disabled = true; msg.textContent = "switching…";
          try { const r2 = await apiPost("/api/llm/config", { section: sec, provider, model }); const now = r2[sec] || {};
            cur.provider = now.provider; cur.model = now.model; msg.textContent = now.model ? `now using: ${PROV[now.provider] || now.provider} · ${now.model}` : sec === "vr_planner" ? "now: none - the event reviewer's model picks them" : "now: none - the event reviewer plans its own searches";
            if (sec === "research") { previewResearchCost(now.provider, now.model, M, cur); showWarn(now.provider); } }
          catch (e) { msg.textContent = "error: " + e.message; sel.value = optKey(cur.provider, cur.model); }
          sel.disabled = !D.admin;
        };
      }
      body.appendChild(chatEsRow(D));
      body.appendChild(chatVrRow(D));
      body.appendChild(Object.assign(document.createElement("div"), { className: "small muted",
        innerHTML: 'How many Elasticsearch and web look-ups the event reviewer may make and how many notes it is given: <a href="#/aiconfig?at=ai-p-event">Event review</a>. Event research searches and caps: <a href="#/aiconfig?at=ai-p-research">Research review</a>.' }));
    }).catch((e) => { note.textContent = "Model list unavailable: " + e.message; });
    return c;
  }
  // one card for everything that limits the event reviewer's searching: Elasticsearch + web per event, look-ups first, and what it used
  function lookupsCard(D) {
    const E = D.es_queries || {}, W = D.web_queries || {}, es = D.config?.es_queries || {}, web = D.config?.web_search || {};
    const V = D.vr_lookups || {}, vr = D.config?.velociraptor || {};
    const used = (n, r, pct) => (r ? `${fn(n || 0)} in 24 h · ${pct ?? 0}% of reviews` : `${fn(n || 0)} in 24 h`);
    const c = card("Event reviewer look-ups", `<div class="small muted" style="margin-bottom:6px">The most searches the event reviewer may run for one event review
      (the event and its related events). Lower = faster and fewer tokens; higher = more context. Saved settings apply from the next review.</div>
      ${kpis([["Elasticsearch / event", es.enabled ? fn(es.max) : "off"], ["Web / event", web.enabled ? fn(web.max) : "off"],
              ["Velociraptor hosts / event", vr.enabled ? fn(vr.max) : "off"],
              ["Velociraptor used", `${fn(V.day?.lookups || 0)} in 24 h · ${V.pct_reviews_day ?? 0}% of reviews${V.day?.avg_seconds != null ? ` · ${V.day.avg_seconds} s avg` : ""}${V.day?.errors ? ` · ${fn(V.day.errors)} failed` : ""}`],
              ["Elasticsearch used", used(E.last_day, E.reviews_day, E.pct_reviews_es_day)], ["Web used", used(W.last_day, W.reviews_day, W.pct_reviews_web_day)],
              ["Reviews citing a page (24 h)", fn(W.reviews_cited_day || 0)], ...esWriterKpis(E, D)])}
      ${esWriterNote(E)}`);
    c.id = "ai-lookups";
    const body = document.createElement("div"); body.style.cssText = "display:flex;flex-direction:column;gap:8px;margin-top:8px";
    body.append(esQueriesRow(D), webSearchRow(D), vrRow(D), lookupPlanRow(D), webCacheRow(D), reuseRow(D));
    c.appendChild(body);
    if (!D.admin) c.appendChild(Object.assign(document.createElement("div"), { className: "small muted", textContent: "Only an admin can change these." }));
    return c;
  }
  // who wrote the event reviewer's searches (since this was recorded): Syn's standard look-ups, the Elasticsearch planner, the reviewer
  function esWriterKpis(E, D) {
    const B = E.by_writer || {}, pm = D.config?.es_planner?.model || "", std = B.syn || {};
    const pl = pm ? B[pm] || {} : {}, other = Object.entries(B).filter(([k]) => k !== "syn" && k !== pm && k !== "unknown");
    const rv = other.reduce((a, [, v]) => ({ total: a.total + (v.total || 0), last_day: a.last_day + (v.last_day || 0) }), { total: 0, last_day: 0 });
    const f = (v) => `${fn(v.last_day || 0)} in 24 h · ${fn(v.total || 0)} total`;
    return [["Syn standard look-ups", f(std)], ...(pm ? [[`Planned by ${pm}`, f(pl)]] : []), ["Asked by the reviewer", f(rv)]];
  }
  function esWriterNote(E) {
    const u = (E.by_writer || {}).unknown?.total || 0;
    return `<div class="small muted" style="margin-top:4px">Who wrote each search: Syn's code (standard "who is on this system?" look-ups), the Elasticsearch planner (look-ups first), or the event reviewer (fallback and follow-up searches). The reviewer always writes the Findings.${u ? ` ${fn(u)} older searches were run before the writer was recorded.` : ""}</div>`;
  }
  // Syn web cache: the same web search / page within N days is answered from corr_llm.db instead of Firecrawl (admin)
  function webCacheRow(D) {
    const C = D.web_cache || { enabled: true, days: 7, limit: 30 };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Syn web cache" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: C.enabled !== false }));
    lab.append(" reuse web search / page results");
    const lab2 = r.appendChild(document.createElement("label")); lab2.className = "small";
    lab2.append("keep for ");
    const num = lab2.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: C.limit || 30, step: 1, value: C.days || 7 }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Days to keep cached web results"); lab2.append(" days");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const clr = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Clear cache" }));
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const kb = (b) => (b > 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round((b || 0) / 1024)) + " KB");
    const show = (c) => `${c.enabled !== false ? `on · ${c.days} days` : "off"} · ${fn(c.entries || 0)} cached (${fn(c.searches || 0)} searches, ${fn(c.pages || 0)} pages, ${kb(c.bytes)})` +
      (c.lookups_day ? ` · ${fn(c.hits_day || 0)} of ${fn(c.lookups_day)} look-ups from cache in 24 h (${c.hit_pct_day ?? 0}%)` : "") + (c.by ? ` · set by ${c.by}` : "");
    msg.textContent = D.admin ? show(C) : show(C) + " · only an admin can change this";
    chk.disabled = num.disabled = clr.disabled = !D.admin;
    autoApply(btn, [chk, num]);
    btn.onclick = async () => {
      const d = Math.round(+num.value), lim = C.limit || 30;
      if (!(d >= 1 && d <= lim)) { msg.textContent = `Enter 1-${lim} days.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/webcache", { enabled: chk.checked, days: d }); Object.assign(C, r2.web_cache || {}); msg.textContent = "saved · " + show(C); }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    clr.onclick = async () => {
      if (!confirm("Clear the Syn web cache? The next look-ups go to the web search service again.")) return;
      clr.disabled = true; msg.textContent = "clearing…";
      try { const r2 = await apiPost("/api/llm/webcache", { action: "clear" }); Object.assign(C, r2.web_cache || {}); msg.textContent = `cleared ${fn(r2.web_cache?.cleared || 0)} · ` + show(C); }
      catch (e) { msg.textContent = "error: " + e.message; }
      clr.disabled = !D.admin;
    };
    r.title = "Syn keeps the answers to the event reviewer's web searches and page reads (e.g. an IP's ipinfo.io page) in its own database, so the same look-up for another event within this many days does not go to Firecrawl again. Off: every look-up goes to the web search service. The citations still link to the live pages.";
    return r;
  }
  // Elasticsearch look-ups by the event reviewer: on/off + the most it may run for one event review (admin)
  function esQueriesRow(D) {
    const cfg = D.config?.es_queries || { enabled: false, max: 3, limit: 20 };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Elasticsearch searches · event reviewer" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: !!cfg.enabled }));
    lab.append(" event reviewer may search the logs for more context");
    const lab2 = r.appendChild(document.createElement("label")); lab2.className = "small";
    lab2.append("max per event ");
    const num = lab2.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: cfg.limit || 20, step: 1, value: cfg.max || 3 }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Maximum Elasticsearch queries per event");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => (c.enabled ? `now: on · up to ${c.max} per event` : "now: off") + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    chk.disabled = num.disabled = !D.admin;
        autoApply(btn, [chk, num]);
    btn.onclick = async () => {
      const mx = Math.round(+num.value), lim = cfg.limit || 20;
      if (!(mx >= 1 && mx <= lim)) { msg.textContent = `Enter 1-${lim} queries per event.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/esqueries", { enabled: chk.checked, max: mx }); Object.assign(cfg, r2.es_queries || {}); msg.textContent = "saved · " + show(cfg) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "When on, the event reviewer may ask for read-only searches of the Security Onion logs (Zeek, Suricata, detections, endpoint, auth) before it decides an event's links. Each search is one bounded query built and run by the host broker; the model never writes Elasticsearch DSL. The limit counts all searches for one event review (one anchor event and its up to 10 candidates).";
    return r;
  }
  // web searches by the event reviewer (Configuration > Integrations > Web search, e.g. Firecrawl): on/off + max per event review (admin)
  // Velociraptor host look-ups before the event review: on/off + from how many hosts per event (admin)
  function vrRow(D) {
    const cfg = D.config?.velociraptor || { enabled: false, max: 2, limit: 5, integration: false };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Velociraptor host look-ups" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: !!cfg.enabled }));
    lab.append(" collect what is going on on the hosts an event names (processes, sockets, logins, services) for the planner and the reviewer");
    const lab2 = r.appendChild(document.createElement("label")); lab2.className = "small";
    lab2.append("max hosts per event ");
    const num = lab2.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: cfg.limit || 5, step: 1, value: cfg.max || 2 }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Maximum Velociraptor hosts per event");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => (c.enabled ? `now: on · up to ${c.max} hosts per event` : "now: off") + (c.by ? ` (${c.by})` : "") +
      (c.enabled && !c.integration ? " · ⚠ Configuration > Integrations > Velociraptor is not enabled, so nothing is collected" : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    chk.disabled = num.disabled = !D.admin;
    autoApply(btn, [chk, num]);
    btn.onclick = async () => {
      const mx = Math.round(+num.value), lim = cfg.limit || 5;
      if (!(mx >= 1 && mx <= lim)) { msg.textContent = `Enter 1-${lim} hosts per event.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/velociraptor", { enabled: chk.checked, max: mx }); Object.assign(cfg, r2.velociraptor || {}); msg.textContent = "saved · " + show(cfg) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "When on, before the Elasticsearch planner runs, the Velociraptor planner model (Models) picks read-only artifacts to collect from the hosts the event names that run the Velociraptor agent: running processes, open sockets with their programs, accounts, logins, services, scheduled jobs. The results go to the Elasticsearch planner and the event reviewer, so both know what is going on on the host. Only a fixed list of artifacts with default parameters can be collected; a host's results are reused for 10 minutes. Off: no host look-ups and no extra model call.";
    return r;
  }

  function webSearchRow(D) {
    const cfg = D.config?.web_search || { enabled: false, max: 2, limit: 10 };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Web search · event reviewer" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: !!cfg.enabled }));
    lab.append(` event reviewer may search the web${cfg.provider ? ` (${cfg.provider})` : ""} and cite the pages it used`);
    const lab2 = r.appendChild(document.createElement("label")); lab2.className = "small";
    lab2.append("max per event ");
    const num = lab2.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: cfg.limit || 10, step: 1, value: cfg.max || 2 }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Maximum web look-ups per event");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => (c.enabled ? `now: on · up to ${c.max} per event` : "now: off") + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    chk.disabled = num.disabled = !D.admin;
    autoApply(btn, [chk, num]);
    btn.onclick = async () => {
      const mx = Math.round(+num.value), lim = cfg.limit || 10;
      if (!(mx >= 1 && mx <= lim)) { msg.textContent = `Enter 1-${lim} look-ups per event.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/websearch", { enabled: chk.checked, max: mx }); Object.assign(cfg, r2.web_search || {}); msg.textContent = "saved · " + show(cfg) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "When on, the event reviewer may search the web or read a public page (through the backend set under Configuration > Integrations > Web search, e.g. Firecrawl) to learn what a public IP, domain, signature, CVE or program is. Searches that contain LAN addresses, MACs or internal host names are refused. Pages the reviewer relied on are shown as links on the classification, the link artifacts and its internet / DNS notes. Every look-up is listed in the Event reviewer web searches card.";
    return r;
  }
  // look-ups first: a planning call that can only ask for Elasticsearch / web look-ups, before the reviewer decides (admin)
  // verdict reuse ("recycle"): a repeat of an event on the same host takes the last pipeline run's verdict for this many hours
  function reuseRow(D) {
    const cfg = D.config?.reuse || { hours: 24, max: 720 };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Reuse verdicts (recycle)" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const inp = lab.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 0, max: cfg.max || 720, step: 1, value: cfg.hours, style: "width:5em" }));
    lab.append(" hours (0 = never: every event goes through the pipeline)");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" }));
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (h) => +h ? `now: ${h} h` : "now: off (never reused)";
    msg.textContent = D.admin ? show(cfg.hours) : show(cfg.hours) + " · only an admin can change this";
    inp.disabled = btn.disabled = !D.admin;
    btn.addEventListener("click", async () => {
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/reuse", { hours: Number(inp.value) }); Object.assign(cfg, r2.reuse); inp.value = cfg.hours; msg.textContent = "saved · " + show(cfg.hours) + " (from the next review pass)"; }
      catch (e) { msg.textContent = "error: " + e.message; inp.value = cfg.hours; }
      btn.disabled = !D.admin;
    });
    r.title = "A repeat of an event on the same host (same kind, same label once counts are folded, same files, paths, users, domains and IPs) takes the verdict of the AI pipeline run within this window instead of running again; a person's Expected / Benign or closure on the original is kept. After the window it runs again. 0 = never reuse.";
    return r;
  }
  function lookupPlanRow(D) {
    const cfg = D.config?.lookup_plan || { enabled: true };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Look-ups first · event reviewer" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: cfg.enabled !== false }));
    lab.append(" plan Elasticsearch / web searches before deciding (one extra model call per review)");
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (on) => (on ? "now: on" : "now: off") + (cfg.by ? ` (${cfg.by})` : "");
    msg.textContent = D.admin ? show(chk.checked) : show(chk.checked) + " · only an admin can change this";
    chk.disabled = !D.admin;
    chk.addEventListener("change", async () => {
      chk.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/lookupplan", { enabled: chk.checked }); Object.assign(cfg, r2.lookup_plan || {}); msg.textContent = "saved · " + show(cfg.enabled) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; chk.checked = !chk.checked; }
      chk.disabled = !D.admin;
    });
    r.title = "Models tend to decide straight away and rarely ask for searches. With this on, each review (when Elasticsearch or web search is allowed) first makes a call whose answer can only be a list of look-ups; the searches run, then the reviewer decides with the results. Costs one extra model call per review (roughly the prompt tokens again).";
    return r;
  }
  // Elasticsearch searches by event research (separate from the event reviewer's setting above)
  function esResearchRow(D) {
    const R = D.research && !D.research.error ? D.research : {};
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Elasticsearch queries · event research" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: R.es_search !== false }));
    lab.append(" the research model may search the logs while researching an event");
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (on) => on ? "now: on" : "now: off";
    msg.textContent = D.admin ? show(chk.checked) : show(chk.checked) + " · only an admin can change this";
    chk.disabled = !D.admin || !D.research || !!D.research.error;
    chk.addEventListener("change", async () => {
      chk.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/research", { es_search: chk.checked }); chk.checked = r2.research.es_search !== false; msg.textContent = "saved · " + show(chk.checked) + " (from the next Send to research)"; }
      catch (e) { msg.textContent = "error: " + e.message; chk.checked = !chk.checked; }
      chk.disabled = !D.admin;
    });
    r.title = "When on, event research (Send to research) may run read-only Elasticsearch searches (es_search tool) while researching an event. Independent of the event reviewer's setting.";
    return r;
  }
  // Elasticsearch searches by the Ask AI chat (admin switch)
  function chatEsRow(D) {
    const cfg = D.config?.chat_es || { enabled: true };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Elasticsearch queries · Ask AI chat" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: cfg.enabled !== false }));
    lab.append(" Ask AI may search the logs when answering");
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (on) => on ? "now: on" : "now: off";
    msg.textContent = D.admin ? show(chk.checked) : show(chk.checked) + " · only an admin can change this";
    chk.disabled = !D.admin;
    chk.addEventListener("change", async () => {
      chk.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/chat-es", { enabled: chk.checked }); chk.checked = r2.chat_es.enabled; msg.textContent = "saved · " + show(chk.checked) + " (from the next chat message)"; }
      catch (e) { msg.textContent = "error: " + e.message; chk.checked = !chk.checked; }
      chk.disabled = !D.admin;
    });
    r.title = "When on, the Ask AI chat may run read-only Elasticsearch searches of the Security Onion logs (elasticsearch_search tool) through the host broker. Every search is written to the audit log. Independent of the event reviewer and research settings.";
    return r;
  }
  // may the Ask AI chat collect Velociraptor host state (admin; default off)
  function chatVrRow(D) {
    const cfg = D.config?.chat_vr || { enabled: false }, integ = !!D.config?.velociraptor?.integration;
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Velociraptor host look-ups · Ask AI chat" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: !!cfg.enabled }));
    lab.append(" Ask AI may collect host state (processes, sockets, logins, services) when answering");
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (on) => (on ? "now: on" : "now: off") + (on && !integ ? " · ⚠ Configuration > Integrations > Velociraptor is not enabled" : "");
    msg.textContent = D.admin ? show(chk.checked) : show(chk.checked) + " · only an admin can change this";
    chk.disabled = !D.admin;
    chk.addEventListener("change", async () => {
      chk.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/chat-vr", { enabled: chk.checked }); chk.checked = r2.chat_vr.enabled; msg.textContent = "saved · " + show(chk.checked) + " (from the next chat message)"; }
      catch (e) { msg.textContent = "error: " + e.message; chk.checked = !chk.checked; }
      chk.disabled = !D.admin;
    });
    r.title = "When on, the Ask AI chat (admins and network defenders) gets two read-only tools: velociraptor_hosts (the hosts that run the agent) and velociraptor_collect (up to 3 artifacts from the fixed read-only list on one host, at most 4 look-ups per message). Every Velociraptor query is written to the audit log (velociraptor.collect, with who asked). Independent of the event reviewer's Velociraptor look-ups.";
    return r;
  }
  // Configuration > Event review: how many notes / characters the event reviewer is given
  function notesContextCard(D) {
    const c = card("Event reviewer context notes", `<div class="small muted">Earlier notes on the hosts and internet addresses of an event are added to each event review (and to event research). Fewer = faster and fewer tokens; more = more context.</div>`);
    c.id = "ai-notes-context";
    const b = c.appendChild(document.createElement("div")); b.className = "llm-grid"; b.style.marginTop = "8px";
    b.append(notesLimitRow(D), notesCharsRow(D), notesPerSubjectRow(D), notesExpiryRow(D));
    return c;
  }
  // Monitoring > Models: each model role, where it is served and whether it answers now (GET /api/aireview/models, no tokens)
  const STATE = { up: ["up", "sev-good"], warn: ["check", "sev-medium"], down: ["down", "sev-high"], off: ["off", "sev-unknown"] };
  function modelStatusCard(D, pre) {  // pre: /api/aireview/models already in flight (the monitoring page starts it with the others)
    const c = card("Model status", `<div class="small muted">The model behind each step of the pipeline, where it is served and whether it answers right now. Checked with the
      server's health or model list (no tokens used), at most once a minute. Change models and providers: <a href="#/aiconfig?at=ai-p-models">AI pipeline configuration > Models</a>.</div>
      <div class="ms-body" style="margin-top:8px"><div class="loading inline">Checking…</div></div>`);
    c.id = "ai-model-status"; c.dataset.open = "1";
    const body = c.querySelector(".ms-body");
    const show = (M) => {
      const R = M.roles || [], n = (k) => R.filter((r) => r.state === k).length;
      body.innerHTML = kpis([["Up", fn(n("up")), n("up") ? "good" : ""], ["Down", fn(n("down")), n("down") ? "bad" : "good"], ["Check", fn(n("warn")), n("warn") ? "warn" : ""], ["Off", fn(n("off"))],
        ["Checked", esc(ago(M.checked))]]);
      body.appendChild(table(null, [
        { k: "label", t: "Step", fmt: (v, r) => `<b>${esc(v)}</b><div class="small muted">${esc({ decision: "Correlation review: decides links, labels events", reviewer: "Correlation + event review: notes, reasons, review job", research: "Research review: Send to research", chat: "Ask AI chat" }[r.role] || "")}</div>` },
        { k: "state", t: "Status", sort: (r) => ["down", "warn", "up", "off"].indexOf(r.state), fmt: (v) => `<span class="badge ${(STATE[v] || STATE.off)[1]}">${(STATE[v] || STATE.off)[0]}</span>` },
        { k: "model", t: "Model", cls: "mono small", fmt: (v) => esc(v || "—") },
        { k: "source", t: "Source", fmt: (v, r) => `${esc(v || "—")}${r.endpoint ? `<div class="mono small muted" style="word-break:break-all">${esc(r.endpoint)}</div>` : ""}` },
        { k: "ms", t: "Answer", num: true, fmt: (v) => (v == null ? "" : fn(v) + " ms") },
        { k: "detail", t: "Detail", cls: "small", fmt: (v) => esc(v || "") }], R, { limit: 10 }));
      if (D.admin) { const b = body.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Check now" })); b.style.marginTop = "8px";
        b.onclick = async () => { b.disabled = true; b.textContent = "checking…"; try { show(await api("/api/aireview/models?force=1")); } catch (e) { b.textContent = "error: " + e.message; } }; }
    };
    (pre || api("/api/aireview/models")).then(show, (e) => { body.innerHTML = `<div class="bad">Status unavailable: ${esc(e.message || e)}</div>`; });
    return c;
  }
  // Monitoring > Research review: Send to research usage, spend against the caps, waiting events
  function researchStatusCard(D) {
    const R = D.research && !D.research.error ? D.research : {}, L = R.limits || {}, J = ((D.review_status || {}).jobs || [])[0] || {};
    const RE = J.researched || [], U = (J.research_usage || []), wk = Date.now() / 1000 - 7 * 86400;
    const costs = RE.filter((r) => r.cost_usd != null).map((r) => r.cost_usd), usd = (v) => `$${(+v).toFixed(2)}`;
    const tok = U.filter((u) => (u.at || u.ts || 0) > wk).reduce((a, u) => a + (u.total || (u.prompt || 0) + (u.completion || 0)), 0);
    const day = R.spent_today_usd || 0, cap = L.max_day_usd || 0;
    const c = card("Event research", D.research?.error ? `<div class="bad">Unavailable: ${esc(D.research.error)}</div>` : `
      <div class="small muted">Event research runs only when someone clicks <b>Send to research</b> on an event; its verdict replaces the event reviewer's.
        Model ${R.model ? `<span class="mono">${esc(R.model)}</span> (${esc(R.provider_name || R.provider)})` : "<b>not set</b>"} · caps and web access: <a href="#/aiconfig?at=ai-p-research">AI pipeline configuration > Research review</a>.</div>
      ${kpis([["Spent today", cap ? `${usd(day)} of ${usd(cap)}` : usd(day), cap && day >= cap ? "bad" : ""], ["Events researched", fn(RE.length)],
        ["Researched (7 d)", fn(RE.filter((r) => (r.at || 0) > wk).length)], ["Avg cost / event", costs.length ? usd(costs.reduce((a, v) => a + v, 0) / costs.length) : "—"],
        ["Tokens (7 d)", fn(tok)], ["Waiting for a person", fn((D.review_status || {}).queue?.count || 0), (D.review_status || {}).queue?.count ? "warn" : "good"],
        ["Web access", R.web_research ? "on" : "off"], ["Elasticsearch", R.es_search !== false ? "on" : "off"]])}
      <div class="small muted" style="margin-top:6px">Daily token and cost totals: <a href="#/aireview?at=ai-usage">Time and tokens</a>.</div>`);
    c.id = "ai-research-status";
    if (!D.research?.error) {
      // every researched event: what it cost. A batch of events shares one conversation, so its tokens and cost are split evenly.
      const evc = document.createElement("div"); evc.style.marginTop = "12px";  // moved here from Time and tokens (user request)
      evc.innerHTML = `<h3 style="margin:0 0 4px">Researched events</h3>`;
      evc.appendChild(RE.length ? table(null, [
        { k: "at", t: "When", fmt: (v) => esc(clock(v)), sort: (r) => r.at || 0 },
        { k: "label", t: "Event", fmt: (v, r) => `<span class="badge sev-info">${esc(TYPE[r.type] || r.type || "")}</span> ${esc(v || r.id || "")}`, sort: (r) => r.label || "" },
        { k: "model", t: "Model", cls: "small" },
        { k: "total", t: "Tokens", num: true, fmt: (v, r) => `${fn(v || 0)}${r.cache_read ? ` <span class="muted small" title="cache re-reads, billed at a fraction of the input price">(+${fn(r.cache_read)} cached)</span>` : ""}`, sort: (r) => r.total || 0 },
        { k: "cost_usd", t: "Cost", num: true, fmt: (v) => (v == null ? '<span class="muted" title="no price entered for this model">n/a</span>' : "$" + v.toFixed(v < 0.1 ? 3 : 2)), sort: (r) => r.cost_usd ?? -1 },
        { k: "batch", t: "Shared with", num: true, fmt: (v) => (v > 1 ? `${v - 1} other${v > 2 ? "s" : ""}` : "-"), sort: (r) => r.batch || 1 },
      ], RE, { sort: "at", limit: 25 }) : Object.assign(document.createElement("div"), { className: "small muted", textContent: "No events researched yet since this was added. Each event researched with Send to research is listed here with its tokens and cost." }));
      c.appendChild(evc);
    }
    return c;
  }
  // Nightly host note consolidation (notes_consolidate.py): settings, Consolidate now, last runs
  function notesConsolidateCard(D) {
    const N = D.notes_consolidate || {};
    const c = card("Host note consolidation", N.error ? `<div class="bad">Unavailable: ${esc(N.error)}</div>` : "");
    c.id = "ai-notes-consolidate";
    if (N.error) return c;
    const st = N.status || {}, tzLocal = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    const kp = c.appendChild(document.createElement("div"));
    const last = (N.runs || [])[0];
    kp.innerHTML = kpis([["Host notes", fn(N.notes || 0)], ["AI notes it may merge", fn(N.editable || 0)], ["Hosts to do", fn(N.pending || 0)],
      ["Last run", last ? `${fn(last.notes_before)} → ${fn(last.notes_after)}` : "never"]]);
    const intro = c.appendChild(Object.assign(document.createElement("div"), { className: "small muted" }));
    intro.textContent = `Once a night the event reviewer model (${N.model || "AI pipeline configuration > Models, Event reviewer"}) reads each host's AI-written notes and merges the ones that repeat or overlap. Notes written or approved by a person are never changed. A merge that would drop an IP, domain, port, path or fingerprint is rejected and the notes stay as they were. Hosts whose notes have not changed since their last pass are skipped. The notes database is backed up before each run.`;
    const row = c.appendChild(document.createElement("div")); row.className = "llm-row";
    row.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Nightly run" }));
    const lab = row.appendChild(document.createElement("label")); lab.className = "small";
    const chk = lab.appendChild(Object.assign(document.createElement("input"), { type: "checkbox", checked: !!N.enabled }));
    lab.append(" every night at ");
    const tm = lab.appendChild(Object.assign(document.createElement("input"), { type: "time", value: N.time || "03:00" }));
    tm.setAttribute("aria-label", "Consolidation time");
    lab.append(` (${N.tz || "UTC"})`);
    const msg = row.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (n) => (n.enabled ? `next: ${clock(n.next)} (${until(n.next)})` : "off") + (n.by ? ` · set by ${n.by}` : "");
    msg.textContent = D.admin ? show(N) : show(N) + " · only an admin can change this";
    chk.disabled = tm.disabled = !D.admin;
    const save = async () => {
      msg.textContent = "saving…";
      try { const r = await apiPost("/api/llm/notes-consolidate", { enabled: chk.checked, time: tm.value, tz: tzLocal }); Object.assign(N, r.notes_consolidate || {});
        lab.lastChild.textContent = ` (${N.tz})`; msg.textContent = "✓ saved · " + show(N); }
      catch (e) { msg.textContent = "Not saved: " + e.message; }
    };
    chk.addEventListener("change", save); tm.addEventListener("change", save);
    const brow = c.appendChild(document.createElement("div")); brow.className = "llm-row";
    brow.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Run now" }));
    const btn = brow.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: st.running ? "Consolidating…" : "Consolidate now" }));
    btn.disabled = !D.admin || !!st.running;
    const bm = brow.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const prog = (s) => s.running ? `running (${s.trigger}${s.by ? ", " + s.by : ""}): ${s.subjects_done}/${s.subjects_total} hosts, ${fn(s.notes_before)} → ${fn(s.notes_after)} notes so far` + (s.current ? ` · ${s.current}` : "") : (s.error ? "last run failed: " + s.error : "");
    bm.textContent = prog(st);
    let poll = null;
    const watch = () => { clearInterval(poll); poll = setInterval(async () => {
      if (!document.body.contains(c)) return clearInterval(poll);
      try { const n = await api("/api/llm/notes-consolidate"); bm.textContent = prog(n.status || {});
        if (!n.status?.running) { clearInterval(poll); btn.disabled = !D.admin; btn.textContent = "Consolidate now"; bm.textContent = "done · " + (n.runs?.[0] ? `${fn(n.runs[0].notes_before)} → ${fn(n.runs[0].notes_after)} notes on ${n.runs[0].subjects} hosts` : ""); } } catch (e) { /* keep polling */ }
    }, 10000); };
    if (st.running) watch();
    btn.onclick = async () => {
      btn.disabled = true; btn.textContent = "Consolidating…"; bm.textContent = "starting…";
      try { await apiPost("/api/llm/notes-consolidate", { action: "run" }); bm.textContent = "started · progress updates every 10 s"; watch(); }
      catch (e) { bm.textContent = "error: " + e.message; btn.disabled = false; btn.textContent = "Consolidate now"; }
    };
    if ((N.runs || []).length) c.appendChild(table(null, [
      { k: "started", t: "Started", fmt: (v) => esc(clock(v)) }, { k: "trigger", t: "How", fmt: (v, r) => esc(v === "schedule" ? "nightly" : (r.by || v)) },
      { k: "subjects", t: "Hosts", num: true, fmt: fn }, { k: "notes_before", t: "Notes before", num: true, fmt: fn }, { k: "notes_after", t: "after", num: true, fmt: fn },
      { k: "rejected", t: "Merges rejected", num: true, fmt: (v) => fn(v || 0) }, { k: "failed", t: "Failed requests", num: true, fmt: fn },
      { k: "ended", t: "Took", fmt: (v, r) => esc(v && r.started ? dur(Math.round(v - r.started)) : "") }, { k: "error", t: "Error", cls: "small", fmt: (v) => esc(v || "") }],
      N.runs, { search: false, limit: 10 }));
    return c;
  }
  // Host / user notes given to the event reviewer with each event (admin sets the cap; more notes = more tokens in)
  function notesLimitRow(D) {
    const cfg = D.config?.context_notes || { max: 7, limit: 100, default: 7 };
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Notes per event" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    lab.append("host + user notes the event reviewer sees for each event, max ");
    const num = lab.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: cfg.limit, step: 1, value: cfg.max }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Maximum host and user notes per event");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => `now: up to ${c.max} per event (default ${c.default}, limit ${c.limit})` + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    num.disabled = !D.admin;
    autoApply(btn, [num]);
    btn.onclick = async () => {
      const mx = Math.round(+num.value);
      if (!(mx >= 1 && mx <= cfg.limit)) { msg.textContent = `Enter 1-${cfg.limit} notes per event.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/notes", { max: mx }); Object.assign(cfg, r2.context_notes || {}); msg.textContent = "saved · " + show(cfg) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "Host notes about the hosts an event involves and notes / profiles of the accounts it names are added to each event the event reviewer sees. Raising this gives it more context (and more input tokens: see Avg tokens in / event); lowering it makes reviews cheaper.";
    return r;
  }
  // Most notes stored per host / user / domain (admin)
  function notesPerSubjectRow(D) {
    const cfg = D.config?.context_notes || {}, hi = cfg.per_subject_limit || 500, def = cfg.per_subject_default || 40;
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Notes per host / user" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    lab.append("most notes kept for one host, user or domain, max ");
    const num = lab.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 1, max: hi, step: 1, value: cfg.per_subject || def }));
    num.style.width = "4.5em"; num.setAttribute("aria-label", "Maximum notes stored per host or user");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => `now: up to ${c.per_subject} per host / user (default ${def}, limit ${hi})` + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    num.disabled = !D.admin;
    autoApply(btn, [num]);
    btn.onclick = async () => {
      const v = Math.round(+num.value);
      if (!(v >= 1 && v <= hi)) { msg.textContent = `Enter 1-${hi} notes.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/notes", { per_subject: v }); Object.assign(cfg, r2.context_notes || {}); msg.textContent = "saved · " + show(cfg); }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "How many notes the AI jobs and people can store for one host, user or domain. Once a subject is full, new notes are refused until old ones are updated or deleted. Existing notes are never removed when you lower this. This is the storage cap; 'Notes per event' above is how many the event reviewer reads.";
    return r;
  }
  // Days an unused host note is kept before it is deleted (admin; 0 = never)
  function notesExpiryRow(D) {
    const cfg = D.config?.context_notes || {}, hi = cfg.expire_days_limit || 3650, def = cfg.expire_days_default || 30;
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Note expiry" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    lab.append("delete a host note when it has not been used for ");
    const num = lab.appendChild(Object.assign(document.createElement("input"), { type: "number", min: 0, max: hi, step: 1, value: cfg.expire_days ?? def }));
    num.style.width = "5em"; num.setAttribute("aria-label", "Days an unused host note is kept");
    lab.append(" days (0 = never)");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => (c.expire_days ? `now: ${c.expire_days} days` : "now: never expire") + ` (default ${def}, 0-${hi})` + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    num.disabled = !D.admin;
    autoApply(btn, [num]);
    btn.onclick = async () => {
      const v = Math.round(+num.value);
      if (!(num.value !== "" && v >= 0 && v <= hi)) { msg.textContent = `Enter 0-${hi} days.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/notes", { expire_days: v }); Object.assign(cfg, r2.context_notes || {}); msg.textContent = "saved · " + show(cfg); }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "Every host, internet, DNS and pod note carries the date it was created and the date it was last used. A note is used when an AI job reads it for an event or host it involves (event reviewer, event research, review job), or when a person edits, accepts or rejects it; each use restarts its clock. A note that goes unused for this many days is deleted (checked hourly). Each note shows how long it has left. 0 turns expiry off.";
    return r;
  }
  // Total characters of notes in one review prompt (below Notes per event)
  function notesCharsRow(D) {
    const cfg = D.config?.context_notes || {}, lo = cfg.chars_min || 1000, hi = cfg.chars_limit || 100000, def = cfg.chars_default || 6000;
    const r = document.createElement("div"); r.className = "llm-row";
    r.appendChild(Object.assign(document.createElement("span"), { className: "k", textContent: "Note characters" }));
    const lab = r.appendChild(document.createElement("label")); lab.className = "small";
    lab.append("total characters of notes in one review request, max ");
    const num = lab.appendChild(Object.assign(document.createElement("input"), { type: "number", min: lo, max: hi, step: 500, value: cfg.chars || def }));
    num.style.width = "6.5em"; num.setAttribute("aria-label", "Total note characters per review request");
    const btn = r.appendChild(Object.assign(document.createElement("button"), { type: "button", textContent: "Save" })); btn.disabled = true;
    const msg = r.appendChild(Object.assign(document.createElement("span"), { className: "small muted" }));
    const show = (c) => `now: ${c.chars} characters (default ${c.chars_default}, ${c.chars_min}-${c.chars_limit}; about ${Math.round(c.chars / 4)} tokens)` + (c.by ? ` (${c.by})` : "");
    msg.textContent = D.admin ? show(cfg) : show(cfg) + " · only an admin can change this";
    num.disabled = !D.admin;
    autoApply(btn, [num]);
    btn.onclick = async () => {
      const n = Math.round(+num.value);
      if (!(n >= lo && n <= hi)) { msg.textContent = `Enter ${lo}-${hi} characters.`; return; }
      btn.disabled = true; msg.textContent = "saving…";
      try { const r2 = await apiPost("/api/llm/notes", { chars: n }); Object.assign(cfg, r2.context_notes || {}); msg.textContent = "saved · " + show(cfg) + " (from the next review)"; }
      catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
    };
    r.title = "The notes picked for each event are cut off once this many characters are in the request, whatever Notes per event allows (one note is at most 300-400 characters). A request that also has several candidate events shares the budget. More characters = more input tokens and slower reviews; the single-link re-check uses a third of it.";
    return r;
  }
  // ---- review limits (admin or network defender): link types and events that are never sent to the event reviewer
  const TYPE_INFO = {
    alert: "Watcher alerts: the 15-minute watcher's urgent notices (new device, host notice, policy breach). The most numerous event type.",
    vuln: "Open fix-list issues: vulnerabilities and misconfigurations (code scan findings, endpoint protection off, recurring system errors). Time-less state, related to events by host.",
    finding: "Behaviour findings from the analysis: new signatures, port spikes, newly registered domains and other anomalies per device. Threat-intel hits are the Threat intel type, not findings.",
    seg: "Segmentation: cross-zone traffic (e.g. DMZ or server zone reaching into another zone) reported as issues and findings, one per port. Very high volume.",
    seg_high: "Segmentation, high: cross-zone flows on admin / remote-control ports (SSH, RDP, SMB, WinRM, databases, Docker and Kubernetes APIs).",
    seg_medium: "Segmentation, medium: cross-zone flows on odd ports that are neither admin nor standard.",
    seg_low: "Segmentation, low: cross-zone flows on standard ports (HTTP, HTTPS, DNS, mail and similar).",
    ids: "IDS events: Suricata rules seen in the window, one event per signature.",
    host: "Endpoint host findings from the agents (new network destinations, processes, policy drift).",
    alarm: "AI alarms: rollups over the events above.",
    ti: "Threat-intel hits: traffic to or from IPs and domains on blocklists.",
    gw: "UniFi gateway events: IPS threats, WAN, VPN and device events.",
    adm: "Admin sessions (SSH, RDP and similar) between hosts.",
  };
  const tip = (t) => `<span class="info-i" tabindex="0" data-tip="${esc(TYPE_INFO[t] || t)}" role="button" aria-label="About ${esc(t)} events" style="cursor:help;display:inline-block;width:1.2em;height:1.2em;line-height:1.2em;text-align:center;border-radius:50%;background:var(--line,#555);color:#fff;font-size:11px;margin-left:3px">i</span>`;
  if (!window._infoTip) {
    window._infoTip = true;
    let b = null;
    const hide = () => { b?.remove(); b = null; };
    const show = (el) => {
      hide();
      b = document.createElement("div");
      b.textContent = el.dataset.tip;
      b.style.cssText = "position:fixed;z-index:9999;max-width:320px;padding:8px 10px;border-radius:6px;background:#1b1b20;color:#e9e7e2;border:1px solid #5c5c63;font-size:13px;line-height:1.35;box-shadow:0 4px 14px rgba(0,0,0,.5)";
      document.body.appendChild(b);
      const r = el.getBoundingClientRect();
      b.style.left = Math.max(8, Math.min(innerWidth - b.offsetWidth - 8, r.left)) + "px";
      b.style.top = (r.bottom + 6 + b.offsetHeight > innerHeight ? Math.max(8, r.top - b.offsetHeight - 6) : r.bottom + 6) + "px";
    };
    document.addEventListener("click", (e) => { const i = e.target.closest?.(".info-i"); if (i) { e.preventDefault(); e.stopPropagation(); b && b._for === i ? hide() : (show(i), b._for = i); } else hide(); }, true);
    document.addEventListener("mouseover", (e) => { const i = e.target.closest?.(".info-i"); if (i) { show(i); b._for = i; } });
    document.addEventListener("mouseout", (e) => { if (e.target.closest?.(".info-i")) hide(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") hide(); });
    addEventListener("hashchange", hide);
  }
  const pairTip = (pr) => pr.split("-").map((t) => `<span class="mono small">${esc(t)}</span>${tip(t)}`).join(" – ");
  function limitsCard(D) {
    const Lm = D.limits || { pairs: [], top_events: [], excluded: [] };
    const LH = Math.round(Number(Lm.links_hours)) || 24, Sn = Lm.snapshot || {};
    const c = card(`Review limits (${fn(Lm.total || 0)} candidate links, last ${LH} h)`, `
      <div class="small muted">Links that are skipped or excluded here are never sent to the event reviewer (no model call) and leave the queue. Links that already have a verdict are kept.
        Changes apply from the next review round.</div>
      <div class="rl-class" style="margin:10px 0 4px"><label><input type="checkbox" class="rl-cls"> <b>Classify events</b></label>
        <span class="small muted">When on, once every correlation of an event has been reviewed the AI decides whether the event is <b>suspicious</b>, <b>benign</b> or <b>expected</b> and adds that flair to the event (Related column). Re-done when its links change; up to ${20} events per round, using the event reviewer model.</span>
        <div class="small rl-clsinfo" style="margin-top:3px"></div></div>
      <div class="rl-win" style="margin:10px 0 4px"><b>Time window</b>
        events are only correlated within <b class="rl-wmax"></b> minutes of each other: the <b>event window</b>, set under
        <a href="#/eppolicy/site?at=event_window_minutes">Settings &gt; Endpoint policy &gt; Site &gt; event_window_minutes</a>. The same setting is the review job's coverage and the event reviewer's settle wait.
        Events without a time, such as open vulnerabilities, always count. Links that already have a verdict are kept.
        <div class="small rl-winfo" style="margin-top:3px"></div></div>
      <div class="rl-disc" style="margin:10px 0 4px"><b>Discard old verdicts</b>
        not seen for more than <input type="number" class="rl-dmax" min="0" step="any" style="width:6em"> days
        <button type="button" class="rl-dsave">Save</button>
        <span class="small rl-dmsg"></span>
        <span class="small muted">0 = keep forever. A verdict is "seen" while its two events are still a candidate link in the newest snapshot. Verdicts nobody has seen for longer than this (and their evidence) are deleted, checked hourly, to keep the database small; a link that comes back is simply reviewed again. Verdicts set by a person are kept.</span>
        <div class="small rl-dinfo" style="margin-top:3px"></div></div>
      <div style="margin:10px 0 4px"><b>Max links per event</b> <input type="number" class="rl-max" min="0" max="${Lm.limit_range || 200}" step="1" style="width:5em">
        <button type="button" class="rl-maxsave">Save</button>
        <span class="small muted">Each event is reviewed against at most this many links, best-scoring first (0 = no cap). Applies to links without a verdict; a link needs room at both of its events.</span></div>
      <h3 style="margin:10px 0 4px">Correlation Event Type Pairs</h3>
      <div class="small muted">Each cell is the pair of its row and column type (the matrix is symmetric, so only the upper triangle is shown). Click a cell to switch it between <b>review</b> (on) and <b>skip</b> (off).</div>
      <div class="small rl-pinfo" style="margin-top:4px"></div>
      <div class="rl-pairs" style="overflow-x:auto;margin-top:6px"></div>
      <div class="small muted rl-msg" style="margin-top:6px">${D.can_limit ? "" : "Only an admin or network defender can change these limits."}</div>`);
    c.id = "ai-limits";
    const msg = c.querySelector(".rl-msg");
    const post = async (b, quiet) => { msg.textContent = "saving…";
      try { await apiPost("/api/llm/review-limits", b); msg.textContent = "saved"; if (!quiet) refresh(); }
      catch (e) { msg.textContent = "error: " + e.message; } };
    const cls = c.querySelector(".rl-cls"), clsi = c.querySelector(".rl-clsinfo"), esCfg = D.config?.es_queries || {};
    cls.checked = !!Lm.classify; cls.disabled = !D.can_limit;
    const cc = Lm.class_counts || {}, ccn = ["suspicious", "benign", "expected"].map((k) => `<span class="note-v v-${k}">${k}</span> ${fn(cc[k] || 0)}`).join(" ");
    clsi.innerHTML = `${Lm.classify ? "<b>On</b>" : "Off"} · classified so far: ${ccn}` +
      ` · Elasticsearch for the event reviewer: ${esCfg.enabled ? `<b>on</b> (up to ${esCfg.max} look-ups per event, used for classification too)` : `off${D.admin ? ' <button type="button" class="rl-es">Let the event reviewer use Elasticsearch</button>' : " (an admin can turn it on in the Models box)"}`}`;
    const esb = clsi.querySelector(".rl-es");
    const enableEs = async () => { await apiPost("/api/llm/esqueries", { enabled: true, max: esCfg.max || 3 }); };
    if (esb) esb.onclick = async () => { try { await enableEs(); refresh(); } catch (e) { msg.textContent = "error: " + e.message; } };
    cls.onchange = async () => {
      try {
        if (cls.checked && !esCfg.enabled && D.admin && confirm("Also let the event reviewer search Elasticsearch (read-only Security Onion logs) for more context when it classifies events and reviews links?")) await enableEs();
        await post({ classify: cls.checked });
      } catch (e) { msg.textContent = "error: " + e.message; }
    };
    const wo = Lm.window_out || {};
    c.querySelector(".rl-wmax").textContent = fn(Lm.window_minutes || 0);
    c.querySelector(".rl-winfo").textContent = `Now outside the window: ${fn(wo.links || 0)} candidate links (newest snapshot).`;
    {
      const t = (s) => s ? new Date(s * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "?";
      const part = Lm.links_since && Date.now() / 1000 - Lm.links_since < LH * 3600 - 600;
      const snapMin = Sn.w0 && Sn.w1 ? Math.round((Sn.w1 - Sn.w0) / 60) : null;
      c.querySelector(".rl-pinfo").innerHTML =
        `<b>The number in each cell</b> is the distinct candidate links of that pair seen in the <b>last ${LH} hours</b>` +
        (part ? ` (<b>counting since ${esc(t(Lm.links_since))}</b>, when recording started; it fills up to ${LH} h)` : ` (since ${esc(t(Lm.links_since))})`) + `.
        A correlation map is built for every 5-minute snapshot; each link found in any of them is counted once, however many snapshots it was in, and drops out ${LH} h after it was last seen.
        Links that already have a verdict are counted too. A <b>candidate link</b> is two events that share a host, IP, domain or account (one on most events does not count),
        happened within the event window (<b>${fn(Lm.window_minutes || 0)} min</b>) of each other (open vulnerabilities have no time and always qualify), and score at least 1.5;
        each event keeps its best 10 links, at most 4 to any one type.
        <br>Newest snapshot${Sn.w1 ? ` (${esc(t(Sn.w0))} – ${esc(t(Sn.w1))}${snapMin != null ? `, ${fn(snapMin)} min` : ""})` : ""}: ${fn(Sn.events || 0)} events, ${fn(Sn.links || 0)} candidate links; hover a cell for its own count.
        Switching a cell to skip affects links not yet decided, from the next review round.`;
    }
    const dmax = c.querySelector(".rl-dmax"), dsv = c.querySelector(".rl-dsave"), di = Lm.discard || {};
    dmax.value = Lm.discard_days || 0; dmax.disabled = dsv.disabled = !D.can_limit;
    c.querySelector(".rl-dinfo").textContent = `${fn(di.total || 0)} verdicts stored` + (Lm.discard_days ? ` · ${fn(di.would || 0)} would be discarded now` : " · retention off") +
      (di.at ? ` · last pass ${new Date(di.at * 1000).toLocaleString()}: removed ${fn(di.removed || 0)}` : "");
    dsv.onclick = async () => { const dm = c.querySelector(".rl-dmsg"); dm.textContent = "saving…";
      try { await apiPost("/api/llm/review-limits", { discard_days: +dmax.value || 0 }); dm.textContent = "saved"; refresh(); }
      catch (e) { dm.textContent = "error: " + e.message; } };
    autoApply(dsv, [dmax]);
    const mx = c.querySelector(".rl-max"), mxb = c.querySelector(".rl-maxsave");
    mx.value = Lm.max_links || 0; mx.disabled = mxb.disabled = !D.can_limit;
    mxb.onclick = () => post({ max_links: mx.value === "" ? 0 : +mx.value });
    autoApply(mxb, [mx]);
    const pairs = c.querySelector(".rl-pairs");
    {
      const pm = {}, pl = {}, ps = {}, MODES = ["review", "skip"], MC = { review: "#1f7a3a", skip: "#8a2a2a" };
      const ts = new Set();
      for (const p of Lm.pairs || []) { pm[p.pair] = p.mode; pl[p.pair] = p.links; ps[p.pair] = p.snapshot || 0; for (const t of p.pair.split("-")) ts.add(t); }
      // every type is split by severity (ids_high ...); columns are grouped by type, then low / medium / high
      const ORDER = ["ids", "alert", "alarm", "admin", "ti", "gw", "host", "finding", "vuln", "seg"], SV = ["high", "medium", "low"];
      const SVC = { high: "#c0392b", medium: "#b8860b", low: "#4a7c59" };
      const parse = (t) => { const m = /^(.+)_(low|medium|high)$/.exec(t); return m ? [m[1], m[2]] : [t, ""]; };
      const oi = (b) => { const i = ORDER.indexOf(b); return i < 0 ? 99 : i; };
      const types = [...ts].sort((a, b) => { const [ba, sa] = parse(a), [bb, sb] = parse(b); return oi(ba) - oi(bb) || ba.localeCompare(bb) || SV.indexOf(sa) - SV.indexOf(sb); });
      const bases = [...new Set(types.map((t) => parse(t)[0]))];
      const cell = (k, x) => { if (!(k in pm)) return `<td style="text-align:center;color:#666;${x}">·</td>`;
        return `<td style="padding:2px;${x}"><button type="button" data-pair="${esc(k)}" class="rl-cell" ${D.can_limit ? "" : "disabled"} title="${esc(k)}: ${pm[k]} · ${fn(pl[k] || 0)} candidate links in the last ${LH} h, ${fn(ps[k] || 0)} in the newest snapshot" style="width:100%;min-width:5.5em;border:1px solid ${MC[pm[k]]};background:${MC[pm[k]]}33;border-radius:4px;padding:2px 6px;cursor:pointer;color:inherit"><b>${esc(pm[k])}</b><br><span class="small muted">${fn(pl[k] || 0)}</span></button></td>`; };
      const sevTag = (t) => { const s = parse(t)[1]; return `<span class="small" style="color:${SVC[s] || "inherit"}">${esc(s || "-")}</span>`; };
      const gstyle = (i) => (i === 0 || parse(types[i])[0] !== parse(types[i - 1])[0]) ? "border-left:2px solid #555;" : "";
      const head1 = `<tr><th></th><th></th>${bases.map((b) => `<th colspan="${types.filter((t) => parse(t)[0] === b).length}" style="text-align:center;border-left:2px solid #555;padding:2px 8px"><span class="mono small">${esc(b)}</span>${tip(b)}</th>`).join("")}</tr>`;
      const head2 = `<tr><th></th><th></th>${types.map((t, i) => `<th style="text-align:center;${gstyle(i)}">${sevTag(t)}</th>`).join("")}</tr>`;
      pairs.innerHTML = `<table style="border-collapse:separate;border-spacing:3px"><thead>${head1}${head2}</thead><tbody>` +
        types.map((r, i) => { const [rb] = parse(r), first = i === 0 || parse(types[i - 1])[0] !== rb;
          return `<tr${first ? ' style="border-top:2px solid #555"' : ""}>` +
            (first ? `<th rowspan="${types.filter((t) => parse(t)[0] === rb).length}" style="text-align:right;padding-right:8px;vertical-align:middle"><span class="mono small">${esc(rb)}</span>${tip(rb)}</th>` : "") +
            `<th style="text-align:right;padding-right:6px">${sevTag(r)}</th>` +
            types.map((c, j) => j < i ? "<td></td>" : cell(pairKey(r, c), gstyle(j))).join("") + "</tr>"; }).join("") + "</tbody></table>";
      for (const b of pairs.querySelectorAll(".rl-cell")) b.onclick = () => {
        const k = b.dataset.pair; pm[k] = MODES[(MODES.indexOf(pm[k]) + 1) % MODES.length];
        b.querySelector("b").textContent = pm[k]; b.style.borderColor = MC[pm[k]]; b.style.background = MC[pm[k]] + "33"; b.title = `${k}: ${pm[k]}`;
        (pairs._chg = pairs._chg || {})[k] = pm[k];  // only the cells you touched are saved; the rest keep inheriting
        clearTimeout(pairs._t); pairs._t = setTimeout(() => { const c = pairs._chg; pairs._chg = {}; post({ pair_modes: c }, true); }, 250);  // saved at once (rapid clicks share one request); no page reload
      };
    }
    return c;
  }
  // ---- event kinds the event reviewer labels (review / skip), grouped by type (Event review part; settings in review_limits.event_kinds)
  function eventKindsCard(D) {
    const Lm = D.limits || {}, LH = Math.round(Number(Lm.links_hours)) || 24;
    const c = card("Event kinds", `<div class="small muted">Which kinds of event the <b>event reviewer</b> labels. Every event is still recorded and correlated
        (its links are found and decided in Correlation review, and it shows as related on other events); a kind switched to <b>skip</b> is never sent to the
        event reviewer (no model call), is left out of its group's review, and shows <i>Not reviewed: kind off</i>. Click a kind to switch it;
        the buttons on a type switch all of its kinds. Hover a kind for what it means. Every kind seen in the last 30 days is listed (from the stored events); the number is its events in the last 24 h, then (if more) in 30 days; hover for the newest snapshot. New kinds are reviewed until switched off.
        Changes apply from the next review round; labels already given stay.</div>
      <div class="rl-kinds" style="margin-top:6px"></div>
      <div class="small muted rk-msg" style="margin-top:6px">${D.can_limit ? "" : "Only an admin or network defender can change these."}</div>`);
    c.id = "ai-kinds";
    const msg = c.querySelector(".rk-msg");
    const post = async (b) => { msg.textContent = "saving…";
      try { await apiPost("/api/llm/review-limits", b); msg.textContent = "saved"; } catch (e) { msg.textContent = "error: " + e.message; } };
    {  // ---- event kinds the event reviewer labels (review / skip), grouped by type
      const kw = c.querySelector(".rl-kinds"), MC = { review: "#1f7a3a", skip: "#8a2a2a" };
      const K = Lm.kinds || [], ORDER = ["alarm", "alert", "ids", "ti", "host", "finding", "admin", "gw", "vuln", "seg"];
      const byT = {};
      for (const k of K) (byT[k.type] = byT[k.type] || []).push(k);
      const types = Object.keys(byT).sort((a, b) => ((ORDER.indexOf(a) + 1) || 99) - ((ORDER.indexOf(b) + 1) || 99) || a.localeCompare(b));
      const btn = (k) => `<button type="button" class="rl-kind" data-k="${esc(k.key)}" ${D.can_limit ? "" : "disabled"} title="${esc(k.kind)}: ${esc(k.desc || "")}&#10;&#10;${k.mode === "skip" ? "Skipped: not sent to the event reviewer" : "Reviewed"} · ${fn(k.events)} events in 24 h, ${fn(k.month || 0)} in 30 days, ${fn(k.snapshot)} in the newest snapshot"
        style="border:1px solid ${MC[k.mode] || "#666"};background:${MC[k.mode] || "#666"}33;border-radius:4px;padding:2px 8px;margin:2px;cursor:pointer;color:inherit;text-align:left"><span class="mono small">${esc(k.kind)}</span> <b class="small">${esc(k.mode)}</b> <span class="small muted">${fn(k.events)}${k.month > k.events ? ` / ${fn(k.month)}` : ""}</span></button>`;
      kw.innerHTML = types.length ? types.map((t) => {
        const ks = byT[t].sort((a, b) => b.events - a.events || (b.month || 0) - (a.month || 0) || a.kind.localeCompare(b.kind));
        const on = ks.filter((k) => k.mode === "review").length;
        return `<div style="margin:6px 0;padding-top:4px;border-top:1px solid #444"><b class="mono small">${esc(t)}</b>${tip(t)}
          <span class="small muted">${fn(on)} of ${fn(ks.length)} reviewed · ${fn(ks.reduce((s, k) => s + k.events, 0))} events in 24 h</span>
          ${D.can_limit ? `<button type="button" class="rl-kall" data-t="${esc(t)}" data-m="review" style="margin-left:6px">all review</button><button type="button" class="rl-kall" data-t="${esc(t)}" data-m="skip">all skip</button>` : ""}
          <div>${ks.map(btn).join("")}</div></div>`; }).join("") : `<div class="empty">No events recorded yet.</div>`;
      const mode = {}; for (const k of K) mode[k.key] = k.mode;
      const paint = (b) => { const m = mode[b.dataset.k]; b.style.borderColor = MC[m]; b.style.background = MC[m] + "33"; b.querySelector("b").textContent = m; };
      const save = (chg) => { clearTimeout(kw._t); kw._chg = { ...(kw._chg || {}), ...chg };
        kw._t = setTimeout(() => { const x = kw._chg; kw._chg = {}; post({ event_kinds: x }); }, 250); };
      for (const b of kw.querySelectorAll(".rl-kind")) b.onclick = () => { const k = b.dataset.k; mode[k] = mode[k] === "skip" ? "review" : "skip"; paint(b); save({ [k]: mode[k] }); };
      for (const b of kw.querySelectorAll(".rl-kall")) b.onclick = () => { const chg = {};
        for (const k of byT[b.dataset.t]) { mode[k.key] = b.dataset.m; chg[k.key] = b.dataset.m; }
        for (const x of kw.querySelectorAll(".rl-kind")) if (x.dataset.k in chg) paint(x);
        save(chg); };
    }
    return c;
  }
  // ---- AI providers (admin): any OpenAI-compatible or Anthropic API with a key, called by the dashboard itself
  function providersCard() {
    const c = card("AI providers", `<div class="small muted"><b>Local server</b> is the OpenAI-compatible model server on this host (<span class="mono">NETMON_LLM_URL</span>, no key; its enabled flag and rate limit can be set here;
      the model list comes live from its <span class="mono">/v1/models</span>). Add any number of other AI services that take an API key. <b>OpenAI / OpenAI-compatible</b> covers
      OpenAI itself and services with the same API (OpenRouter, Groq, Mistral, Together, DeepSeek, Gemini's OpenAI endpoint, a self-hosted vLLM, SGLang or llama.cpp server...);
      <b>Anthropic</b> is Anthropic's API with an Anthropic API key. Their models can be picked for the event reviewer, event research and the chat.
      Keys are stored on the dashboard's state volume (readable only by Syn) and never shown again.</div>
      <div class="prov-list" style="margin-top:8px"></div><div class="prov-form"></div>
      <div style="margin-top:8px"><button type="button" class="prov-add">Add provider</button> <span class="small muted prov-msg"></span></div>`);
    c.id = "ai-providers";
    const list = c.querySelector(".prov-list"), formBox = c.querySelector(".prov-form"), msg = c.querySelector(".prov-msg");
    let P = [], TYPES = {};
    const draw = () => {
      if (!P.length) { list.innerHTML = `<div class="small muted">No providers yet.</div>`; return; }
      list.replaceChildren(table(null, [
        { k: "name", t: "Name", sort: (r) => (r.local ? "0" : "1") + String(r.name).toLowerCase(),
          fmt: (v, r) => `<b>${esc(v)}</b>${r.enabled ? "" : ' <span class="badge sev-unknown">off</span>'}` },
        { k: "type_label", t: "Type" },
        { k: "base_url", t: "Base URL", cls: "small mono" },
        { k: "key_hint", t: "Key", cls: "small mono", fmt: (v, r) => (r.key_set ? esc(v) : '<span class="bad">missing</span>') },
        { k: "models", t: "Models", fmt: (v) => (v.length ? `<span title="${esc(v.join(", "))}">${v.length}: ${esc(v.slice(0, 3).join(", "))}${v.length > 3 ? "…" : ""}</span>` : '<span class="warn">none - add some</span>') },
        { k: "rate_per_hour", t: "Calls/h", num: true, fmt: (v, r) => `${fn(r.calls_last_hour)} / ${fn(v)}` },
        { k: "_a", t: "", fmt: (v, r) => `<span class="ai-acts"><button data-pe="${esc(r.id)}" title="Edit">✎</button>${r.local ? "" : `<button data-pt="${esc(r.id)}" title="Test the key">Test</button><button data-pd="${esc(r.id)}" title="Delete">✕</button>`}</span>` },
      ], P, { sort: "name", dir: 1 }));
    };
    const load = async () => { try { const d = await api("/api/llm/providers"); P = d.providers || []; TYPES = d.types || {}; draw(); } catch (e) { list.textContent = "error: " + e.message; } };
    const reloadModels = () => { MODELS = null; msg.textContent += " · reload the page to see the change in the model menus"; };
    // model rows: drop-down per model + separate price boxes; avail = ids offered in the drop-downs. Used by both forms.
    function modelPicker(p, avail) {
      const AVAIL = new Set(avail), mbox = formBox.querySelector(".pf-models");
      const optHtml = (cur) => [...new Set([...AVAIL, ...(cur ? [cur] : [])])].map((m) => `<option value="${esc(m)}"${m === cur ? " selected" : ""}>${esc(m)}</option>`).join("") +
        `<option value="__custom">Custom…</option>`;
      const addRow = (id, pr) => { const r = mbox.appendChild(document.createElement("div")); r.className = "pf-mrow"; r.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:5px";
        r.innerHTML = `<select class="m-sel mono" style="min-width:16em"><option value="">- choose a model -</option>${optHtml(id)}</select>
          <input class="m-custom mono" placeholder="model id" spellcheck="false" style="display:none;width:14em">
          <input class="m-in" type="number" min="0" step="any" placeholder="input $/M" title="Input price, $ per million tokens" style="width:8em" value="${esc((pr || [])[0] ?? "")}">
          <input class="m-out" type="number" min="0" step="any" placeholder="output $/M" title="Output price, $ per million tokens" style="width:8em" value="${esc((pr || [])[1] ?? "")}">
          <input class="m-cache" type="number" min="0" step="any" placeholder="cached $/M" title="Cached input price, $ per million tokens (optional)" style="width:8em" value="${esc((pr || [])[2] ?? "")}">
          <button type="button" class="m-del" title="Remove">✕</button>`;
        const sel = r.querySelector(".m-sel"), cu = r.querySelector(".m-custom");
        sel.onchange = () => { cu.style.display = sel.value === "__custom" ? "" : "none"; if (sel.value === "__custom") cu.focus(); };
        r.querySelector(".m-del").onclick = () => r.remove(); };
      (p.models || []).forEach((m) => addRow(m, (p.prices || {})[m]));
      if (!(p.models || []).length) addRow("", null);
      formBox.querySelector(".pf-add").onclick = () => addRow("", null);
      const modelsText = () => [...mbox.querySelectorAll(".pf-mrow")].map((r) => { const sv = r.querySelector(".m-sel").value, id = (sv === "__custom" ? r.querySelector(".m-custom").value : sv).trim().replace(/\s+/g, "");
        if (!id) return ""; const pr = [".m-in", ".m-out", ".m-cache"].map((q) => r.querySelector(q).value.trim());
        if (!pr[0] && !pr[1]) return id; return [id, pr[0] || "0", pr[1] || "0", ...(pr[2] ? [pr[2]] : [])].join("  "); }).filter(Boolean).join("\n");
      const refreshOpts = () => { for (const r2 of mbox.querySelectorAll(".pf-mrow")) { const sel = r2.querySelector(".m-sel"), cur = sel.value;
        sel.innerHTML = `<option value="">- choose a model -</option>${optHtml(cur === "__custom" ? "" : cur)}`; sel.value = cur; } };
      return { AVAIL, mbox, modelsText, refreshOpts };
    }
    function localForm(p) {
      formBox.innerHTML = `<div class="llm-grid" style="margin-top:10px;border-top:1px solid var(--border);padding-top:10px">
        <div class="llm-row"><span class="k">Local server</span><span class="small muted">${esc(p.base_url)} - ${(p.available || []).length} model(s) installed</span></div>
        <div class="llm-row" style="align-items:flex-start"><span class="k">Models</span>
          <span style="flex:1 1 520px"><div class="pf-models"></div>
            <button type="button" class="pf-add">+ Add model</button>
            <div class="small muted">Pick the local server's models that can be used, from the drop-down of what is installed. Prices are optional, $ per million tokens (empty = free).</div></span></div>
        <div class="llm-row"><span class="k">Calls per hour</span><input name="rate_per_hour" type="number" min="1" max="3000" style="width:7em">
          <span class="small muted">cap on single calls (event reviewer) - limits cost/load if something loops</span></div>
        <div class="llm-row"><span class="k">Enabled</span><label class="small"><input name="enabled" type="checkbox"> its models can be picked and used</label></div>
        <div class="llm-row"><span class="k"></span><button type="button" class="pf-save">Save</button><button type="button" class="pf-cancel">Cancel</button>
          <span class="small muted pf-msg"></span></div></div>`;
      const f = (n) => formBox.querySelector(`[name="${n}"]`), fm = formBox.querySelector(".pf-msg");
      f("rate_per_hour").value = p.rate_per_hour; f("enabled").checked = p.enabled !== false;
      const { modelsText } = modelPicker(p, p.available || p.models || []);
      formBox.querySelector(".pf-cancel").onclick = () => { formBox.innerHTML = ""; };
      formBox.querySelector(".pf-save").onclick = async (ev) => {
        ev.target.disabled = true; fm.textContent = "saving…";
        try {
          const r = await apiPost("/api/llm/providers", { action: "save", id: p.id, rate_per_hour: f("rate_per_hour").value, models: modelsText(), enabled: f("enabled").checked });
          P = r.providers || P; draw(); formBox.innerHTML = ""; msg.textContent = "saved Local server"; reloadModels();
        } catch (e) { fm.textContent = "error: " + e.message; ev.target.disabled = false; }
      };
    }
    function form(p) {
      if (p && p.local) return localForm(p);
      p = p || { type: "openai", enabled: true, rate_per_hour: 120, reasoning_tokens: 3000, models: [] };
      formBox.innerHTML = `<div class="llm-grid" style="margin-top:10px;border-top:1px solid var(--border);padding-top:10px">
        <div class="llm-row"><span class="k">Name</span><input name="name" class="llm-sel" maxlength="60" placeholder="e.g. OpenAI, OpenRouter, Anthropic (work)"></div>
        <div class="llm-row"><span class="k">Type</span><select name="type" class="llm-sel">${Object.entries(TYPES).map(([k, t]) => `<option value="${esc(k)}">${esc(t.label)}</option>`).join("")}</select></div>
        <div class="llm-row"><span class="k">Base URL</span><input name="base_url" class="llm-sel mono" spellcheck="false"><span class="small muted">empty = the official API</span></div>
        <div class="llm-row"><span class="k">API key</span><input name="api_key" type="password" autocomplete="off" spellcheck="false" class="llm-sel"></div>
        <div class="llm-row" style="align-items:flex-start"><span class="k">Models</span>
          <span style="flex:1 1 520px"><div class="pf-models"></div>
            <button type="button" class="pf-add">+ Add model</button> <button type="button" class="pf-fetch">Fetch available models from provider</button>
            <div class="small muted">Pick each model from the drop-down (use Fetch to fill it, or choose "Custom…" to type an id). Prices are optional, in $ per million tokens; with them the dashboard estimates costs and enforces the event research $ caps (token caps work without).</div></span></div>
        <div class="llm-row"><span class="k">Calls per hour</span><input name="rate_per_hour" type="number" min="1" max="3000" style="width:7em">
          <span class="small muted">cap on this provider's single calls (event reviewer) - limits cost if something loops</span></div>
        <div class="llm-row"><span class="k">Extra reasoning tokens</span><input name="reasoning_tokens" type="number" min="0" max="32000" step="500" style="width:7em">
          <span class="small muted">added to each answer's token limit for models that think first (OpenAI gpt-5 / o-series: ~3000; others 0)</span></div>
        <div class="llm-row"><span class="k">Enabled</span><label class="small"><input name="enabled" type="checkbox"> its models can be picked and used</label></div>
        <div class="llm-row"><span class="k"></span><button type="button" class="pf-save">Save</button><button type="button" class="pf-test">Test key</button><button type="button" class="pf-cancel">Cancel</button>
          <span class="small muted pf-msg"></span></div></div>`;
      const f = (n) => formBox.querySelector(`[name="${n}"]`), fm = formBox.querySelector(".pf-msg");
      f("name").value = p.name || ""; f("type").value = p.type; f("base_url").value = p.base_url || "";
      const { AVAIL, mbox, modelsText, refreshOpts } = modelPicker(p, p.models || []);
      f("rate_per_hour").value = p.rate_per_hour; f("reasoning_tokens").value = p.reasoning_tokens; f("enabled").checked = p.enabled !== false;
      const ph = () => { f("base_url").placeholder = (TYPES[f("type").value] || {}).base_url || "";
        f("api_key").placeholder = p.key_set ? `saved (${p.key_hint}) - leave empty to keep it` : f("type").value === "anthropic" ? "sk-ant-..." : "sk-..."; };
      f("type").onchange = () => { ph(); if (!p.id) f("reasoning_tokens").value = f("type").value === "openai" ? 3000 : 0; }; ph();
      const val = () => ({ id: p.id, name: f("name").value.trim(), type: f("type").value, base_url: f("base_url").value.trim(), api_key: f("api_key").value.trim(),
        models: modelsText(), rate_per_hour: f("rate_per_hour").value, reasoning_tokens: f("reasoning_tokens").value, enabled: f("enabled").checked });
      const run = async (btn, body, what, done) => { btn.disabled = true; fm.textContent = what;
        try { done(await apiPost("/api/llm/providers", body)); } catch (e) { fm.textContent = "error: " + e.message; } btn.disabled = false; };
      formBox.querySelector(".pf-cancel").onclick = () => { formBox.innerHTML = ""; };
      formBox.querySelector(".pf-test").onclick = (ev) => run(ev.target, { ...val(), action: "test" }, "checking the key…", (r) => { fm.textContent = "✓ " + r.message; });
      formBox.querySelector(".pf-fetch").onclick = (ev) => run(ev.target, { ...val(), action: "models" }, "asking the provider for its models…", (r) => {
        r.models.forEach((m) => AVAIL.add(m)); refreshOpts();
        fm.textContent = `${r.models.length} chat models available (of ${r.all}) - pick them in the drop-downs.`; });
      formBox.querySelector(".pf-save").onclick = (ev) => run(ev.target, { ...val(), action: "save" }, "saving…", (r) => {
        P = r.providers || P; draw(); formBox.innerHTML = ""; msg.textContent = `saved ${r.provider.name}`; reloadModels(); });
      f("name").focus();
    }
    c.querySelector(".prov-add").onclick = () => form(null);
    list.addEventListener("click", async (ev) => {
      const b = ev.target.closest("button"); if (!b) return;
      const p = P.find((x) => x.id === (b.dataset.pe || b.dataset.pt || b.dataset.pd)); if (!p) return;
      if (b.dataset.pe) form(p);
      else if (b.dataset.pt) { b.disabled = true; msg.textContent = `testing ${p.name}…`;
        try { const r = await apiPost("/api/llm/providers", { action: "test", id: p.id, type: p.type, base_url: p.base_url }); msg.textContent = `${p.name}: ✓ ${r.message}`; }
        catch (e) { msg.textContent = `${p.name}: ${e.message}`; } b.disabled = false; }
      else if (b.dataset.pd && confirm(`Delete the AI provider "${p.name}" and its stored API key?`)) {
        try { const r = await apiPost("/api/llm/providers", { action: "delete", id: p.id }); P = r.providers || []; draw(); msg.textContent = `deleted ${p.name}`; reloadModels(); }
        catch (e) { msg.textContent = "error: " + e.message; } }
    });
    load();
    return c;
  }

  // ---- event research cost caps (research_cfg.py): $ per research run / per day, tokens per run, batches
  // events sent through the review phase per day (review_events: one row per event review, kept 30 days)
  // Decision model (clef) decides every link; the event reviewer model makes one pass per event and labels it (suspicious / benign / expected + link artifacts)
  function clefCard(D, cfgMode) {
    const K = D.clef || {}, cfg = K.config || {}, d = K.day || {}, a = K.all || {}, s = K.status || {}, ev = K.events_day || {}, P = K.pending || {};
    const pc = (n, t) => (t ? Math.round((100 * n) / t) + "%" : "—");
    const c = card("Decision model", K.error ? `<div class="bad">Unavailable: ${esc(K.error)}</div>` : `
      <div class="small muted">Correlation review in two stages. <b>1.</b> The correlation script proposes links → <b>${esc(cfg.model || "clef-flash")}</b>
        answers yes/no <i>related?</i> for every link, live; that answer is the verdict. <b>2.</b> Linked events form a correlated group. Once a group has settled
        (its newest event is one event window old, ${esc(P.window_minutes ?? 10)} min + 5 min for late logs, and none of its links is undecided) the event reviewer model
        (${esc(D.status?.model || "")}) makes <b>one call for the whole group</b> with all its events and notes and <b>labels every event of the group</b>
        (until then they show ⏳ Pending review; a high-severity event with no label gets a provisional label at once). A settled group is reviewed again only when it gains an event.
        The label is
        suspicious / benign / expected; the reviewer also writes the reason and the artifacts of each related event. A person's ✅ Expected / 🟢 Benign / ⚠️ Suspicious verdict
        (on the event, or on artifacts it shows) outweighs that label. The decision model only decides links; the event reviewer never decides a link.</div>
      ${kpis([["Links decided / min (5 min)", fn(K.per_min || 0)], ["Links decided (24 h)", fn(d.pairs || 0)],
              ["Related (24 h)", `${fn(d.related || 0)} · ${pc(d.related || 0, d.pairs)}`], ["Not related (24 h)", fn(d.not_related || 0)],
              ["Avg time per link", d.ms_related == null ? "—" : fn(d.ms_related) + " ms"], ["Events reviewed / min (10 min)", fn(K.events_per_min || 0)],
              ["Events 24 h: suspicious / benign / expected", `${fn(ev.suspicious || 0)} / ${fn(ev.benign || 0)} / ${fn(ev.expected || 0)}`],
              ["All time", `${fn(a.pairs || 0)} links · ${fn(a.related || 0)} related`],
              ["Person's verdict applied (24 h)", fn(K.owner_applied_day || 0)],
              ["Events pending review", `<a href="#/events?v=pending" title="Events whose correlated group has not settled yet">${fn(P.events || 0)}</a>${P.links_undecided ? ` <span class="small muted">${fn(P.links_undecided)} with links deciding</span>` : ""}${P.next_settle ? ` <span class="small muted">next settles ${esc(new Date(P.next_settle * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</span>` : ""}`, P.past_settle ? "bad" : ""],
              ["Event reviewer calls (1 h)", `${fn(P.calls_hour || 0)} <span class="small muted">${fn(P.labelled_hour || 0)} events labelled</span>`],
              ["Settle → label delay (1 h)", P.delay_avg_s == null ? "—" : `${fn(Math.round(P.delay_avg_s))} s avg <span class="small muted">max ${fn(Math.round(P.delay_max_s || 0))} s</span>`]])}
      <div class="idgrid" style="margin-top:8px">
        <span class="k">Server</span><span><span class="mono">${esc(cfg.url || "")}</span> · ${K.healthy ? '<span class="good">up</span>' : '<span class="bad">unreachable (see Decision model server)</span>'}${K.timeouts ? ` · ${fn(K.timeouts)} retried time-outs` : ""}</span>
        <span class="k">Now</span><span>${s.clef_stage === "related" ? `deciding links · ${fn(s.clef_todo || 0)} left` : s.clef_stage === "events" ? `event pass · ${fn(s.classifying || 0)} events left${s.event_secs ? ` · last took ${s.event_secs} s` : ""}` : "idle"} · this pass ${fn(s.clef_related_this_run || 0)} links, ${fn(s.classified_this_run || 0)} events</span>
      </div>
      ${cfgMode ? "" : `<div class="small muted" style="margin-top:8px">On/off and related threshold: <a href="#/aiconfig?at=ai-clef-settings">AI pipeline configuration > Correlation review</a>.</div>`}
      <div class="llm-row" style="margin-top:8px"><span class="k">Settings</span>
        <label class="small"><input type="checkbox" name="en" ${cfg.enabled ? "checked" : ""}> use the decision model</label>
        <label class="small">related if p ≥ <input type="number" name="rm" min="0.05" max="0.95" step="0.05" value="${cfg.related_min ?? 0.5}" style="width:5em"></label>
        <button type="button" name="save" disabled>Save</button><span class="small muted msg">${D.admin ? "" : "only an admin can change this"}</span></div>
      ${cfgMode ? `<div class="llm-row" style="margin-top:6px"><span class="k">API key</span>
        <input type="password" name="key" autocomplete="new-password" maxlength="512" placeholder="${cfg.key_set ? "stored " + esc(cfg.key_hint || "") + " · type to replace" : "none · optional"}" style="width:18em">
        ${cfg.key_set ? '<label class="small"><input type="checkbox" name="clr"> remove the stored key</label>' : ""}
        <span class="small muted">sent as <span class="mono">Authorization: Bearer</span> to the decision-model server (for a server started with <span class="mono">--api-key</span>); never shown again</span></div>` : ""}`);
    c.id = "ai-clef";
    if (!cfgMode) { c.querySelector('.llm-row [name="save"]')?.closest(".llm-row")?.remove(); return c; }
    if (!K.error) {
      const q = (n) => c.querySelector(`[name="${n}"]`), btn = q("save"), msg = c.querySelector(".msg");
      ["en", "rm", "key", "clr"].filter((n) => q(n)).forEach((n) => { q(n).disabled = !D.admin; q(n).addEventListener("input", () => { btn.disabled = !D.admin; }); });
      btn.onclick = async () => {
        btn.disabled = true; msg.textContent = "saving…";
        const body = { enabled: q("en").checked, related_min: +q("rm").value };
        if (q("clr")?.checked) body.clear_key = true; else if (q("key")?.value.trim()) body.api_key = q("key").value.trim();
        try { const r = await apiPost("/api/llm/clef", body);
              if (q("key")) { q("key").value = ""; q("key").placeholder = r.clef.key_set ? `stored ${r.clef.key_hint || ""} · type to replace` : "none · optional"; }
              if (q("clr")) q("clr").checked = false;
              msg.textContent = `saved · ${r.clef.enabled ? "on" : "off"} · key ${r.clef.key_set ? "set" : "none"} (from the next pass)`; }
        catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
      };
    }
    return c;
  }
  // Decision model server (any System One server; Kubernetes or host llama-server managed here): status, model/runtime choice, start/stop, stand-up steps
  // Configuration > Correlation review: the decision model's on/off and thresholds (the same card minus the figures)
  function clefSettingsCard(D) {
    const c = clefCard(D, true), K = D.clef || {}, cfg = K.config || {};
    c.querySelector(":scope > h2").firstChild.textContent = "Decision model settings";
    c.id = "ai-clef-settings";
    if (K.error) return c;
    [...c.querySelectorAll(".kpis, table.mini")].forEach((x) => (x.closest("div.small") && x.tagName === "TABLE" ? x.closest("div.small") : x).remove());
    const intro = c.querySelector(".small.muted");
    if (intro) intro.innerHTML = `The decision model (<b>${esc(cfg.model || "")}</b>) answers yes/no <i>related?</i> for every link the correlation script proposes; the event reviewer labels each finished event.
      The related threshold sets how sure it must be. Its links per minute: <a href="#/aireview?at=ai-clef">AI pipeline monitoring > Correlation review</a>; its server: Models below.`;
    return c;
  }
  function clefServerCard(D) {
    const c = card("Decision model server", `<div class="small muted">The default decision model is <b>syn-correlation-flash</b>, Syn's own model
      (distilled from Cloudflare clef onto Gemma 4 E4B, FP8, ≈8 GB): a vLLM server on <span class="mono">127.0.0.1:30893</span> that answers each
      question with one token (A = no, B = yes; the probability comes from the two token logprobs). A server implementing the
      <b>System One decision API</b> on loopback (<span class="mono">POST /v1/systemone</span>, <span class="mono">GET /health</span>) still works for
      Cloudflare clef. Syn can manage two kinds: a <b>Kubernetes deployment</b> (vLLM syn-correlation-flash, controlled with kubectl) or a
      <b>host service</b> (llama.cpp <span class="mono">llama-server</span>, systemd user unit <span class="mono">netmon-clef</span>). Any other compatible server works too:
      set <span class="mono">NETMON_CLEF_URL</span> in dashboard/.env. Settings are stored in the Syn database; saving restarts the server (≈30 s for a 27B model, links wait meanwhile).</div>
      <div class="cs-body small" style="margin-top:8px">${D.admin ? "loading…" : "Only an admin can see and change the server settings."}</div>
      <details style="margin-top:10px"><summary><b>Requirements</b></summary><div class="small" style="margin-top:6px"><ul>
        <li><b>Model:</b> <i>syn-correlation-flash</i> (default, Kubernetes) or a System One decision model - Cloudflare <i>clef</i> (27B) or <i>clef-flash</i> (9B) - on the host service.
          GGUF files for llama.cpp, Hugging Face weights for SGLang. Text only: no projector (mmproj) file.</li>
        <li><b>Server:</b> must compute token probabilities (logits) and expose <span class="mono">/v1/systemone</span> - llama.cpp <span class="mono">llama-server</span>
          or SGLang builds with System One support. A plain chat-completions server cannot run it.</li>
        <li><b>Memory:</b> clef Q4 ≈ 17 GB (clef-flash ≈ 6 GB) plus KV cache, on GPU. <b>Context</b> ≥ 8,192 tokens per parallel slot;
          <b>batch</b> ≥ 4,096 (8,192 recommended: the whole input is read in one micro-batch).</li>
        <li><b>Network:</b> loopback only (<span class="mono">http://127.0.0.1:&lt;port&gt;</span>); other URLs are ignored, so event data never leaves the host.</li>
      </ul></div></details>
      <details style="margin-top:6px"><summary><b>Stand-up instructions</b> (host service; new host or rebuilt machine)</summary><div class="small" style="margin-top:6px">
      <ol>
        <li><b>Runtime.</b> Install a llama.cpp build whose <span class="mono">llama-server</span> supports System One, with GPU support. Syn finds it on the
          <span class="mono">PATH</span>, in <span class="mono">CLEF_SERVER_DIRS</span>, or at <span class="mono">CLEF_SERVER</span>; check with
          <pre class="mono">llama-server --version</pre></li>
        <li><b>Model.</b> Download a clef GGUF into <span class="mono">~/models</span> (or a folder named in <span class="mono">CLEF_MODELS_DIR</span>):
          <pre class="mono">mkdir -p ~/models &amp;&amp; cd ~/models
curl -L -C - -O https://huggingface.co/bartowski/Cloudflare_clef-GGUF/resolve/main/Cloudflare_clef-Q4_K_S.gguf      # 16.6 GB
# or clef-flash:
curl -L -C - -O https://huggingface.co/bartowski/Cloudflare_clef-flash-GGUF/resolve/main/Cloudflare_clef-flash-Q4_K_S.gguf  # 5.7 GB</pre></li>
        <li><b>Service.</b> <span class="mono">~/netmon/setup.sh</span> installs the unit; then
          <pre class="mono">systemctl --user daemon-reload
systemctl --user enable --now netmon-clef
sudo loginctl enable-linger $USER   # keep it running after logout</pre></li>
        <li><b>Check.</b> <pre class="mono">curl -s localhost:8091/health          # {"status":"ok"}
curl -s localhost:8091/v1/systemone -H 'content-type: application/json' \
  -d '{"state":"A: 12 failed SSH logins to nas. B: SSH login success to nas","questions":{"q":{"type":"noul","instructions":"Related?"}}}'</pre>
          The answer is a probability (<span class="mono">"noul": 0.97</span>). Then pick the model here and press <i>Save &amp; restart</i>; the Decision model box above shows <i>up</i>.</li>
        <li><b>Troubleshooting.</b> <span class="mono">journalctl --user -u netmon-clef -f</span>.
          <i>input … is too large … batch size</i> → raise <i>Batch</i> (must cover the longest event pair; 8192 is safe).
          <i>context does not support logits</i> → the request reached a server that cannot compute probabilities (a chat server), not the decision-model server.
          Requests time out under load → lower <i>Parallel</i>. Out of memory → use clef-flash or a smaller quant (Q3_K_M).</li>
      </ol></div></details>`);
    c.id = "ai-clef-server";
    if (!D.admin) return c;
    const body = c.querySelector(".cs-body");
    const gb = (m) => `${esc(m.name)} (${esc(m.gb)} GB${m.flash ? ", flash" : ""})`;
    const render = (S) => {
      const s = S.settings || {}, run = S.running, base = (p) => esc(String(p || "").split("/").slice(-2, -1)[0] || "");
      const bsel = `<div class="llm-row"><span class="k">Backend</span><select name="backend"><option value="patapsco" ${S.backend === "patapsco" ? "selected" : ""}>Kubernetes deployment (vLLM syn-correlation-flash, kubectl)</option><option value="host" ${S.backend === "host" ? "selected" : ""}>Host service (llama-server, netmon-clef unit)</option></select></div>`;
      if (S.backend === "patapsco") {
        body.innerHTML = `<div class="idgrid">
          <span class="k">Deployment</span><span><b class="${S.active === "active" ? "good" : "bad"}">${esc(S.active)}</b> · ${esc(S.unit)} · ${fn(S.replicas || 0)} replica(s)</span>
          <span class="k">Serving</span><span>${run ? `<span class="mono">${esc(String(run.model).split("/").slice(-2).join("/"))}</span>${run.slots ? ` · ${fn(run.slots)} slots` : ""}${run.ctx_per_slot ? ` × ${fn(run.ctx_per_slot)} tokens` : ""} · ${esc(run.build || "")}` : `<span class="bad">not answering</span> ${esc(S.probe_error || "")}`}</span>
          <span class="k">URL</span><span class="mono">${esc(S.url)}</span></div>
        <div class="llm-grid" style="margin-top:8px">${bsel}
          <div class="small muted">A Kubernetes model deployment on this host (<span class="mono">kubectl -n default get modeldeployment clef</span>), reached on a loopback NodePort. Stop/Start scale it to 0/1 replicas; Restart replaces the pod.</div>
          <div class="llm-row"><button type="button" name="save">Save backend</button> <button type="button" name="restart">Restart</button>
            <button type="button" name="${S.enabled === "enabled" ? "stop" : "start"}">${S.enabled === "enabled" ? "Stop" : "Start"}</button>
            <button type="button" name="refresh">Refresh</button> <span class="small muted msg">${s.by ? `saved by ${esc(s.by)} ${esc(ago(s.at))}` : ""}</span></div></div>
        ${(S.log || []).length ? `<details style="margin-top:6px"><summary>Recent server log</summary><pre class="mono small">${(S.log || []).map(esc).join("\n")}</pre></details>` : ""}`;
      } else body.innerHTML = `<div class="idgrid">
          <span class="k">Unit</span><span><b class="${S.active === "active" ? "good" : "bad"}">${esc(S.active)}</b> · ${esc(S.enabled)} at boot</span>
          <span class="k">Serving</span><span>${run ? `<span class="mono">${esc(String(run.model).split("/").pop())}</span> · ${fn(run.slots)} slots × ${fn(run.ctx_per_slot)} tokens · build ${esc(run.build || "")}` : `<span class="bad">not answering</span> ${esc(S.probe_error || "")}`}</span>
          <span class="k">URL</span><span class="mono">${esc(S.url)}</span></div>
        <div class="llm-grid" style="margin-top:8px">${bsel}
          <div class="llm-row"><span class="k">Model</span><select name="gguf"><option value="">auto (full clef, else flash)</option>${(S.models || []).map((m) => `<option value="${esc(m.path)}" ${m.path === s.gguf ? "selected" : ""}>${gb(m)}</option>`).join("")}</select>
            ${(S.models || []).length ? "" : '<span class="bad">no clef model on disk - see the stand-up instructions</span>'}</div>
          <div class="llm-row"><span class="k">Runtime</span><select name="server"><option value="">auto (newest CUDA)</option>${(S.servers || []).map((p) => `<option value="${esc(p)}" ${p === s.server ? "selected" : ""}>${base(p)}</option>`).join("")}</select></div>
          <div class="llm-row"><span class="k">Parallel</span><input type="number" name="parallel" min="1" max="16" value="${esc(s.parallel)}" style="width:5em">
            <span class="k">Context</span><input type="number" name="ctx" min="2048" max="262144" step="1024" value="${esc(s.ctx)}" style="width:7em">
            <span class="k">Batch</span><input type="number" name="batch" min="4096" max="32768" step="1024" value="${esc(s.batch)}" style="width:6em">
            <span class="k">Port</span><input type="number" name="port" min="1024" max="65535" value="${esc(s.port)}" style="width:6em"></div>
          <div class="small muted">Context is shared by the parallel slots (32768 / 4 = 8192 tokens per request). Changing the port also needs NETMON_CLEF_URL in dashboard/.env.</div>
          <div class="llm-row"><button type="button" name="save">Save &amp; restart</button> <button type="button" name="restart">Restart</button>
            <button type="button" name="${S.active === "active" ? "stop" : "start"}">${S.active === "active" ? "Stop" : "Start"}</button>
            <button type="button" name="${S.enabled === "enabled" ? "disable" : "enable"}">${S.enabled === "enabled" ? "Don't start at boot" : "Start at boot"}</button>
            <button type="button" name="refresh">Refresh</button> <span class="small muted msg">${s.by ? `saved by ${esc(s.by)} ${esc(ago(s.at))}` : ""}</span></div></div>
        ${(S.log || []).length ? `<details style="margin-top:6px"><summary>Recent server log</summary><pre class="mono small">${(S.log || []).map(esc).join("\n")}</pre></details>` : ""}`;
      const msg = body.querySelector(".msg"), q = (n) => body.querySelector(`[name="${n}"]`);
      body.querySelectorAll("button").forEach((b) => b.onclick = async () => {
        const act = b.name === "refresh" ? "status" : b.name;
        if (["stop", "disable"].includes(act) && !confirm("The correlation review waits while the decision model is down. Continue?")) return;
        body.querySelectorAll("button").forEach((x) => (x.disabled = true)); msg.textContent = act === "status" ? "checking…" : "working… (a restart takes up to a minute)";
        const settings = act !== "save" ? {} : S.backend === "patapsco" ? { backend: q("backend").value }
          : { backend: q("backend").value, gguf: q("gguf").value, server: q("server").value, parallel: +q("parallel").value, ctx: +q("ctx").value, batch: +q("batch").value, port: +q("port").value };
        try { const r = await apiPost("/api/llm/clef-server", { action: act, settings }); if (r.error) throw new Error(r.error);
              if (act !== "status") await new Promise((ok) => setTimeout(ok, 4000));
              render(act !== "status" ? await apiPost("/api/llm/clef-server", { action: "status" }) : r); }
        catch (e) { msg.textContent = "error: " + e.message; body.querySelectorAll("button").forEach((x) => (x.disabled = false)); }
      });
    };
    apiPost("/api/llm/clef-server", { action: "status" }).then((r) => (r.error ? (body.innerHTML = `<span class="bad">${esc(r.error)}</span>`) : render(r)))
      .catch((e) => (body.innerHTML = `<span class="bad">server status unavailable: ${esc(e.message)}</span> (host broker netmon-broker running?)`));
    return c;
  }
  // Review log: every correlation-review pass that did work or failed, and every review-job run (Elasticsearch syn.review)
  function reviewLogCard() {
    const c = card("Review log", `<div class="small muted">One entry per correlation-review pass (decision model links and labels, event reviewer notes) that did work or
      hit a problem. Sent to Elasticsearch (event.dataset <span class="mono">syn.review</span>, daily index
      <span class="mono">logs-syn.YYYY.MM.DD</span>).</div>
      <div class="llm-row" style="margin-top:6px"><span class="k">Period</span><select name="h"><option value="1">1 h</option><option value="24" selected>24 h</option>
      <option value="168">7 days</option><option value="720">30 days</option></select> <button type="button" name="r">Refresh</button> <span class="small muted src"></span></div>
      <div class="rl-body small">loading…</div>`);
    c.id = "ai-review-log";
    const body = c.querySelector(".rl-body"), src = c.querySelector(".src"), sel = c.querySelector("[name=h]");
    const badge = (s) => `<span class="badge ${["ok", "completed"].includes(s) ? "good" : s === "partial" || s === "waiting" ? "warn" : "sev-high"}">${esc(s || "?")}</span>`;
    const when = (t) => (t ? esc(new Date(t).toLocaleString()) : "—");
    const load = async () => {
      body.textContent = "loading…";
      try {
        const L = await api("/api/aireview/log?hours=" + sel.value), S = L.summary || {}, cr = S.correlation || {};
        src.textContent = "from " + L.source + (L.error ? " — " + L.error : "");
        const lastProb = (x) => x.last_problem ? `${when(x.last_problem.ts)}: ${esc(x.last_problem.error || x.last_problem.message || x.last_problem.status)}` : "none";
        const busy = cr.busy_pct == null ? "—" : `<span title="${fn(cr.busy_passes || 0)} passes, ${fn(Math.round((cr.busy_s || 0) / 60))} min busy in this period; median pass ${cr.pass_p50_s == null ? "—" : cr.pass_p50_s + " s"}, longest ${fn(cr.pass_max_s || 0)} s">${cr.busy_pct}%</span>`;
        body.innerHTML = `${kpis([["Correlation review busy", busy, cr.busy_pct >= 90 ? "bad" : cr.busy_pct >= 70 ? "warn" : "good"],
            ["Pass time (median / longest)", cr.busy_passes ? `${cr.pass_p50_s ?? "—"} s / ${fn(cr.pass_max_s || 0)} s` : "—"],
            ["Correlation passes", `${fn(cr.entries || 0)} · ${fn(cr.problems || 0)} with problems`],
            ["Events processed (passes)", fn(cr.events || 0)],
            ["Links decided", fn(cr.links || 0)], ["Events labelled / reviewed", `${fn(cr.labelled || 0)} / ${fn(cr.reviewed || 0)}`],
            ["Event reviewer failures", fn(cr.rfail || 0)]])}
          <div class="idgrid" style="margin-top:6px">
            <span class="k">Correlation review</span><span>last ${when(cr.last)} ${cr.last_status ? badge(cr.last_status) : ""} · last problem: ${lastProb(cr)}</span></div>`;
        const rows = (L.rows || []).filter((r) => r.kind !== "review_job");  // review-job runs are not tracked here (user request)
        body.appendChild(rows.length ? table(null, [
          { k: "ts", t: "Time", fmt: (v) => when(v) },
          { k: "status", t: "Status", fmt: (v) => badge(v) },
          { k: "seconds", t: "Took", num: true, fmt: (v) => (v == null ? "" : v + " s") },
          { k: "events", t: "Events processed", num: true, fmt: (v, r) => (v == null ? "" : fn(v) + (r.queued ? ` <span class="muted">(${fn(r.queued)} queued)</span>` : "")) },
          { k: "links", t: "Links", num: true, fmt: (v) => (v == null ? "" : fn(v)) },
          { k: "labelled", t: "Labelled", num: true, fmt: (v) => (v == null ? "" : fn(v)) },
          { k: "reviewed", t: "Reviewed", num: true, fmt: (v) => (v == null ? "" : fn(v)) },
          { k: "rfail", t: "Failures", num: true, fmt: (v, r) => fn((v || 0) + (r.dfail || 0)) },
          { k: "error", t: "Problem", cls: "small", fmt: (v) => esc(String(v || "").slice(0, 220)) },
        ], rows, { sort: "ts", limit: 50 }) : Object.assign(document.createElement("div"), { className: "muted", textContent: "No review activity in this period." }));
      } catch (e) { body.innerHTML = `<span class="bad">review log unavailable: ${esc(e.message)}</span>`; }
    };
    c.querySelector("[name=r]").onclick = load; sel.onchange = load;
    load();
    return c;
  }
  function reviewVolumeCard(D) {
    const days = ((D.totals || {}).events_per_day || []), today = new Date().toLocaleDateString("sv");
    const full = days.filter((d) => d.day !== today);  // today is partial: left out of the averages
    const avg = (rows, k) => (rows.length ? rows.reduce((a, r) => a + r[k], 0) / rows.length : null);
    const f1 = (v) => (v == null ? "—" : fn(Math.round(v * 10) / 10));
    const w7 = full.slice(0, 7);
    const c = card("Events per day through review", `<div class="small muted">Events sent to the event reviewer model, per day (a day is counted once it has ended; today is shown but not averaged). Kept for 30 days.</div>`);
    const sums = [["Average / day (last 7 full days)", w7], ["Average / day (all " + full.length + " full days)", full]];
    c.insertAdjacentHTML("beforeend", kpis(sums.map(([t, r]) => [t, f1(avg(r, "events"))])));
    c.appendChild(days.length ? table(null, [
      { k: "day", t: "Day", fmt: (v) => esc(v) + (v === today ? ' <span class="muted small">(so far)</span>' : "") },
      { k: "events", t: "Events reviewed", num: true, fmt: (v) => fn(v) },
      { k: "links", t: "Candidate links", num: true, fmt: (v) => fn(v) },
    ], days, { sort: "day", limit: 30 }) : Object.assign(document.createElement("div"), { className: "small muted", textContent: "No event reviews recorded yet." }));
    return c;
  }
  function costCard(D) {
    const R = D.research || {}, L = R.limits || {}, T = "Event research limits";
    if (R.error) { const e = card(T, `<div class="bad">Limits unavailable: ${esc(R.error)}</div>`); e.id = "ai-cost"; return e; }
    const U = (((D.review_status || {}).jobs || [])[0]?.research_usage || []).filter((u) => u.cost_usd != null).map((u) => u.cost_usd);
    const avg = U.length ? U.reduce((a, v) => a + v, 0) / U.length : null, max = U.length ? Math.max(...U) : null;
    const usd = (v) => `$${(+v).toFixed(2)}`;
    const c = card(T, `
      <div class="small muted">Event research runs only when someone clicks <b>Send to research</b>. It adds up the tokens of every model call and, when the model has a price (AI providers > Models), the
        estimated cost. A research run stops at the next model call once a limit below is passed; what it found until then is kept. <b>0 = no limit.</b></div>
      <div class="llm-grid" style="margin-top:10px">
        <div class="llm-row"><span class="k">$ per research</span><span>$ <input type="number" name="max_run_usd" min="0" max="1000" step="0.5" style="width:7em"></span>
          <span class="small muted" style="flex:1 1 380px">Stops one research run that goes wrong (loops, huge web searches).
            ${avg != null ? `Recent research cost about <b>${usd(avg)}</b> each (highest ${usd(max)}, last ${U.length}).` : ""} <span class="cost-warn bad"></span></span></div>
        <div class="llm-row"><span class="k">$ per day</span><span>$ <input type="number" name="max_day_usd" min="0" max="5000" step="1" style="width:7em"></span>
          <span class="small muted" style="flex:1 1 380px">Send to research is refused once today's research (UTC) cost this much. Spent today: <b>${usd(R.spent_today_usd || 0)}</b>.</span></div>
        <div class="llm-row"><span class="k">Tokens per research</span><span><input type="number" name="max_run_tokens" min="0" max="100000000" step="100000" style="width:9em"></span>
          <span class="small muted" style="flex:1 1 380px">Input + output tokens of all calls in one research run. Works for models without a price, too.</span></div>
        <div class="llm-row"><span class="k">Research batches</span><span><input type="number" name="max_batches" min="0" max="40" step="1" style="width:5em"></span>
          <span class="small muted" style="flex:1 1 380px">Research conversations per run (8 events each). A Send to research click researches one event, so 1 is enough.</span></div>
        <div class="llm-row"><span class="k">Searches per event</span><span><input type="number" name="max_searches" min="0" max="20" step="1" style="width:5em"></span>
          <span class="small muted" style="flex:1 1 380px">Web searches allowed per researched event. Reading pages you already found is not counted. 0 = no limit. Ignored when web access is off.</span></div>
        <div class="llm-row"><span class="k">Web access</span><span><label><input type="checkbox" name="web_research"> on</label></span>
          <span class="small muted" style="flex:1 1 380px">Lets the research model search and read web pages and cite them. Turn it off for cheaper, local-data-only research (no web tools, no links or citations).</span></div>
      </div>
      <div class="small muted" style="margin-top:8px">The event reviewer makes single calls and are capped per provider (AI providers > Calls per hour) instead;
        chat answers are capped at 600,000 tokens each. Local server models cost $0.</div>
      <div style="margin-top:8px"><button type="button" class="cost-save">Save</button> <span class="small muted cost-msg"></span></div>`);
    c.id = "ai-cost";
    c.querySelector(".llm-grid").appendChild(esResearchRow(D));
    const K = ["max_run_usd", "max_day_usd", "max_run_tokens", "max_batches", "max_searches"];
    const inp = (k) => c.querySelector(`input[name="${k}"]`), btn = c.querySelector(".cost-save"), msg = c.querySelector(".cost-msg");
    const warn = () => { const r = +inp("max_run_usd").value || 0, over = r ? U.filter((v) => v > r).length : 0;
      c.querySelector(".cost-warn").textContent = r && avg != null && r < avg ? " Below the usual run cost: most runs would stop before finishing."
        : over ? ` ${over} of the last ${U.length} runs cost more than this.` : ""; };
    const web = c.querySelector('input[name="web_research"]');
    const fill = (v) => { for (const k of K) inp(k).value = v[k] ?? 0; web.checked = v.web_research === true; warn(); };
    fill({ ...L, web_research: R.web_research });
    for (const k of K) { inp(k).disabled = !D.admin; inp(k).oninput = warn; }
    web.disabled = !D.admin;
    btn.disabled = true;
    if (!D.admin) msg.textContent = "Only an admin can change the limits.";
    btn.onclick = async () => {
      const body = {};
      for (const k of K) body[k] = inp(k).value === "" ? 0 : +inp(k).value;
      body.web_research = web.checked;
      msg.textContent = "saving…";
      try { const r = await apiPost("/api/llm/research", body); fill({ ...(r.research.limits || body), web_research: r.research.web_research }); msg.textContent = "saved (applies to the next Send to research)"; }
      catch (e) { msg.textContent = "error: " + e.message; }
    };
    autoApply(btn, [...K.map(inp), web]);
    return c;
  }

  // the event window (lookback.py; More > Settings > Site > event_window_minutes): one setting for the correlation window,
  // the review job's coverage and the event reviewer's settle wait. Shown here; edited on the Settings page.
  function lookbackCard(D) {
    const L = D.lookback || { minutes: 10, min: 2, max: 120, daily_hour: 5, ingest_slack_s: 300 };
    const c = document.createElement("div");  // a section inside the Review job card
    c.style.cssText = "margin-top:14px;padding-top:10px;border-top:1px solid #26262b";
    c.innerHTML = `<h3 style="margin:0 0 4px">Event window: <b>${esc(L.minutes)} min</b></h3>
      <div class="small muted">One setting for three things: two events only become a candidate link when they happened at most this far apart;
        each run collects everything that arrived since the previous run plus one window before it (so nothing falls between runs);
        and the event reviewer labels a correlated group once, when its newest event is one window old (plus ${esc(Math.round((L.ingest_slack_s || 300) / 60))} min for late log arrivals)
        and none of its links is undecided. The job runs at least once per window. The daily run (${String(L.daily_hour ?? 5).padStart(2, "0")}:00 UTC) still covers 24 h for the device baseline.</div>
      <div class="small" style="margin-top:6px">Change it under <a href="#/eppolicy/site?at=event_window_minutes">Settings &gt; Endpoint policy &gt; Site &gt; event_window_minutes</a> (${esc(L.min)}-${esc(L.max)} min, default ${esc(L.default ?? 10)}); it applies within seconds.${L.migrated ? ` <span class="muted">(${esc(L.migrated)})</span>` : ""}</div>`;
    c.id = "ai-lookback";
    return c;
  }

  const PART = [["ai-p-models", "Models"], ["ai-p-correlation", "Correlation review"], ["ai-p-event", "Event review"], ["ai-p-research", "Research review"]];
  const ESP_PART = ["ai-p-esplanner", "Elasticsearch planner"];  // monitoring-only part box
  const VR_PART = ["ai-p-velociraptor", "Velociraptor"];  // monitoring-only part box
  const PART_SUB = {
    mon: ["The model behind each step, where it is served and whether it is up, and the time and tokens they use.", "Links between events proposed by the correlation script and the decision model's verdict on each; override them here.",
      "The event reviewer: events reviewed per day, its web look-ups, and the nightly host note consolidation.", "Events researched with Send to research: spend and tokens."],
    cfg: ["Which model each step uses and where it comes from: AI providers (cloud or local) and the decision model server.", "The decision model's thresholds and which links are sent for review.",
      "When the review job runs, what it looks back on, and which look-ups and notes the event reviewer gets.", "The research model's cost caps and its web / Elasticsearch access."]};
  const partHead = (el, i, mode) => { const [id, t] = PART[i]; el.appendChild(secHead(id, t, PART_SUB[mode][i])); };
  // Each part is ONE box: everything from a part heading to the next goes into a single card, and the boxes inside it
  // become plain titled sections (.ai-sub, h3; ids kept so ?at= links and live updates still find them).
  const flat = (c) => { c.classList.remove("card"); c.classList.add("ai-sub");
    const h = c.querySelector(":scope > h2"); if (h) { const h3 = document.createElement("h3"); h3.append(...h.childNodes); h.replaceWith(h3); } };
  // Boxes that load on their own: a placeholder with a spinner (.ai-wait, style.css) stands in until its data arrives,
  // then swapIn() replaces it (flattened like its neighbours once the part boxes exist) and draws its charts.
  const waitBox = (title, msg, id) => { const c = card(title, ""); c.classList.add("ai-wait"); c.dataset.msg = msg; if (id) c.id = id; return c; };
  const swapIn = (ph, c) => { if (ph.classList.contains("ai-sub")) flat(c); ph.replaceWith(c); if (!S._morphing) flushCharts(); };
  const failBox = (ph, e) => { ph.classList.add("ai-failed"); ph.dataset.msg = "Could not load: " + String(e?.message || e).slice(0, 200); };
  function consolidate(el) {
    [...el.querySelectorAll(":scope > .sec-head")].forEach((hd) => {
      const box = document.createElement("div"); box.className = "card ai-part"; box.id = hd.id; box.dataset.open = "1";
      const h2 = document.createElement("h2"); h2.textContent = hd.querySelector("h2").textContent; box.appendChild(h2);
      const sub = hd.querySelector(".sub"); if (sub) { sub.className = "small muted ai-part-sub"; box.appendChild(sub); }
      let n = hd.nextSibling;
      while (n && !(n.nodeType === 1 && n.classList.contains("sec-head"))) { const nx = n.nextSibling; box.appendChild(n); n = nx; }
      hd.replaceWith(box);
      [...box.querySelectorAll(".card")].forEach(flat);
    });
    // the four part boxes sit side by side, each about a phone screen in size (style.css .ai-parts); scroll inside
    const parts = [...el.querySelectorAll(":scope > .ai-part")];
    if (parts.length) { const row = document.createElement("div"); row.className = "grid ai-parts"; parts[0].before(row); row.append(...parts); }
    // ?at= jump: the page is built after the router's own scroll ran, so scroll here (not on a background refresh)
    const at = new URLSearchParams(location.hash.split("?")[1] || "").get("at");
    if (at && !S._noScroll) setTimeout(() => document.getElementById(at)?.scrollIntoView({ block: "start" }), 60);
  }
  // AI pipeline configuration (#/aiconfig)
  const buildCfg = async (el) => {
    el.innerHTML = `<h1>AI pipeline configuration</h1><div class="sub">Settings of the AI pipeline, in four parts: Models, Correlation review, Event review and Research review.
      What the pipeline is doing with them: <a href="#/aireview">AI pipeline monitoring</a>.</div><div class="loading">Loading…</div>`;
    let D; try { D = await api("/api/aireview?rows=0"); } catch (e) { el.querySelector(".loading").outerHTML = `<pre>${esc(e)}</pre>`; return; }
    el.querySelector(".loading").remove();
    Object.assign(PROV, D.provider_names || {});
    if (!D.admin) el.insertAdjacentHTML("beforeend", `<div class="small muted" style="margin:6px 0">Read-only: only an admin can change these settings.</div>`);
    el.insertAdjacentHTML("beforeend", `<div class="tbltools small"><span class="muted">Jump to:</span> ${PART.map(([id, t]) => `<a href="#/aiconfig?at=${id}">${t}</a>`).join(" · ")}</div>`);
    partHead(el, 0, "cfg");
    const m = modelsCard(D); m.dataset.open = "1"; el.appendChild(m);
    if (D.admin) el.appendChild(providersCard());
    el.appendChild(clefServerCard(D));
    partHead(el, 1, "cfg");
    el.appendChild(clefSettingsCard(D));
    el.appendChild(limitsCard(D));
    partHead(el, 2, "cfg");
    el.appendChild(reviewScheduleCard(D));
    el.appendChild(eventKindsCard(D));
    el.appendChild(lookupsCard(D));
    el.appendChild(notesContextCard(D));
    partHead(el, 3, "cfg");
    el.appendChild(costCard(D));
    consolidate(el);
  };
  // AI pipeline monitoring (#/aireview)
  const build = async (el, bg) => {
    el.innerHTML = `<h1>AI pipeline monitoring</h1><div class="sub">The correlation script proposes links between events and vulnerabilities. The event reviewer (an AI model) decides whether each link is real. On its schedule the review job collects the logs and the same event reviewer copies matching earlier notes onto new events; everything else waits in the queue. An event is researched only when someone clicks <b>Send to research</b> (the research model's verdicts replace the event reviewer's). Rejected links are hidden from the Related column; confirmed ones show the model's reason. Here you can watch the review and how much of the time it is busy. Settings: <a href="#/aiconfig">AI pipeline configuration</a>.</div>`;
    // Every part loads on its own so the page shows up fast: status/queue/settings (light, no verdict rows), the
    // decision-model numbers (~1 s health check) and the model health check. All three start
    // now; a skeleton shows until the first one arrives, then each box fills in when its data lands (spinner until then).
    // A background refresh (route(true), S._noScroll) still swaps the page in one step: build() resolves only once all are in.
    const quiet = (pr) => (pr.catch(() => {}), pr);
    const pCore = api("/api/aireview?rows=0&clef=0"), pClef = quiet(api("/api/aireview/clef")), pModels = quiet(api("/api/aireview/models")), pTok = quiet(api(tokUrl(tokDays()))), pGpu = quiet(api(gpuUrl())), pEsp = quiet(api(espUrl(espSpan()))), pVr = quiet(api(vrUrl(vrSpan())));
    const sk = document.createElement("div");
    sk.innerHTML = kpis(["Status", "Queue (no note yet)", "Awaiting review", "Confirmed (this snapshot)", "Rejected (this snapshot)", "Event reviews / min", "Links decided / min", "Tokens / min", "Done in"].map((l) => [l, "…"])).replace('class="kpis', 'class="kpis sec-loading-kpis');
    sk.appendChild(waitBox("", "Loading status, queue and settings…"));
    el.appendChild(sk);
    let D; try { D = await pCore; } catch (e) { sk.replaceWith(Object.assign(document.createElement("pre"), { textContent: String(e) })); window.viewCoreDone?.(); return; }
    sk.remove();
    Object.assign(PROV, D.provider_names || {});
    const st = D.status, q = D.queue, T = D.totals;
    const health = !st.enabled ? ["Off", "sev-unknown"] : st.error ? ["Error", "sev-high"] : st.busy ? ["Reviewing", "sev-good"] : q.pending ? ["Waiting", "sev-medium"] : ["Idle · up to date", "sev-good"];
    el.insertAdjacentHTML("beforeend", kpis([
      ["Status", `<span class="badge ${health[1]}" style="font-size:14px">${health[0]}</span>`],
      ["Queue (no note yet)", (D.review_status || {}).queue ? (D.admin ? `<a href="#/aireview" class="rq-open">${fn(D.review_status.queue.count)}</a>` : fn(D.review_status.queue.count)) + (D.review_status.queue.testing ? ` <span class="badge sev-unknown" style="font-size:11px" title="held in test mode">+${fn(D.review_status.queue.testing)} testing</span>` : "") : "?",
        (D.review_status || {}).queue?.count ? "warn" : "good"],
      ["Awaiting review", `<a href="#/aireview" class="rv-open">${fn(q.pending)}</a>` + (q.testing ? ` <span class="badge sev-unknown" style="font-size:11px" title="held in test mode: listed, never sent">+${fn(q.testing)} testing</span>` : ""), q.pending ? "warn" : "good"],
      ["Confirmed (this snapshot)", fn(q.confirmed), "good"],
      ["Rejected (this snapshot)", fn(q.rejected), q.rejected ? "bad" : ""],
      ["Event reviews / min", `<span title="Event reviewer calls per minute, last 10 min">${fn(T.event_reviews_per_min ?? 0)}</span>`, T.event_reviews_per_min ? "good" : ""],
      ["Links decided / min", `<span title="Link verdicts (related / not related) per minute, last 5 min. 0 when no new candidate link is waiting.">${fn(T.rate_per_min ?? 0)}</span>`, T.rate_per_min ? "good" : ""], ["Tokens / min", fn(T.tokens_per_min ?? 0), T.tokens_per_min ? "good" : ""], ["Tokens / sec", T.tokens_per_sec == null ? "—" : T.tokens_per_sec.toFixed(1), T.tokens_per_sec ? "good" : ""], ["Avg tokens in / event", `<span title="prompt tokens per event review, last 24 h (${fn(T.event_tokens?.day?.n || 0)} reviews). All time: ${fn(T.event_tokens?.all?.in || 0)} over ${fn(T.event_tokens?.all?.n || 0)} reviews">${T.event_tokens?.day?.n ? fn(T.event_tokens.day.in) : "—"}</span>`], ["Avg tokens out / event", `<span title="completion tokens per event review, last 24 h. All time: ${fn(T.event_tokens?.all?.out || 0)}">${T.event_tokens?.day?.n ? fn(T.event_tokens.day.out) : "—"}</span>`], ["Avg notes in / event", `<span title="notes (owner + AI: event, host, account, internet) actually in the prompt per event review (anchor + its candidates), last 24 h, after the per-event limit, de-duplication and the note character budget${T.event_tokens?.day?.notes_offered != null ? `; ${T.event_tokens.day.notes_offered} were offered before trimming` : ""}. All time: ${T.event_tokens?.all?.notes ?? "—"}. Reviews before this change counted the offered notes.">${T.event_tokens?.day?.notes != null ? T.event_tokens.day.notes : "—"}</span>`], ["Web look-ups (24 h)", D.config?.web_search?.enabled || D.web_queries?.last_day ? `<a href="#/aireview?at=ai-web" title="event reviewer web searches / page reads; ${fn(D.web_queries?.reviews_web_day || 0)} of ${fn(D.web_queries?.reviews_day || 0)} event reviews searched the web">${fn(D.web_queries?.last_day || 0)}</a>` : "off"], ["Reviews / hour", fn(T.rate_per_hour)], ["Done in", q.eta_min == null ? (q.pending ? "?" : "—") : q.eta_min < 90 ? `~${q.eta_min} min` : `~${(q.eta_min / 60).toFixed(1)} h`]]));

    if (st.enabled && st.error) {  // say what the Error badge means, since when, and whether it fixes itself
      const ex = document.createElement("div"); ex.className = "card"; ex.style.cssText = "margin:8px 0;border-left:3px solid var(--bad, #e06a5f)";
      const kind = { decision: "Decision model unreachable", reviewer: "Event reviewer model problem", event: "Event review failed", classify: "Classification failed", loop: "Review worker error" }[st.error_kind] || "Review problem";
      ex.innerHTML = `<b>${esc(kind)}</b>${st.error_at ? ` <span class="small muted">· since ${esc(ago(st.error_at))}</span>` : ""}
        <div class="small" style="margin-top:4px">${esc(st.error_help || "The review worker reported a problem. It retries automatically and this clears after the next clean pass.")}</div>
        <div class="small muted mono" style="margin-top:4px;word-break:break-all">${esc(st.error)}</div>`;
      el.querySelector(".kpis").after(ex);
    }
    if (D.admin) {
      const bar = document.createElement("div"); bar.style.cssText = "margin:8px 0;display:flex;gap:8px;flex-wrap:wrap;align-items:center";
      bar.innerHTML = '<button type="button" class="clr-rq">Clear event queue</button><button type="button" class="clr-rv">Clear review queue</button><span class="small muted clr-msg"></span>';
      el.querySelector(".kpis").after(bar);
      const msg = bar.querySelector(".clr-msg");
      const go = async (path, warn) => {
        if (!confirm(warn)) return;
        msg.textContent = "clearing…";
        try { const r = await apiPost(path, {}); msg.textContent = `done (${fn(r.dismissed || 0)} dismissed)`; S.corr = null; setTimeout(() => rerender(), 800); }
        catch (e) { msg.textContent = "error: " + e.message; }
      };
      bar.querySelector(".clr-rq").onclick = () => go("/api/aireview/clear-queue",
        `WARNING: this removes every event currently waiting in the queue (${fn((D.review_status || {}).queue?.count || 0)}).\n\nThey will not come back, even if they occur again under the same ID. Existing notes are kept. New events are still queued.\n\nThis cannot be undone from the page. Continue?`);
      bar.querySelector(".clr-rv").onclick = () => go("/api/aireview/clear-review",
        `WARNING: this marks every link currently waiting for review (${fn(q.pending)}) as "not related" without asking the model.\n\nThose links will be hidden from the Related column and never reviewed. Existing verdicts are kept. New events are still reviewed.\n\nThis cannot be undone from the page. Continue?`);
    }
    const rqa = el.querySelector(".rq-open");
    if (rqa) rqa.onclick = async (ev) => {
      ev.preventDefault();
      let box = el.querySelector("#ai-rq");
      if (box) { box.remove(); return; }
      box = card("Queue: events without a note", '<div class="loading inline">Loading…</div>'); box.id = "ai-rq";
      (el.querySelector(".kpis") || el.lastElementChild).after(box);
      try {
        const Q = await api("/api/aireview/queue");
        box.querySelector(".loading").outerHTML = `<div class="small muted">${fn(Q.count || 0)} events with no note that the event reviewer could not match to an earlier note${Q.testing ? `, plus ${fn(Q.testing)} tagged <i>testing</i> (test mode)` : ""}. Open one and click <b>Send to research</b> to research it. Snapshot ${esc(Q.snapshot || "")}.</div>`;
        if (Q.items?.length) box.appendChild(table(null, [
          { k: "type", t: "Type", cls: "mono small" }, { k: "sev", t: "Severity" },
          { k: "label", t: "Event", fmt: (v, r) => (r.testing ? '<span class="badge sev-unknown" title="test mode">testing</span> ' : "") + (r.link ? `<a href="${esc(r.link)}">${esc(v)}</a>` : esc(v)) },
          { k: "when", t: "When", cls: "small" }, { k: "repeats", t: "Repeats", num: true }], Q.items, { sort: "sev", limit: 50 }));
      } catch (e) { box.querySelector(".loading")?.remove(); box.insertAdjacentHTML("beforeend", `<pre>${esc(e)}</pre>`); }
    };
    const rva = el.querySelector(".rv-open");
    if (rva) rva.onclick = async (ev) => {
      ev.preventDefault();
      let box = el.querySelector("#ai-rv");
      if (box) { box.remove(); return; }
      box = card("Links awaiting review", '<div class="loading inline">Loading…</div>'); box.id = "ai-rv";
      (el.querySelector("#ai-rq") || el.querySelector(".kpis") || el.lastElementChild).after(box);
      try {
        const Q = await api("/api/aireview/review-queue");
        box.querySelector(".loading").outerHTML = `<div class="small muted">${fn(Q.count || 0)} links the event reviewer has not decided yet${Q.testing ? `, plus ${fn(Q.testing)} tagged <i>testing</i> (test mode: listed, never sent)` : ""}${Q.count > Q.items.length ? ` (showing the best-scoring ${fn(Q.items.length)})` : ""}. Links held back by Review limits are not listed.</div>`;
        const ln = (l, lk, t, id) => `<span class="mono muted small">${esc(t)}</span> ${lk ? `<a href="${esc(lk)}">${esc(l)}</a>` : esc(l)}${id ? `<div class="mono muted small" style="word-break:break-all">${esc(id)}</div>` : ""}`;
        if (Q.items?.length) box.appendChild(table(null, [
          { k: "_p", t: "Pair", cls: "small", sort: (r) => pairKey(r.a_type, r.b_type), fmt: (v, r) => esc(pairText(r.a_type, r.b_type)) },
          { k: "a_label", t: "Event", fmt: (v, r) => (r.testing ? '<span class="badge sev-unknown" title="test mode: never sent">testing</span> ' : "") + ln(v, r.a_link, TYPE[r.a_type] || r.a_type, r.a) + (r.a_type === "alert" ? " " + alertMuteHtml(v) : "") },
          { k: "b_label", t: "Linked to", fmt: (v, r) => ln(v, r.b_link, TYPE[r.b_type] || r.b_type, r.b) + (r.b_type === "alert" ? " " + alertMuteHtml(v) : "") },
          { k: "why", t: "Why correlated", cls: "small", fmt: (v) => esc(Array.isArray(v) ? v.join(", ") : String(v || "")) }, { k: "score", t: "Score", num: true, fmt: (v) => esc(String(Math.round(v * 100) / 100)) }],
          Q.items, { sort: "score", limit: 50 }));
      } catch (e) { box.querySelector(".loading")?.remove(); box.insertAdjacentHTML("beforeend", `<pre>${esc(e)}</pre>`); }
    };
    {  // jump links (text nodes only)
      const jt = el.appendChild(Object.assign(document.createElement("div"), { className: "tbltools small" }));
      jt.appendChild(Object.assign(document.createElement("span"), { className: "muted", textContent: "Jump to:" }));
      [...PART.slice(0, 3), ESP_PART, VR_PART, PART[3]].forEach(([id, t], n) => { jt.append(n ? " · " : " ", Object.assign(document.createElement("a"), { href: `#/aireview?at=${encodeURIComponent(id)}`, textContent: t })); });
    }
    const [, usage] = reviewJobCard(D.review_status || {}, D);
    partHead(el, 0, "mon");
    el.appendChild(modelStatusCard(D, pModels));
    if (usage) el.appendChild(usage);  // Time and tokens lives under Models (user request), 2/3 of the box height
    const tokPh = waitBox("Tokens: correlation and event reviewer", "Loading token use…", "ai-tokens"); el.appendChild(tokPh);
    const gpuPh = waitBox("GPU use: local models (this week)", "Loading GPU use…", "ai-gpu"); el.appendChild(gpuPh);
    partHead(el, 1, "mon");
    const clefPh = waitBox("Decision model", "Loading decision model numbers…", "ai-clef"); el.appendChild(clefPh);

    const pct = q.pending + q.confirmed + q.rejected ? Math.round((100 * (q.confirmed + q.rejected)) / (q.pending + q.confirmed + q.rejected)) : 100;
    const info = card("Event reviewer", `<div class="idgrid">
        <span class="k">Model</span><span class="mono">${esc(st.model || "auto (loaded model)")}</span><span class="k">Provider</span><span>${esc(PROV[st.provider || D.config?.correlation?.provider] || "Local server")} · <a href="#/aiconfig?at=ai-models">change</a></span>
        <span class="k">Endpoint</span><span class="mono">${esc(D.url)}</span>
        <span class="k">Settings</span><span>${D.workers} parallel · reasoning ${esc(D.reasoning)}</span>
        <span class="k">Elasticsearch</span><span>${D.config?.es_queries?.enabled ? `may search, up to ${D.config.es_queries.max} per event (<a href="#/aiconfig?at=ai-lookups">change</a>)${D.config?.lookup_plan?.enabled !== false ? " · look-ups first" + (D.config?.es_planner?.model ? ` (planned by ${esc(D.config.es_planner.model)})` : "") : ""} · ${fn(D.es_queries?.last_day || 0)} queries in 24 h${D.es_queries?.reviews_day ? ` · ${D.es_queries.pct_reviews_es_day ?? 0}% of reviews` : ""}` : `no searches · <a href="#/aiconfig?at=ai-lookups">change</a>`}</span>
        <span class="k">Velociraptor</span><span>${D.config?.velociraptor?.enabled ? `host look-ups on, up to ${fn(D.config.velociraptor.max)} hosts per event${D.config?.vr_planner?.model ? ` (picked by ${esc(D.config.vr_planner.model)})` : ""} (<a href="#/aiconfig?at=ai-lookups">change</a>)${D.config.velociraptor.integration ? "" : ' · <span class="bad">integration not enabled</span>'} · ${fn(D.vr_lookups?.day?.lookups || 0)} look-ups in 24 h · ${D.vr_lookups?.pct_reviews_day ?? 0}% of reviews${D.vr_lookups?.day?.errors ? ` · ${fn(D.vr_lookups.day.errors)} failed` : ""}` : `event reviewer off · <a href="#/aiconfig?at=ai-lookups">change</a>`}${D.config?.chat_vr?.enabled ? ` · Ask AI: on, ${fn(D.vr_lookups?.chat_day || 0)} look-ups in 24 h` : " · Ask AI: off"}</span>
        <span class="k">Web search</span><span>${D.config?.web_search?.enabled ? `may search${D.config.web_search.provider ? ` (${esc(D.config.web_search.provider)})` : ""}, up to ${D.config.web_search.max} per event (<a href="#/aiconfig?at=ai-lookups">change</a>) · ${isAdmin() ? `<a href="#/audit?action=aireview.websearch&range=24h" title="each web look-up is an entry in the Audit log">${fn(D.web_queries?.last_day || 0)} look-ups in 24 h</a>` : `${fn(D.web_queries?.last_day || 0)} look-ups in 24 h`} · ${D.web_queries?.pct_reviews_web_day ?? 0}% of reviews` : `off · <a href="#/aiconfig?at=ai-lookups">change</a>`}</span>
        <span class="k">Event research Elasticsearch</span><span>${fn(D.es_queries?.research?.last_day || 0)} queries in 24 h · ${fn(D.es_queries?.research?.total || 0)} total</span>
        <span class="k">Activity</span><span>${st.busy ? `<b>reviewing now</b> · ${fn(st.decided_this_run)} decided${st.es_queries_this_run ? `, ${fn(st.es_queries_this_run)} searches` : ""}${st.web_queries_this_run ? `, ${fn(st.web_queries_this_run)} web look-ups` : ""} this pass` : st.last_run ? `last pass finished ${esc(ago(st.last_run))}` : "starting (first pass begins ~15 s after the dashboard starts)"}</span>
        <span class="k">Snapshot</span><span class="mono">${esc(D.snapshot)}</span>
        ${st.error ? `<span class="k">Last error</span><span class="bad">${esc(st.error)}</span>` : ""}
        ${!st.enabled ? `<span class="k">Disabled</span><span>Set <span class="mono">NETMON_LLM=on</span> in dashboard/.env and redeploy.</span>` : ""}</div>
      <div id="ai-queue" style="margin-top:12px"><div class="small muted">Current snapshot: ${pct}% reviewed (${fn(q.confirmed + q.rejected)} of ${fn(q.pending + q.confirmed + q.rejected)} links)</div>
        <div class="bar" style="height:10px;margin-top:4px"><span style="width:${pct}%"></span></div></div>`);
    el.appendChild(grid("g3", info,
      chartCard("Verdicts per hour (last 24 h)", { type: "bar", data: { labels: D.per_hour.map((_, i) => (i === 23 ? "now" : `-${23 - i}h`)), datasets: [{ data: D.per_hour, backgroundColor: PALETTE[0], borderRadius: 3 }] },
        options: { plugins: { legend: { display: false } }, scales: { x: { ticks: { autoSkip: true, maxTicksLimit: 8 } } } } }),
      chartCard("All verdicts", aiColors(doughnutCfg({ Confirmed: T.related - (T.manual_related || 0), Rejected: T.rejected - (T.manual - (T.manual_related || 0)), "Set by a person": T.manual })))));

    el.appendChild(reviewLogCard());
    partHead(el, 2, "mon");
    el.appendChild(reviewVolumeCard(D));  // the review job's status box is not shown on monitoring (user request); it still runs (snapshots)
    el.appendChild(notesConsolidateCard(D));
    // Elasticsearch planner: its own box (user request), monitoring only - between Event review and Research review
    el.appendChild(secHead(ESP_PART[0], ESP_PART[1], "The small model that writes the event reviewer's Elasticsearch searches: searches and tokens per hour, how many found something, and how often the verdict used them."));
    const espPh = waitBox("Searches, tokens and use in verdicts", "Loading Elasticsearch planner numbers…", "ai-esplanner"); el.appendChild(espPh);
    el.appendChild(secHead(VR_PART[0], VR_PART[1], "Velociraptor host look-ups: how often the event reviewer (through the Velociraptor planner) and Ask AI collected host state, how long collections take, what failed, which artifacts and hosts, and the planner's tokens."));
    const vrPh = waitBox("Velociraptor host look-ups", "Loading Velociraptor numbers…", "ai-velociraptor"); el.appendChild(vrPh);
    partHead(el, 3, "mon");
    el.appendChild(researchStatusCard(D));
    consolidate(el);

    // live refresh while the model is working (only if the user is not in the middle of something: typing,
    // a popover open, or an unsaved edit in one of the Save-gated forms below)
    const midEdit = () => {
      const a = document.activeElement;
      if (a && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) return true;
      if (document.querySelector(".rel-pop")) return true;
      return [...document.querySelectorAll("button.cost-save, button.pf-save")].some((b) => !b.disabled);
    };
    if (st.busy || q.pending) { const t = setTimeout(() => { if (location.hash.startsWith("#/aireview") && !document.hidden && !midEdit()) refresh(); }, 60000);
      addEventListener("hashchange", () => clearTimeout(t), { once: true }); }
    if (!S._morphing) flushCharts();  // the boxes above draw now, not after the slower parts below
    window.viewCoreDone?.();  // first load: the app's snapshot download may start now (app.js init)
    await Promise.allSettled([
      pClef.then((r) => { D.clef = r.clef || {}; swapIn(clefPh, clefCard(D)); }, (e) => failBox(clefPh, e)),
      pTok.then((r) => swapIn(tokPh, tokenCard(r)), (e) => failBox(tokPh, e)),
      pGpu.then((r) => swapIn(gpuPh, gpuCard(r)), (e) => failBox(gpuPh, e)),
      pEsp.then((r) => swapIn(espPh, esPlannerCard(r)), (e) => failBox(espPh, e)),
      pVr.then((r) => swapIn(vrPh, vrCard(r)), (e) => failBox(vrPh, e))]);
  };
  // Page entry: build inside a wrapper so a background refresh can swap the whole page in one step.
  V.aireview = async (el) => { const w = document.createElement("div"); el.appendChild(w); await build(w); };
  V.aiconfig = async (el) => { const w = document.createElement("div"); el.appendChild(w); await buildCfg(w); };
  // Background refresh: an in-place re-render (app.js rerender): only the boxes whose numbers changed are swapped, the rest
  // (charts, open tables, scroll position) stay as they are.
  const refresh = () => { if (/^#\/(aireview|aiconfig)/.test(location.hash)) return rerender(); };
})();
