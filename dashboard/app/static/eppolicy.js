// Settings > Endpoint policy (eppolicy.py, REQ EP-1..EP-5): groups of devices and how closely Syn looks at their events -
// review at all, Elasticsearch searches, Velociraptor host look-ups. Admins edit; network defenders read; users never get here.
// Devices in no group (new ones included) follow the fixed "Unassigned devices" group.
(() => {
  const agentBadge = (d) => {
    const el = d.elastic === true ? `<span class="badge good" title="Elastic Agent enrolled in Fleet: host logs searchable">Elastic ✓</span>`
      : d.elastic === false ? `<span class="badge sev-medium" title="No Elastic Agent: only network logs can be searched">no Elastic</span>` : `<span class="badge" title="Fleet list unavailable">Elastic ?</span>`;
    const vr = d.vr === "running" ? `<span class="badge good" title="${esc(d.vr_host || "")}">Velociraptor ✓</span>`
      : d.vr === "offline" ? `<span class="badge sev-medium" title="Enrolled but not running now">Velociraptor offline</span>` : `<span class="badge sev-medium">no Velociraptor</span>`;
    return el + " " + vr;
  };
  const sw = (g, k, label, tip, edit) => `<label class="ep-sw"${window.EP_HELP?.[k] ? "" : ` title="${esc(tip)}"`}><input type="checkbox" data-k="${k}" ${g[k] ? "checked" : ""} ${edit ? "" : "disabled"}> ${label}</label>${window.epQ?.(k) || ""}`;
  const dayS = (t) => (t ? ft(t * 1000) : "—");
  const placed = (d) => d.via == null ? `<span class="muted">not placed</span>` : d.via ? `<span title="Placed automatically">⚙ ${esc(d.via)}</span>` : `<span title="Placed by hand">✋ by hand</span>`;

  // ---- modals: a group's baseline (its device class's alarm switches + thresholds) and suggested thresholds
  function modalShell(title) {
    const d = document.createElement("div"); d.className = "modal-back";
    d.innerHTML = `<div class="modal ep-modal" role="dialog" aria-modal="true"><h3></h3><div class="ep-mbody"><div class="loading">Loading…</div></div>
      <div class="actions"><button type="button" class="primary ep-ok" style="display:none">Save</button><button type="button" class="ep-cancel">Close</button><span class="small ep-mmsg"></span></div></div>`;
    d.querySelector("h3").textContent = title;
    document.body.appendChild(d);
    const close = () => d.remove();
    d.querySelector(".ep-cancel").onclick = close; backdropClose(d, close);
    const say = (t, bad) => { const m = d.querySelector(".ep-mmsg"); m.textContent = t; m.className = "small ep-mmsg " + (bad ? "bad" : "muted"); };
    return { d, body: d.querySelector(".ep-mbody"), ok: d.querySelector(".ep-ok"), close, say };
  }

  // a group's thresholds: all-devices numbers, what each sensitivity gives this group, and what it uses now
  async function thresholdsModal(g) {
    const M = modalShell(`⚖ Thresholds — ${g.name}`);
    let B; try { B = await api("/api/eppolicy/baseline?id=" + (+g.id)); } catch (e) { M.body.textContent = String(e.message || e); return; }
    const v = (x) => esc(String(x ?? "—"));
    M.body.innerHTML = `<div class="small muted">Sensitivity <b>${esc(B.group.sens)}</b>. High tightens the thresholds (alarms sooner), low widens them; medium uses the all-devices numbers (Network rules tab).${B.group.sens === "custom" ? " This group uses its own tuned numbers (✨ Suggest thresholds); picking a level replaces them." : ""}</div>` +
      B.sections.map((x) => `<div class="ep-sec"><b>${esc(x.label)}</b>${x.applies ? "" : ` <span class="badge muted">does not run for this group</span>`}
        <table class="cfg-tbl"><thead><tr><th>Setting</th><th>High</th><th>Medium</th><th>Low</th><th>Now</th></tr></thead><tbody>${x.fields.map((f) => `<tr><td class="mono small">${esc(f)}</td>
          <td class="small">${v(x.preview.high[f] ?? x.base[f])}</td><td class="small">${v(x.base[f])}</td><td class="small">${v(x.preview.low[f] ?? x.base[f])}</td><td><b>${v(x.override[f] ?? x.base[f])}</b></td></tr>`).join("")}</tbody></table></div>`).join("");
  }

  // an endpoint policy's alarm switches: edited here, saved with the policy
  function alarmsModal(P, D, edit, onSave) {
    const M = modalShell(`🔔 Alarms — ${P.name}`), off = new Set(P.off || []), A = D.alarms || [], groups = [...new Set(A.map((a) => a.group))];
    M.body.innerHTML = `<div class="small muted">Alarms the devices of every group using this policy raise. Unticked = never raised for them.</div><div class="small ep-acount" style="margin:6px 0"></div>
      <div class="ep-alarms">${groups.map((gr) => `<div class="ep-agrp"><div class="small" style="font-weight:600;margin-top:6px">${esc(gr)} ${window.epQ?.("g:" + gr) || ""} <button type="button" class="ep-gall small" data-g="${esc(gr)}" ${edit ? "" : "disabled"}>all</button> <button type="button" class="ep-gnone small" data-g="${esc(gr)}" ${edit ? "" : "disabled"}>none</button></div>
      ${A.filter((a) => a.group === gr).map((a) => `<span class="ep-alw"><label class="cdef-sw ep-al" title="${esc(a.id)}" data-g="${esc(gr)}"><input type="checkbox" data-kind="${esc(a.id)}" ${off.has(a.id) ? "" : "checked"} ${edit ? "" : "disabled"}> ${esc(a.label)}</label>${window.epQ?.("a:" + a.id) || ""}</span>`).join("")}</div>`).join("")}</div>`;
    const all = () => [...M.body.querySelectorAll(".ep-al input")];
    const cnt = () => { M.body.querySelector(".ep-acount").textContent = `${all().filter((x) => x.checked).length} of ${all().length} alarms on`; };
    cnt(); M.body.addEventListener("change", cnt);
    M.body.querySelectorAll(".ep-gall, .ep-gnone").forEach((b) => { b.onclick = () => { M.body.querySelectorAll(`.ep-al[data-g="${CSS.escape(b.dataset.g)}"] input`).forEach((x) => { x.checked = b.classList.contains("ep-gall"); }); cnt(); }; });
    if (!edit) return;
    M.ok.style.display = "";
    M.ok.onclick = async () => {
      M.ok.disabled = true; M.say("Saving…");
      try { await onSave(all().filter((x) => !x.checked).map((x) => x.dataset.kind)); M.close(); route(true); } catch (e) { M.ok.disabled = false; M.say(String(e.message || e), true); }
    };
  }

  async function tuneModal(g) {
    const M = modalShell(`✨ Suggested thresholds — ${g.name}`);
    M.body.innerHTML = `<div class="loading">Replaying this group's traffic history…</div>`;
    let r; try { r = await api("/api/eppolicy/tune?id=" + (+g.id)); } catch (e) { M.body.textContent = String(e.message || e); return; }
    const fmt = (v) => (Array.isArray(v) ? v.join(", ") : v), picks = [];
    const cards = r.recommendations.map((x) => {
      const on = x.status === "change", st = { sel: on, x };
      if (on) picks.push(st);
      const chg = on ? Object.entries(x.changes).map(([k, v]) => `<div><b>${esc(k)}</b>: ${esc(String(fmt(x.current[k]) ?? ""))} → <b>${esc(String(fmt(v)))}</b></div>`).join("")
        : `<div class="muted">${x.status === "off" ? "Off for this group" : x.status === "ok" ? "Keep as is" : "No safe change"}</div>`;
      const el = document.createElement("div");
      el.className = "ep-rec" + (on ? " on" : "");
      el.innerHTML = `<input type="checkbox" tabindex="-1" ${on ? "checked" : "disabled"}><div><b>${esc(x.title)}</b><div class="small muted">Current: ${esc(Object.entries(x.current || {}).map(([k, v]) => k + ": " + fmt(v)).join("  ·  "))}</div><div style="margin:4px 0">${chg}</div><div class="small">${esc(x.why || "")}</div></div>`;
      if (on) el.onclick = () => { st.sel = !st.sel; el.querySelector("input").checked = st.sel; el.classList.toggle("on", st.sel); };
      return el;
    });
    M.body.innerHTML = `<div class="small muted">Based on ${fn(r.window_days)} days of per-device history and ${fn(r.snapshots)} daily snapshots, for this group's devices only. Accepted values become this group's own numbers (its sensitivity shows <b>custom</b>; picking a level again replaces them); other groups keep theirs. Each proposal only makes a detection less noisy.</div>`;
    cards.forEach((c) => M.body.appendChild(c));
    if (!picks.length) { M.say("Nothing to change for this group."); return; }
    M.ok.textContent = "Accept selected"; M.ok.style.display = "";
    M.ok.onclick = async () => {
      const acc = picks.filter((p) => p.sel).map((p) => ({ id: p.x.id, changes: p.x.changes }));
      if (!acc.length) return M.say("Nothing selected.", true);
      M.ok.disabled = true; M.say("Saving…");
      try { const a = await apiPost("/api/eppolicy", { action: "tune_apply", id: +g.id, accept: acc }); M.say("Applied: " + a.applied.join(", ")); setTimeout(() => { M.close(); route(true); }, 900); }
      catch (e) { M.ok.disabled = false; M.say(String(e.message || e), true); }
    };
  }

  function groupCard(g, all, D) {
    const edit = D.can_edit, gid = +g.id;
    const others = all.filter((x) => +x.id !== gid);
    const scr = !g.review ? `<span class="badge sev-high">not reviewed</span>` : `<span class="badge good">reviewed</span>` +
      (g.es ? ` <span class="badge">🔍 Elasticsearch</span>` : ` <span class="badge muted">no Elasticsearch</span>`) +
      (g.vr ? ` <span class="badge">Velociraptor</span>` : ` <span class="badge muted">no Velociraptor</span>`);
    const warn = (g.warn || []).map((w) => `<div class="ep-warn">⚠ ${esc(w.text)}<details><summary class="small">Which devices</summary><div class="small">${esc(w.names.join(", "))}${w.n > w.names.length ? ` … +${w.n - w.names.length}` : ""}</div></details></div>`).join("");
    const rows = g.members.map((d) => `<tr data-q="${esc([d.name, ...(d.aka || []), ...d.ips, d.mac, d.oui, d.vr_host].join(" ").toLowerCase())}">
        ${edit ? `<td><input type="checkbox" class="ep-pick" value="${esc(d.key)}"></td>` : ""}
        <td><b>${esc(d.name)}</b>${(d.aka || []).length ? ` <span class="small muted">(${esc(d.aka.join(", "))})</span>` : ""}${d.new ? ` <span class="badge sev-medium" title="First seen in the last ${fn(D.new_days)} days">new</span>` : ""}<div class="small muted">${esc(d.oui || "")}</div></td>
        <td class="small">${d.ips.map((ip) => ipLink(ip)).join(", ")}<div class="mono muted">${esc(d.mac || "")}</div></td>
        <td class="small">${agentBadge(d)}</td><td class="small">${placed(d)}</td><td class="small">${esc(dayS(d.first_seen))}</td></tr>`).join("");
    const rules = (g.rules || []).map((r) => `<li class="ep-rule" title="${esc(`${r.kind === "host" ? "Host name" : "Subnet"} rule${r.by ? " by " + r.by : ""}: matches ${r.matches} known device(s); ${r.n} placed here by it (the rest were already placed)`)}"><span class="ep-rkind">${r.kind === "host" ? "host" : "net"}</span> <span class="mono">${esc(r.pattern)}</span> <span class="small muted">${fn(r.matches)}${r.n ? ` · ⚙${fn(r.n)}` : ""}</span>${edit ? `<button type="button" class="ep-rdel" data-rule="${+r.id}" aria-label="Remove rule" title="Remove this rule; the devices it added go back to the rules">✕</button>` : ""}</li>`).join("");
    const rulesHtml = g.fixed ? "" : `<div class="ep-rules"><b class="small">Auto-add rules</b> ${window.epQ?.("rules") || ""} <span class="small muted">New devices (and devices handed back to the rules) join this group when their host name or address matches. Host names take * and ? wildcards (e.g. <span class="mono">talos-*</span>, <span class="mono">*cam*</span>). A host-name rule beats a subnet rule; the narrowest subnet wins. Devices placed by hand stay put. Each rule shows how many known devices it matches, and ⚙ how many it placed here.</span>
      ${rules ? `<ul class="ep-rl">${rules}</ul>` : `<div class="small muted">No rules: devices join only when moved here.</div>`}
      ${edit ? `<div class="ep-sws"><select class="ep-rk" aria-label="Rule type"><option value="host">Host name</option><option value="subnet">Subnet</option></select>
        <input class="ep-rp mono" maxlength="80" placeholder="e.g. node-* or 10.0.30.0/24" aria-label="Rule pattern"> <button type="button" class="btn small ep-radd">Add rule</button></div>` : ""}</div>`;
    const c = card("", `<div class="ep-head"><h2 style="margin:0">${esc(g.name)} <span class="muted small">${fn(g.n)} device${g.n === 1 ? "" : "s"}${g.n_new ? ` · ${fn(g.n_new)} new` : ""} · <a href="#/eppolicy">${esc(g.policy || "no policy")}</a> · ${esc(g.sens)} sensitivity</span></h2><div>${scr}</div></div>
      ${g.fixed ? `<div class="small muted">Devices in no group land here, including new devices Syn has just found. Its policy applies to them (and to internal addresses Syn has no device for) until they are moved to a group.</div>` : ""}
      ${edit && !g.fixed ? `<input class="ep-name" maxlength="60" value="${esc(g.name)}" aria-label="Group name">` : ""}
      ${edit ? `<input class="ep-descr" maxlength="300" placeholder="Description" value="${esc(g.descr || "")}" aria-label="Description">` : g.descr && !g.fixed ? `<div class="small">${esc(g.descr)}</div>` : ""}
      <div class="ep-sws"><label class="ep-sw">Endpoint policy
          <select class="ep-pol" ${edit ? "" : "disabled"}>${(D.policies || []).map((p) => `<option value="${+p.id}"${+p.id === +g.pid ? " selected" : ""}>${esc(p.name)}</option>`).join("")}</select></label>${window.epQ?.("policy") || ""}
        <label class="ep-sw">Sensitivity
          <select class="ep-sens" ${edit ? "" : "disabled"}>${(g.sens === "custom" ? ["custom", ...D.levels] : D.levels).map((l) => `<option value="${esc(l)}"${l === g.sens ? " selected" : ""}>${esc(l === "custom" ? "custom (tuned)" : l[0].toUpperCase() + l.slice(1))}</option>`).join("")}</select></label>${window.epQ?.("sens") || ""}
        ${edit ? `<button type="button" class="btn small ep-save">Save</button>${g.fixed ? "" : ` <button type="button" class="btn small ep-del">Delete group</button>`}` : ""}<span class="small ep-msg"></span></div>
      <div class="ep-sws">${g.cls ? `<button type="button" class="btn small ep-base" title="The thresholds this group uses, and what high / medium / low give it">⚖ Thresholds</button>${window.epQ?.("thresholds") || ""}` : ""}
        ${edit && g.cls ? `<button type="button" class="btn small ep-tune" title="Replay this group's recent traffic history and suggest thresholds for its devices only">✨ Suggest thresholds</button>${window.epQ?.("tune") || ""}` : ""}
        ${g.cls ? `<span class="small muted">device class <span class="mono">${esc(g.cls)}</span>${g.like && g.like !== g.cls ? ` · behaves like ${esc(g.like)}` : ""}</span>` : ""}</div>
      ${warn}
      ${rulesHtml}
      <details class="ep-mem"${g.n && g.n <= 30 ? " open" : ""}><summary>${fn(g.n)} device${g.n === 1 ? "" : "s"}</summary>
        ${g.n ? `<div class="ep-tools"><input type="search" class="ep-q" placeholder="Filter devices" aria-label="Filter devices">
          ${edit ? `<label class="small"><input type="checkbox" class="ep-all"> all shown</label> Move selected to <select class="ep-to">${others.map((x) => `<option value="${+x.id}">${esc(x.name)}${x.fixed ? " (keep out of rules)" : ""}</option>`).join("")}<option value="auto">↺ back to the auto-add rules</option></select> <button type="button" class="btn small ep-move">Move</button>` : ""}</div>
        <div class="ep-tbl"><table class="tbl"><thead><tr>${edit ? "<th></th>" : ""}<th>Device</th><th>Address</th><th>Agents ${window.epQ?.("agents") || ""}</th><th>Placed ${window.epQ?.("placed") || ""}</th><th>First seen</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty small">No devices. ${edit ? "Move devices here from another group." : ""}</div>`}
      </details>`, "ep-group");
    c.dataset.gid = gid;
    const msgEl = c.querySelector(".ep-msg"), say = (t, bad) => { msgEl.textContent = t; msgEl.className = "small ep-msg " + (bad ? "bad" : "muted"); };
    const q = c.querySelector(".ep-q");
    c.filterRows = (v) => { let n = 0; c.querySelectorAll("tbody tr").forEach((tr) => { const hit = !v || tr.dataset.q.includes(v); tr.style.display = hit ? "" : "none"; n += hit; }); return n; };
    if (q) q.oninput = () => { const v = q.value.trim().toLowerCase(), n = c.filterRows(v); c.querySelector(".ep-mem").open = true; say(v ? `${fn(n)} match${n === 1 ? "" : "es"}` : ""); };
    const bb = c.querySelector(".ep-base"); if (bb) bb.onclick = () => thresholdsModal(g);
    const tb = c.querySelector(".ep-tune"); if (tb) tb.onclick = () => tuneModal(g);
    if (!edit) return c;
    c.querySelector(".ep-save").onclick = async () => {
      const pid = +c.querySelector(".ep-pol").value, P = (D.policies || []).find((p) => +p.id === pid) || {};
      const body = { action: "save", id: gid, name: c.querySelector(".ep-name")?.value.trim() || g.name, descr: c.querySelector(".ep-descr").value, pid, sens: c.querySelector(".ep-sens").value };
      const T = { vr: P.vr, es: P.es }, nv = g.members.filter((d) => d.vr !== "running"), ne = g.members.filter((d) => d.elastic === false);
      const w = [];
      if (T.vr && !g.vr && nv.length) w.push(`${nv.length} of ${g.n} devices in this group have no running Velociraptor agent; host look-ups cannot run on them.`);
      if (T.es && !g.es && ne.length) w.push(`${ne.length} of ${g.n} devices have no Elastic Agent; only their network logs can be searched.`);
      if (w.length && !confirm(w.join("\n\n") + "\n\nSave anyway?")) return;
      try { await apiPost("/api/eppolicy", body); say("Saved"); setTimeout(() => route(true), 400); } catch (x) { say(x.message, true); }
    };
    const del = c.querySelector(".ep-del");
    if (del) del.onclick = async () => {
      if (!confirm(`Delete the group '${g.name}'? Its ${g.n} devices go back to Unassigned devices.`)) return;
      try { await apiPost("/api/eppolicy", { action: "delete", id: gid }); route(true); } catch (x) { say(x.message, true); }
    };
    const pickAll = c.querySelector(".ep-all");
    if (pickAll) pickAll.onchange = () => c.querySelectorAll("tbody tr").forEach((tr) => { if (tr.style.display !== "none") tr.querySelector(".ep-pick").checked = pickAll.checked; });
    c.querySelectorAll(".ep-rdel").forEach((b) => { b.onclick = async () => {
      if (!confirm("Remove this auto-add rule? The devices it added go back to the rules (another rule may take them, else Unassigned).")) return;
      try { await apiPost("/api/eppolicy", { action: "rule_delete", rule: +b.dataset.rule }); route(true); } catch (x) { say(x.message, true); }
    }; });
    const ra = c.querySelector(".ep-radd");
    if (ra) ra.onclick = async () => {
      try { await apiPost("/api/eppolicy", { action: "rule_add", id: gid, kind: c.querySelector(".ep-rk").value, pattern: c.querySelector(".ep-rp").value.trim() }); route(true); }
      catch (x) { say(x.message, true); }
    };
    const mv = c.querySelector(".ep-move");
    if (mv) mv.onclick = async () => {
      const tv = c.querySelector(".ep-to").value, devs = [...c.querySelectorAll(".ep-pick:checked")].map((x) => x.value), to = tv === "auto" ? "auto" : +tv;
      if (!devs.length) return say("Select devices first", true);
      const T = D.groups.find((x) => +x.id === to), pick = g.members.filter((d) => devs.includes(d.key));
      const w = [];
      if (T?.vr && pick.some((d) => d.vr !== "running")) w.push(`${pick.filter((d) => d.vr !== "running").length} of the ${pick.length} devices have no running Velociraptor agent, but '${T.name}' asks Velociraptor: host look-ups cannot run on them.`);
      if (T?.es && pick.some((d) => d.elastic === false)) w.push(`${pick.filter((d) => d.elastic === false).length} of them have no Elastic Agent: only their network logs can be searched.`);
      if (w.length && !confirm(w.join("\n\n") + "\n\nMove anyway?")) return;
      try { await apiPost("/api/eppolicy", { action: "move", id: to, devs }); route(true); } catch (x) { say(x.message, true); }
    };
    return c;
  }

  const TABS = () => [["", "Endpoint policies"], ...(window.settingsDocs || []).map(([d, t]) => [d, { policy: "Network rules", host_policy: "Endpoint findings" }[d] || t])];
  const head = (title, chips, logo = "/ep-policy.svg") => `<h1 class="ep-title"><img src="${logo}" alt="" class="ep-logo"> ${esc(title)}</h1>${chips || ""}`;
  const globWarn = (D) => {
    const glob = [];
    if (D.es_enabled === false) glob.push("Elasticsearch searches are off for the event reviewer in AI pipeline configuration, so no policy gets them.");
    if (!D.vr_integration) glob.push("The Velociraptor integration is not set up (Configuration > Integrations), so no policy gets host look-ups.");
    else if (!D.vr_enabled) glob.push("Velociraptor host look-ups are off for the event reviewer in AI pipeline configuration, so no policy gets them.");
    return glob.length ? `<div class="ep-warn">${glob.map((x) => "⚠ " + esc(x)).join("<br>")} <a href="#/aiconfig?at=ai-lookups">change</a></div>` : "";
  };

  function policyCard(P, D) {
    const edit = D.can_edit, nOn = (D.alarms || []).length - (P.off || []).length;
    const c = card("", `<div class="ep-head"><h2 style="margin:0">${esc(P.name)} <span class="muted small">${fn(P.groups.length)} group${P.groups.length === 1 ? "" : "s"} · ${fn(P.devices)} devices</span></h2></div>
      ${edit ? `<input class="ep-pname" maxlength="60" value="${esc(P.name)}" aria-label="Policy name"> <input class="ep-pdescr" maxlength="300" placeholder="Description" value="${esc(P.descr || "")}" aria-label="Description">` : P.descr ? `<div class="small">${esc(P.descr)}</div>` : ""}
      <div class="ep-sws">${sw(P, "review", "Review events", "Send the events of these groups' devices to the event reviewer at all. Off: they show 'Not reviewed: endpoint policy'.", edit)}
        ${sw(P, "es", "Search Elasticsearch", "The event reviewer may search Elasticsearch (Zeek, Suricata, firewall, host logs) for these devices' events.", edit)}
        ${sw(P, "vr", "Ask Velociraptor", "Syn may collect host state (processes, connections, logins, autoruns) from the device's Velociraptor agent.", edit)}
        <button type="button" class="btn small ep-alm">🔔 Alarms <span class="muted">${fn(nOn)} of ${fn((D.alarms || []).length)} on</span></button>${window.epQ?.("alarms") || ""}
        ${edit ? `<button type="button" class="btn small ep-psave">Save</button> <button type="button" class="btn small ep-pdel"${P.groups.length ? ' disabled title="Groups use this policy: give them another one first"' : ""}>Delete</button>` : ""}<span class="small ep-msg"></span></div>
      <div class="small muted">Used by: ${P.groups.length ? P.groups.map((x) => `<a href="#/devgroups">${esc(x)}</a>`).join(", ") : "no group"}</div>`, "ep-group");
    const msgEl = c.querySelector(".ep-msg"), say = (t, bad) => { msgEl.textContent = t; msgEl.className = "small ep-msg " + (bad ? "bad" : "muted"); };
    const body = (off) => ({ action: "policy_save", pid: +P.id, name: c.querySelector(".ep-pname")?.value.trim() || P.name, descr: c.querySelector(".ep-pdescr")?.value || P.descr,
      review: c.querySelector('input[data-k="review"]').checked, es: c.querySelector('input[data-k="es"]').checked, vr: c.querySelector('input[data-k="vr"]').checked, off });
    c.querySelector(".ep-alm").onclick = () => alarmsModal(P, D, edit, (off) => apiPost("/api/eppolicy", body(off)));
    if (!edit) return c;
    c.querySelector(".ep-psave").onclick = async () => { try { await apiPost("/api/eppolicy", body(P.off || [])); say("Saved"); setTimeout(() => route(true), 400); } catch (x) { say(x.message, true); } };
    c.querySelector(".ep-pdel").onclick = async () => {
      if (!confirm(`Delete the endpoint policy '${P.name}'?`)) return;
      try { await apiPost("/api/eppolicy", { action: "policy_delete", pid: +P.id }); route(true); } catch (x) { say(x.message, true); }
    };
    return c;
  }

  // Settings > Endpoint policy: reusable policies (scrutiny + alarm switches) a device group picks, plus the site-wide tabs
  V.eppolicy = async (el, arg) => {
    const docs = window.settingsDocs || [];
    const tab = docs.some(([d]) => d === arg) ? arg : "";
    if (arg === "groups") return location.replace("#/devgroups");
    const chips = `<div class="fchips ep-tabs">${TABS().map(([d, t]) => `<a href="#/eppolicy${d ? "/" + d : ""}" class="chip${d === tab ? " on" : ""}">${esc(t)}</a>`).join("")}</div>`;
    if (tab) {
      el.innerHTML = head("Endpoint policy", chips);
      const box = document.createElement("div"); box.dataset.embedded = "1"; el.appendChild(box);
      return window.renderSettings(box, tab);
    }
    el.innerHTML = head("Endpoint policy", chips) + `<div class="sub">An endpoint policy says how closely Syn looks at a device's events — whether the event reviewer reviews them, may search Elasticsearch, may ask the device's Velociraptor agent — and which alarms it raises. Build policies here, then pick one for each <a href="#/devgroups">device group</a>; thresholds are set per group as a sensitivity (high, medium, low). ${S.me.role === "admin" ? "" : "<b>Read-only for you: only admins change policies.</b>"}</div><div class="loading">Loading…</div>`;
    let D; try { D = await api("/api/eppolicy"); } catch (e) { el.querySelector(".loading").textContent = String(e); return; }
    el.querySelector(".loading").remove();
    el.insertAdjacentHTML("beforeend", globWarn(D));
    if (D.can_edit) {
      const nc = card("New endpoint policy", `<div class="ep-sws"><input class="ep-nname" maxlength="60" placeholder="Policy name, e.g. Strict" aria-label="New policy name">
        <label class="ep-sw">Start from <select class="ep-from">${D.policies.map((p) => `<option value="${+p.id}">${esc(p.name)}</option>`).join("")}</select></label>
        <button type="button" class="btn small ep-add">Create</button> <span class="small ep-nmsg"></span></div>`);
      nc.querySelector(".ep-add").onclick = async () => {
        const F = D.policies.find((p) => +p.id === +nc.querySelector(".ep-from").value) || { review: true, es: true, vr: true, off: [] };
        try { await apiPost("/api/eppolicy", { action: "policy_save", name: nc.querySelector(".ep-nname").value.trim(), descr: "", review: F.review, es: F.es, vr: F.vr, off: F.off || [] }); route(true); }
        catch (x) { const m = nc.querySelector(".ep-nmsg"); m.textContent = x.message; m.className = "small ep-nmsg bad"; }
      };
      el.appendChild(nc);
    }
    D.policies.forEach((P) => el.appendChild(policyCard(P, D)));
  };

  // Devices > Device groups: which devices are in which group, the group's endpoint policy and threshold sensitivity
  V.devgroups = async (el) => {
    el.innerHTML = head("Device groups", "", "/dev-groups.svg") + `<div class="sub">Group devices, then give each group an <a href="#/eppolicy">endpoint policy</a> (review, Elasticsearch, Velociraptor, alarms) and a threshold sensitivity: <b>high</b> tightens the thresholds, <b>low</b> widens them, <b>medium</b> uses the all-devices numbers. Devices in no group — new devices included — follow <b>Unassigned devices</b>. When an event names devices from several groups, the closest scrutiny wins for the review and Elasticsearch; Velociraptor is only asked on hosts whose policy allows it. Each group is a device class. ${S.me.role === "admin" ? "" : "<b>Read-only for you: only admins change groups.</b>"}</div><div class="loading">Loading…</div>`;
    let D; try { D = await api("/api/eppolicy"); } catch (e) { el.querySelector(".loading").textContent = String(e); return; }
    el.querySelector(".loading").remove();
    const G = D.groups || [], un = G.find((g) => g.fixed) || { n: 0, n_new: 0 };
    el.insertAdjacentHTML("beforeend", kpis([["Groups", fn(G.length - 1)], ["Devices", fn(D.devices)], ["Unassigned", fn(un.n), un.n ? "warn" : "good"], ["New, unassigned", fn(un.n_new), un.n_new ? "warn" : "good"],
      ["Not reviewed", fn(G.filter((g) => !g.review).reduce((a, g) => a + g.n, 0)), ""]]));
    el.insertAdjacentHTML("beforeend", globWarn(D));
    if (D.can_edit) {
      const nc = card("New group", `<div class="ep-sws"><input class="ep-nname" maxlength="60" placeholder="Group name, e.g. Servers" aria-label="New group name">
        <input class="ep-ndescr" maxlength="300" placeholder="Description (optional)" aria-label="New group description">
        <label class="ep-sw">Endpoint policy <select class="ep-npol">${D.policies.map((p) => `<option value="${+p.id}"${+p.id === +(un.pid || 0) ? " selected" : ""}>${esc(p.name)}</option>`).join("")}</select></label>${window.epQ?.("policy") || ""}
        <label class="ep-sw">Sensitivity <select class="ep-nsens">${D.levels.map((l) => `<option value="${esc(l)}"${l === "medium" ? " selected" : ""}>${esc(l)}</option>`).join("")}</select></label>${window.epQ?.("sens") || ""}
        <label class="ep-sw">Behaves like <select class="ep-nlike">${(D.builtin || []).map((b) => `<option>${esc(b)}</option>`).join("")}</select></label>${window.epQ?.("like") || ""}
        <button type="button" class="btn small ep-add">Create</button> <span class="small ep-nmsg"></span></div>`);
      nc.querySelector(".ep-add").onclick = async () => {
        const m = nc.querySelector(".ep-nmsg");
        try { await apiPost("/api/eppolicy", { action: "save", name: nc.querySelector(".ep-nname").value.trim(), descr: nc.querySelector(".ep-ndescr").value, pid: +nc.querySelector(".ep-npol").value, sens: nc.querySelector(".ep-nsens").value, like: nc.querySelector(".ep-nlike").value }); route(true); }
        catch (x) { m.textContent = x.message; m.className = "small ep-nmsg bad"; }
      };
      el.appendChild(nc);
    }
    const fw = document.createElement("div");    fw.className = "ep-find";
    fw.innerHTML = `<input type="search" class="ep-gq" placeholder="Find a device in any group: host name, address, MAC, vendor" aria-label="Find a device"> <span class="small muted ep-gn"></span>`;
    el.appendChild(fw);
    const cards = G.map((g) => groupCard(g, G, D));
    cards.forEach((c) => el.appendChild(c));
    const gq = fw.querySelector(".ep-gq");
    gq.oninput = () => {
      const v = gq.value.trim().toLowerCase();
      let tot = 0;
      for (const c of cards) {
        const lq = c.querySelector(".ep-q"); if (lq) lq.value = "";
        const n = c.filterRows(v), mem = c.querySelector(".ep-mem");
        tot += v ? n : 0;
        if (mem && v) mem.open = n > 0;
        c.style.display = v && !n ? "none" : "";
      }
      fw.querySelector(".ep-gn").textContent = v ? `${tot} device${tot === 1 ? "" : "s"} found` : "";
    };
  };
})();
