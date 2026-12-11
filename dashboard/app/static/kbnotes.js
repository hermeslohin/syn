// Notes knowledge base (kb.py): host/device notes (written mostly by the AI, people may add/delete) shown on the host
// and endpoint pages, plus people's event notes behind the 📝 button next to every event's
// Related count (related.js adds the button). The AI reads both before deciding (the review job, event research, correlation
// event reviewer, chat assistant).
(() => {
  const CATS = ["role", "baseline", "behavior", "decision", "risk", "config", "watch", "other"];
  const when = (t) => (t ? ft(new Date(t * 1000).toISOString()) : "");
  // event-note approval: a User-role account's notes stay "pending" (never shown to any AI) until a defender/admin approves
  const ST = { pending: ["⏳ awaiting approval", "sev-medium", "Written by a User. The AI does not see it until a network defender or admin approves it."],
    rejected: ["✕ rejected", "sev-high", "Not approved: the AI never sees this note."], approved: ["✓ approved", "sev-info", "Approved: the AI reads this note."] };
  const stBadge = (n) => { const st = n.status || "approved"; if (st === "approved" && n.role !== "user") return "";
    const [t, c, tip] = ST[st] || ST.pending; return `<span class="badge ${c}" title="${esc(tip)}${n.reviewed_by ? esc(` (${st} by ${n.reviewed_by})`) : ""}">${t}</span>`; };
  const reviewBtns = (n) => (isUserRole() || (n.status || "approved") === "approved" ? "" :
    `<button type="button" class="kb-rev" data-act="approve" data-id="${esc(n.id)}" data-eid="${esc(n.eid)}" title="Let the AI read this note">Approve</button>`
    + (n.status === "pending" ? `<button type="button" class="kb-rev" data-act="reject" data-id="${esc(n.id)}" data-eid="${esc(n.eid)}" title="Keep this note away from the AI">Reject</button>` : ""));
  window.kbStBadge = stBadge;
  // a person's verdict on an event (📝 buttons): authoritative for the AI; Expected / Benign close it (and its repeats), Suspicious reopens it
  const VBTN = [["expected", "✅", "Expected: normal for this network. Pick it, add why and the artifacts it applies to, then Save. Saved as an authoritative note; the event (and later repeats) is closed."],
    ["benign", "🟢", "Benign: harmless. Pick it, add why and the artifacts it applies to, then Save. Saved as an authoritative note; the event (and later repeats) is closed."],
    ["suspicious", "⚠️", "Suspicious: needs attention. Saved as an authoritative note; the event goes back to the open findings and is never auto-closed."]];
  const VCLS = { expected: "sev-info", benign: "sev-low", suspicious: "sev-high" };
  const vBadge = (n) => (n?.verdict ? `<span class="badge ${VCLS[n.verdict] || ""}" title="A person's verdict: the AI treats it as authoritative">${esc(n.verdict)}</span> ` : "");
  window.kbVBadge = vBadge;
  // host / internet / DNS notes: a network defender or admin accepts (authoritative for the event reviewer and event research) or rejects (kept, never sent to the AI)
  const canRev = () => ["admin", "defender"].includes(S.me?.role);
  // pinned = kept for good: never expires, never merged by the nightly consolidation, the AI may not change it (Security > Pinned notes)
  const PIN = `<img src="/pin-tack.svg" alt="" class="pin-ico">`;
  const FLAGT = { label: "Name", honeypot: "Honeypot", crown_jewel: "Crown jewel", game: "Game port", package_processes: "Package manager", package_managed_prefixes: "Package-managed path",
    memfd_allow: "memfd allowed", exec_allow_prefixes: "New exec allowed", trusted_tool_paths: "Trusted tool", suspicious_exec_dirs: "Suspicious exec dir", sensitive_paths: "Sensitive file",
    suspicious_cmdline: "Suspicious command line", service_parents: "Service parent", net_suspicious_ports: "Suspicious port" };  // gold thumb tack (static/pin-tack.svg)
  const pinBadge = (n) => (n.pinned ? `<span class="badge sev-info kb-pinned" title="Pinned${n.pinned_by ? " by " + esc(n.pinned_by) : ""}${n.pinned ? " " + esc(when(n.pinned)) : ""}: kept for good. It never expires, the nightly consolidation never merges or rewrites it, and the AI may not change it.">${PIN} pinned</span> `
    : n.suggest ? `<span class="badge sev-medium kb-sugg" title="${esc("The AI proposes keeping this note for good: " + n.suggest)}">✨ pin suggested</span> ` : "")
    + (n.flag ? `<span class="badge sev-info" title="A setting kept as a note (only admins change it)">⚙️ ${esc(FLAGT[n.flag] || n.flag)}</span> ` : "")
    + (n.benign_beacon ? `<span class="badge sev-low" title="${esc(n.pinned ? "Regular check-ins to this domain (and its subdomains) are not reported as beaconing from this note's device (a domain note: from every device)." : "Proposed: takes effect once the note is pinned.")}">🛡️ beacon OK: ${esc(n.benign_beacon)}</span> ` : "")
    + (n.benign_dns ? `<span class="badge sev-low" title="${esc(n.pinned ? "Lookups of this domain are not reported as DNS tunnelling from this note's device (a domain note: from every device)." : "Proposed: takes effect once the note is pinned.")}">🛡️ DNS OK: ${esc(n.benign_dns)}</span> ` : "")
    + (n.benign_sig ? `<span class="badge sev-low" title="${esc(n.pinned ? "IDS alerts whose name contains this text are treated as benign when they come from this note's device (a note on the signature itself: from any device)." : "Proposed: becomes a benign-signature rule only once the note is pinned.")}">🛡️ benign IDS: ${esc(n.benign_sig.slice(0, 60))}</span> ` : "");
  window.kbPinBadge = pinBadge;
  const netWide = (n) => String(n.subject || "").startsWith("sig:") || (!!n.flag && n.flag !== "crown_jewel") || (String(n.subject || "").startsWith("dom:") && !!(n.benign_beacon || n.benign_dns));
  const pinBtns = (n) => !canRev() || (netWide(n) && S.me?.role !== "admin") ? "" : n.pinned
    ? `<button type="button" class="kb-pinact" data-act="unpin" data-id="${esc(n.id)}" title="Unpin: the note expires again when unused and the nightly consolidation may merge it">Unpin</button>`
    : `<button type="button" class="kb-pinact" data-act="pin" data-id="${esc(n.id)}" title="Pin: keep this note for good (accepted, never expires, never merged)">${PIN} ${n.suggest ? "Accept pin" : "Pin"}</button>`
      + (n.suggest ? `<button type="button" class="kb-pinact" data-act="dismiss" data-id="${esc(n.id)}" title="Turn down the AI's proposal (the note is marked rejected and never sent to the AI again)">Dismiss</button>` : "");
  document.addEventListener("click", (e) => { const b = e.target.closest(".kb-pinact"); if (!b) return; e.preventDefault(); e.stopPropagation(); b.disabled = true;
    apiPost("/api/kb/host", { action: b.dataset.act, id: +b.dataset.id }).then(() => { const k = b.closest(".kb-card"); if (k?._load) return k._load(); if (b.closest(".pn-page")) return V.pinned(b.closest(".pn-page").parentElement); rerender(); }, (er) => { b.disabled = false; alert(er.message); }); }, true);
  const hnBadge = (n) => pinBadge(n) + (n.status === "approved" ? `<span class="badge sev-info" title="Accepted${n.reviewed_by ? " by " + esc(n.reviewed_by) : ""}: the event reviewer and event research treat this note as authoritative">✓ accepted</span>`
    : n.status === "rejected" ? `<span class="badge sev-high" title="Rejected${n.reviewed_by ? " by " + esc(n.reviewed_by) : ""}: kept here, never sent to the event reviewer or event research">✕ rejected</span>` : "");
  const hnBtns = (n) => !canRev() ? "" : (n.status === "approved" ? "" : `<button type="button" class="kb-hrev" data-act="approve" data-id="${esc(n.id)}" title="Accept: send to the event reviewer and event research as authoritative">✓ Accept</button>`)
    + (n.status === "rejected" ? "" : `<button type="button" class="kb-hrev" data-act="reject" data-id="${esc(n.id)}" title="Reject: keep the note but never send it to the event reviewer or event research">✕ Reject</button>`)
    + (n.status ? `<button type="button" class="kb-hrev" data-act="clear" data-id="${esc(n.id)}" title="Undo: back to not reviewed">↺</button>` : "") + pinBtns(n);
  document.addEventListener("click", (e) => { const b = e.target.closest(".kb-hrev"); if (!b) return; e.preventDefault(); e.stopPropagation(); b.disabled = true;
    apiPost("/api/kb/host", { action: b.dataset.act, id: +b.dataset.id }).then(() => rerender(), (er) => { b.disabled = false; alert(er.message); }); }, true);
  // ✎ Edit on any host / device / IP / domain / certificate note, the AI's included: the edited note becomes the editor's
  // (👤, authoritative) and the AI may no longer change or delete it (kb.add_host_note).
  const HN = new Map();  // id -> note, filled as notes are drawn
  const hnEditBtn = (n) => { HN.set(+n.id, n); return `<button type="button" class="kb-hedit" data-id="${esc(n.id)}" title="${n.author === "ai" || n.author === SYS ? "Edit this note. It becomes your note: authoritative for the AI, which may no longer change or delete it." : "Edit this note"}" aria-label="Edit note">✎</button>`; };
  document.addEventListener("click", (e) => { const b = e.target.closest(".kb-hedit"); if (!b) return; e.preventDefault(); e.stopPropagation();
    const n = HN.get(+b.dataset.id), box = b.closest(".kb-note"); if (!n || !box || box.querySelector(".kb-hform")) return;
    const reload = () => { const k = box.closest(".kb-card"); if (k?._load) return k._load(); if (epop?._for) return erender(epop._for); rerender(); };
    const f = document.createElement("form"); f.className = "kb-hform"; f.style.marginTop = "6px";
    const cat = document.createElement("select"); cat.className = "kb-cat"; cat.setAttribute("aria-label", "Category");
    CATS.forEach((x) => { const o = document.createElement("option"); o.textContent = x; o.selected = x === n.category; cat.append(o); });
    const ta = document.createElement("textarea"); ta.className = "kb-text"; ta.rows = 4; ta.maxLength = 2000; ta.style.width = "100%"; ta.value = n.text || ""; ta.setAttribute("aria-label", "Note text");
    const sv = document.createElement("button"); sv.type = "submit"; sv.textContent = "Save";
    const cx = document.createElement("button"); cx.type = "button"; cx.textContent = "Cancel";
    const hint = document.createElement("span"); hint.className = "small muted";
    hint.textContent = n.author === "ai" || n.author === SYS ? " Saving makes it your note: authoritative, and the AI will no longer change or delete it." : "";
    const row = document.createElement("div"); row.style.marginTop = "4px"; row.append(sv, " ", cx, hint);
    f.append(cat, ta, row); const tv = box.querySelector(".kb-text-v"); if (tv) tv.hidden = true; box.append(f); ta.focus();
    cx.onclick = () => { f.remove(); if (tv) tv.hidden = false; };
    f.onsubmit = (ev) => { ev.preventDefault(); const t = ta.value.trim(); if (!t) return; sv.disabled = cx.disabled = true;
      apiPost("/api/kb/host", { action: "add", id: n.id, category: cat.value, text: t }).then(reload, (er) => { sv.disabled = cx.disabled = false; alert(er.message); }); };
  }, true);

  /* artifact chips under a note: the things the AI matches events against when it picks notes (⚙️ process / file, 🌐 IP, 🔎 DNS name, 👤 account, 🔌 port) */
  const AK = { proc: ["⚙️", "process / file"], ip: ["🌐", "IP address"], dns: ["🔎", "DNS name"], user: ["👤", "account"], port: ["🔌", "port"],
    dev: ["💻", "device (MAC or host)"], find: [`<i class="ic ic-compass" aria-hidden="true"></i>`, "kind of finding"], sig: ["🛡️", "IDS signature"] };
  const artChips = (n) => { const a = (n.artifacts || []).slice(0, 12); return a.length ? `<div class="note-chips" title="Artifacts in this note. The event reviewer matches an event's artifacts against these to choose which notes to read.">${a.map((k) => { const i = k.indexOf(":"), kind = k.slice(0, i), [ic, nm] = AK[kind] || ["•", kind];
    return `<span class="art-chip" title="${esc(nm)}">${ic} <code>${esc(k.slice(i + 1))}</code></span>`; }).join("")}</div>` : ""; };
  // a verdict's own expiry (expected / benign): when it stops counting, and whether it already has
  const vExp = (n) => !n.verdict || !n.expires_at ? "" : n.expired
    ? ` <span class="badge sev-unknown" title="This verdict no longer counts: the AI and auto-close ignore it. Give a new verdict to renew it.">expired ${esc(when(n.expires_at))}</span>`
    : ` <span class="small muted" title="After this the verdict stops counting and the event is reviewed again">· until ${esc(when(n.expires_at))}</span>`;
  const vTi = (n) => n.ti_seen?.feeds?.length ? `<div class="small muted" title="Threat intel the event showed when this verdict was given. A new feed or a higher score re-opens the event.">Given with threat intel: ${esc(n.ti_seen.feeds.join(", "))}${n.ti_seen.score != null ? ` (score ${esc(n.ti_seen.score)})` : ""}</div>` : "";
  const EXPOPT = (days, sel) => days.map((d) => `<option value="${d}"${d === sel ? " selected" : ""}>${d ? `${d} days` : "until removed"}</option>`).join("");
  const scopeChip = (k, cls, checked) => { const i = k.indexOf(":"), kind = k.slice(0, i), v = k.slice(i + 1), [ic, nm] = AK[kind] || ["•", kind];
    const w = kind === "dns" && v.startsWith("*.");
    return `<label class="art-chip kb-scope-it" title="${esc(w ? `DNS name ${v.slice(2)} and every name under it` : nm)}"><input type="checkbox" class="${cls}" value="${esc(k)}"${checked ? " checked" : ""}> ${ic} <code>${esc(v)}</code></label>`; };
  // live explanation of the ticked scope: ticks combine with AND (an event must show every one)
  // same rule as kb.host_only: device / internal-IP keys alone would cover every event on the host
  const privIp = (v) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(v);
  const hostOnly = (keys) => keys.length > 0 && keys.every((k) => k.startsWith("dev:") || (k.startsWith("ip:") && privIp(k.slice(3))));
  const scopeMsg = (keys, ti) => {
    const nm = (k) => k.slice(k.indexOf(":") + 1), dns = keys.filter((k) => k.startsWith("dns:"));
    const wild = dns.filter((k) => k.startsWith("dns:*.")).map((k) => k.slice(6));
    const doms = dns.filter((k) => !(!k.startsWith("dns:*.") && wild.some((w) => k.slice(4) === w || k.slice(4).endsWith("." + w))));
    const out = [];
    if (hostOnly(keys)) return [["warn block", "⛔ Only the host is ticked: this would mark every event on it benign. Also tick what is benign (the kind of finding, signature, external IP, domain, process, account or port), or untick everything to cover just this event."]];
    if (!keys.length) out.push(["", "Nothing ticked: the verdict covers this event and its repeats only."]);
    else if (keys.length === 1) out.push(["", keys[0].startsWith("dev:") ? `Covers every event on device ${nm(keys[0])}.` : `Covers any event that shows ${nm(keys[0])}, on any device.`]);
    else out.push(["", `AND: covers only events that show ALL of ${keys.map(nm).join(" + ")}. Each extra tick narrows the verdict.`]);
    if (doms.length > 1) out.push(["warn", "⚠️ More than one domain ticked: an event almost never shows them all, so this verdict would rarely match. To clear several domains, save one verdict per domain."]);
    if (doms.length > 1) { /* the warning above says it all */ } else if (dns.length && dns.length === keys.length) out.push(["", "Only domains ticked: the domain is cleared everywhere, and the AI's notes calling it malicious are switched off."]);
    else if (dns.length) out.push(["", "Other items are ticked too, so the domain is not cleared everywhere: the AI's notes about it stay."]);
    if (ti && keys.length && !dns.length) out.push(["warn", "⚠️ This event has a threat-intel hit: without the listed domain ticked, the verdict will be held back."]);
    return out;
  };
  const showScopeMsg = (box, keys, ti) => { if (!box) return;
    const save = box.closest(".note-pop, .sn-form, form, .sn-editbox, .sn-addbox")?.querySelector(".kb-save, button[type=submit]");
    if (save) { save.disabled = hostOnly(keys); save.title = save.disabled ? "Tick more than the host first" : ""; }
    box.replaceChildren(...scopeMsg(keys, ti).map(([cls, t]) => { const d = document.createElement("div"); d.textContent = t; if (cls) d.style.color = "var(--warn, #e0a030)"; return d; })); };
  // expiry: an unused note is deleted after the days set in AI pipeline configuration > Note expiry; each use restarts the clock
  const expTxt = (n) => {
    const made = n.ts ? `Created ${when(n.ts)}` : "";
    if (n.pinned) return `<span class="muted small" title="${esc(made + " · pinned: never expires")}">∞</span>`;
    if (!n.expires) return made ? `<span class="muted small" title="${esc(made + (n.last_used ? " · last used " + when(n.last_used) : "") + " · expiry is off")}">∞</span>` : "";
    const left = (n.expires * 1000 - Date.now()) / 86400000, d = Math.max(0, Math.ceil(left));
    const txt = left <= 1 ? "expires today" : `${d} d left`, cls = d <= 3 ? "sev-high" : d <= 7 ? "sev-medium" : "";
    const tip = `${made}${n.last_used ? " · last used " + when(n.last_used) : ""} · deleted ${when(n.expires)} unless an AI reads it for an event or host first, or someone edits / accepts it (each use restarts the clock)`;
    return `<span class="badge kb-exp ${cls}" title="${esc(tip)}">⌛ ${txt}</span>`;
  };
  window.kbExpiry = expTxt;
  // an IP / domain / certificate row: it is deleted when its LAST note expires; that note's countdown, with the count in the tip
  const grpExp = (r) => { const ns = r.notes || []; if (!ns.length) return "";
    if (!r.expires) return expTxt(ns[0]);
    const n = ns.reduce((a, b) => ((b.expires || 0) > (a.expires || 0) ? b : a), ns[0]);
    return expTxt(n).replace('title="', `title="${ns.length > 1 ? esc(`Entry kept while any of its ${ns.length} notes is in use; this is the last to expire. `) : ""}`); };
  const expCol = { k: "expires", t: "Expires", fmt: (v, r) => grpExp(r), sort: (r) => r.expires || Infinity };
  // who wrote a note: "ai" (+ model), "netmon" = Syn's correlation profile (counted, no AI), anything else = a person
  const SYS = "netmon", isPerson = (n) => n.author !== "ai" && n.author !== SYS;
  const by = (n) => (n.author === "ai" ? aiFlare({ model: n.model, via: n.via || "AI host notes", at: n.updated ? new Date(n.updated * 1000).toISOString() : "" })
    : n.author === SYS ? `<span class="kb-user kb-sys" title="Written automatically by Syn${n.via ? " (" + esc(n.via) + ")" : ""}: counted from the correlation, not by AI or a person">⚙️ Syn</span>`
    : `<span class="kb-user" title="Written by a person">👤 ${esc(String(n.author || "").replace(/^user:/, ""))}</span>`);

  /* ---------- note filter (host / device notes, IP / DNS / certificate notes): who wrote it, review, category, text ---------- */
  const aKey = (n) => (n.author === "ai" ? "ai:" + (n.model || "") : String(n.author || ""));
  const aName = (k) => k.startsWith("ai:") ? (k.slice(3).replace(/^.*\//, "").replace(/-(qat|gguf|instruct)$/i, "") || "AI (model not recorded)")
    : k === SYS ? "Syn correlation profile" : k.replace(/^user:/, "");
  const byOk = (n, a) => !a || (a === "ai" ? n.author === "ai" : a === "person" ? isPerson(n) : aKey(n) === a);
  const noteOk = (n, f) => byOk(n, f.a) && (!f.s || (f.s === "none" ? !n.status : n.status === f.s)) && (!f.c || n.category === f.c)
    && (!f.q || f.q.toLowerCase().split(/\s+/).filter(Boolean).every((w) => `${n.text} ${n.category} ${aName(aKey(n))} ${n.via || ""} ${(n.artifacts || []).join(" ")}`.toLowerCase().includes(w)));
  S._kbF = S._kbF || {};  // author / review / category picks follow you from host to host (text search is per card)
  const authorOpts = (ns, a, all = "Everyone") => {
    const ks = [...new Set(ns.map(aKey))], cnt = (p) => ns.filter(p).length;
    const o = (v, t, n) => `<option value="${esc(v)}"${a === v ? " selected" : ""}>${esc(t)} (${n})</option>`, one = (k) => o(k, aName(k), cnt((n) => aKey(n) === k));
    const ai = ks.filter((k) => k.startsWith("ai:")).sort(), ppl = ks.filter((k) => !k.startsWith("ai:") && k !== SYS).sort();
    return `<option value="">${esc(all)} (${ns.length})</option>`
      + (ai.length ? `<optgroup label="✨ AI">${ai.length > 1 ? o("ai", "Any AI model", cnt((n) => n.author === "ai")) : ""}${ai.map(one).join("")}</optgroup>` : "")
      + (ppl.length ? `<optgroup label="👤 People">${ppl.length > 1 ? o("person", "Any person", cnt(isPerson)) : ""}${ppl.map(one).join("")}</optgroup>` : "")
      + (ks.includes(SYS) ? `<optgroup label="⚙️ Automatic">${one(SYS)}</optgroup>` : "");
  };
  // bar: filter controls above a note list; draw(list of matching notes) redraws the list only, so typing keeps focus
  const mountNoteFilter = (bar, ns, draw) => {
    const g = S._kbF, f = { q: bar._q || "" };
    ["a", "s", "c"].forEach((k) => { f[k] = g[k] && ns.some((n) => noteOk(n, { [k]: g[k] })) ? g[k] : ""; });  // a pick this list can't match starts blank here
    const go = () => { const m = ns.filter((n) => noteOk(n, f)); draw(m, f.a || f.s || f.c || f.q ? m.length : null);
      const x = bar.querySelector(".kbf-x"); if (x) x.hidden = !(f.a || f.s || f.c || f.q); };
    if (ns.length < 2) { bar.innerHTML = ""; return go(); }
    const cnt = (p) => ns.filter(p).length, cats = [...new Set(ns.map((n) => n.category).filter(Boolean))].sort();
    const st = [["none", "Not reviewed", (n) => !n.status], ["approved", "✓ Accepted", (n) => n.status === "approved"], ["rejected", "✕ Rejected", (n) => n.status === "rejected"]].filter(([, , p]) => cnt(p));
    bar.innerHTML = `<div class="kb-filt">
      <select class="kbf-a" aria-label="Written by" title="Show only notes written by this AI model, person or Syn">${authorOpts(ns, f.a)}</select>
      ${st.length > 1 ? `<select class="kbf-s" aria-label="Review"><option value="">Any review</option>${st.map(([v, t, p]) => `<option value="${v}"${f.s === v ? " selected" : ""}>${t} (${cnt(p)})</option>`).join("")}</select>` : ""}
      ${cats.length > 1 ? `<select class="kbf-c" aria-label="Category"><option value="">Any category</option>${cats.map((c) => `<option value="${esc(c)}"${f.c === c ? " selected" : ""}>${esc(c)} (${cnt((n) => n.category === c)})</option>`).join("")}</select>` : ""}
      <input type="search" class="kbf-q" placeholder="Filter notes…" aria-label="Filter notes by text or artifact" value="${esc(f.q)}">
      <button type="button" class="kbf-x" title="Show every note" hidden>✕ Clear</button></div>`;
    const on = (sel, k) => { const e = bar.querySelector(sel); if (e) e.addEventListener("change", () => { f[k] = g[k] = e.value; go(); }); };
    on(".kbf-a", "a"); on(".kbf-s", "s"); on(".kbf-c", "c");
    bar.querySelector(".kbf-q").addEventListener("input", (e) => { f.q = bar._q = e.target.value.trim(); go(); });
    bar.querySelector(".kbf-x").addEventListener("click", () => { f.a = f.s = f.c = f.q = g.a = g.s = g.c = bar._q = ""; bar.querySelectorAll("select").forEach((x) => (x.value = "")); bar.querySelector(".kbf-q").value = ""; go(); });
    go();
  };

  /* ---------- host / device notes card ---------- */
  // subjects: every subject whose notes belong on this page; primary: where a new note is stored
  window.kbCard = (subjects, primary) => {
    const c = card(`Notes <span class="kb-n muted small"></span>`, `<div class="kb-fbar"></div><div class="kb-list"><div class="loading inline">Loading notes…</div></div>
      <form class="kb-form"><select class="kb-cat" aria-label="Category">${CATS.map((x) => `<option${x === "other" ? " selected" : ""}>${x}</option>`).join("")}</select>
      <textarea class="kb-text" rows="2" maxlength="2000" placeholder="Add a note about this device (role, what is normal, decisions)…"></textarea>
      <input type="text" class="kb-bsig" maxlength="200" placeholder="Benign IDS signature from this device (optional, e.g. APT User-Agent)" aria-label="Benign IDS signature (optional)" title="IDS alerts whose name contains this text are treated as benign when this device is the source - for this device only" style="width:100%;margin:4px 0">
      <button type="submit">Add note</button></form>
      <div class="small muted">AI runs read these notes before judging this device and add what they learn (✨). Your notes are pinned (${PIN}): kept for good, never expired or merged. Notes by people (👤) and notes a defender or admin has accepted (✓) are authoritative; ✎ edits any note, and an edited AI note becomes yours (authoritative, and the AI no longer changes it); rejected notes (✕) are kept but never sent to the AI.</div>`, "kb-card");
    const list = c.querySelector(".kb-list");
    const load = () => api("/api/kb/host?s=" + encodeURIComponent(subjects.filter(Boolean).join(","))).then((d) => {
      const ns = d.notes || [], bar = c.querySelector(".kb-fbar");
      if (!ns.length) { bar.innerHTML = ""; c.querySelector(".kb-n").textContent = "";
        list.innerHTML = `<div class="empty">No notes yet. The AI adds notes as it learns about this device; you can add your own below.</div>`; return; }
      mountNoteFilter(bar, ns, (m, shown) => {
      c.querySelector(".kb-n").textContent = shown == null ? `(${ns.length})` : `(${shown} of ${ns.length})`;
      list.innerHTML = m.length ? m.map((n) => `<div class="kb-note${n.status === "rejected" ? " kb-st-rejected" : ""}"><div class="kb-meta"><span class="badge">${esc(n.category)}</span> ${by(n)} ${hnBadge(n)}${hnBtns(n)}${hnEditBtn(n)}
          <span class="muted small" title="${esc(n.ts ? "Created " + when(n.ts) : "")}">${esc(when(n.updated))}${subjects.length > 1 && n.subject !== primary ? " · " + esc(n.subject) : ""}</span> ${expTxt(n)}
          <button type="button" class="kb-del" data-id="${esc(n.id)}" title="Delete this note" aria-label="Delete note">✕</button></div>
          <div class="kb-text-v">${esc(n.text)}</div>${artChips(n)}</div>`).join("")
        : `<div class="empty">No note matches this filter.</div>`; });
    }).catch((e) => { list.innerHTML = `<div class="empty">Notes unavailable: ${esc(e.message)}</div>`; });
    c.addEventListener("click", (e) => {
      const b = e.target.closest(".kb-del"); if (!b) return;
      if (!confirm("Delete this note?")) return;
      apiPost("/api/kb/host", { action: "delete", id: +b.dataset.id }).then(load, (er) => alert(er.message));
    });
    c.querySelector(".kb-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const t = c.querySelector(".kb-text"), txt = t.value.trim(); if (!txt) return;
      const bs = c.querySelector(".kb-bsig"), sig = bs.value.trim();
      apiPost("/api/kb/host", { action: "add", subject: primary, category: c.querySelector(".kb-cat").value, text: txt, ...(sig ? { benign_sig: sig } : {}) }).then(() => { t.value = ""; bs.value = ""; load(); }, (er) => alert(er.message));
    });
    c._load = load;
    load();
    return c;
  };

  /* ---------- note helpers (host pages, DNS / TLS / IP notes) ---------- */
  const subjLink = (s, label) => {
    const [k, ...r] = String(s).split(":"), v = r.join(":");
    if (k === "pod") { const p = v.split("/"), [cl, ns] = p, wl = p[p.length - 1], kind = p.length === 4 ? p[2] : "";  // pod:<cluster>/<ns>/<kind>/<name> (old: pod:<cluster>/<ns>/<workload>)
      const KL = { deployment: "Deployment", statefulset: "StatefulSet", daemonset: "DaemonSet", cronjob: "CronJob", job: "Job", replicaset: "ReplicaSet", pod: "Pod" }[kind] || "pod";
      return `<a href="#/k8spod/${encodeURIComponent(ns)}/${encodeURIComponent(wl)}?cluster=${encodeURIComponent(cl)}${kind ? "&owner=" + encodeURIComponent(kind) : ""}">${esc(ns + "/" + wl)}</a> <span class="muted small" title="${kind && kind !== "pod" ? `Notes on this ${KL} apply to every pod it creates` : ""}">${esc(KL)}${kind && kind !== "pod" ? " · all its pods" : ""} · ${esc(cl)}</span>`; }
    if (k === "host") return `<a href="#/endpoint/${encodeURIComponent(v)}">${esc(v)}</a> <span class="muted small">endpoint</span>`;
    const ip = k === "ip" ? v : Object.keys(S.idx?.byIp || {}).find((i) => String(S.idx.byIp[i].mac || "").toLowerCase() === v);
    const name = esc(label && label !== v ? label : (ip && S.idx?.byIp?.[ip]?.name) || v);
    return ip && S.snap?.raw?.devices?.[ip] ? `<a href="#/device/${encodeURIComponent(ip)}">${name}</a> <span class="muted small mono">${esc(ip)}</span>` : `${name} <span class="muted small mono">${esc(v)}</span>`;
  };
  // Devices > Notes was removed: host notes show on each host / endpoint page, event notes on Security > Event notes,
  // notes on external IPs, domains and TLS certificates on Network > Network artifacts.
  V.notes = () => location.replace("#/devices");  // old bookmarks

  /* ---------- Security > Event notes: every person's note tied to an IDS signature, editable in place ---------- */
  // grouped by the detection that raised the event (kb.note_sigs): IDS signature, detection kind (f|<kind>, e.g.
  // newly-registered-domain), host finding kind, threat intel, admin service, alert title. Edit = words, verdict, scope;
  // a User's edit goes back for approval.
  const evPinBadge = (n) => (n.pinned ? `<span class="badge sev-info" title="Pinned${n.pinned_by ? " by " + esc(n.pinned_by) : ""}: kept for good (no expiry)">${PIN} pinned</span>` : "");
  const evPinBtn = (n) => (isUserRole() || n.status === "rejected" ? "" : `<button type="button" class="kb-evpin" data-act="${n.pinned ? "unpin" : "pin"}" data-id="${esc(n.id)}" title="${n.pinned ? "Unpin this note" : "Pin: keep this note for good (clears a verdict's expiry)"}">${n.pinned ? "Unpin" : PIN + " Pin"}</button>`);
  const SVOPT = [["", "No verdict (plain note)"], ["expected", "✅ Expected"], ["benign", "🟢 Benign"], ["suspicious", "⚠️ Suspicious"]];
  V.signotes = async (el) => {
    el.innerHTML = `<h1><i class="ic ic-compass ic-h1" aria-hidden="true"></i>Event notes</h1><div class="sub">Every note people left on events, grouped by the signature that raised the event: IDS signatures, detections such as newly-registered-domain or beacon-new, host findings, threat intel and admin access. Edit a note's text, verdict or artifacts here; the event reviewer, event research and Ask AI read the approved notes as authoritative guidance.</div>`;
    const d = await api("/api/kb/signatures");
    const groups = d.signatures || [], all = [...new Map(groups.flatMap((g) => g.notes).map((n) => [n.id, n])).values()];
    const live = Object.fromEntries((S.snap?.raw?.alerts?.signatures || []).map((x) => [x.name, x]));
    const U = isUserRole(), me = S.me?.user, TY = d.types || {};
    // one card per note type, in this order (card titles are plain text: cardinfo keys on them)
    const CT = [["ids", "IDS signatures"], ["finding", "Detections"], ["host", "Host findings"], ["ti", "Threat intel"], ["admin", "Admin access"], ["alert", "Alerts"], ["event", "Other events"]];
    [...new Set(groups.map((g) => g.type))].forEach((t) => { if (!CT.some(([k]) => k === t)) CT.push([t, TY[t] || t]); });
    el.insertAdjacentHTML("beforeend", kpis([["Signatures with notes", groups.length], ["Notes", all.length],
      ["Expected / benign", all.filter((n) => n.verdict === "expected" || n.verdict === "benign").length], ["Suspicious", all.filter((n) => n.verdict === "suspicious").length],
      ["Awaiting approval", all.filter((n) => n.status === "pending").length]]));
    // filter bar (same as the host / IP / DNS note filters): who wrote it, verdict, review, how wide the verdict reaches, type, text
    const priv = (ip) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip);
    const reach = (n) => !n.scope?.length ? "event" : n.scope.every((k) => k.startsWith("dev:") || (k.startsWith("ip:") && priv(k.slice(3)))) ? "host" : "art";
    const vOf = (n) => n.verdict || "none", sOf = (n) => n.status || "approved", eOf = (n) => (n.verdict && n.expired ? "expired" : "live");
    const FD = [["by", "Written by", (n) => String(n.author || ""), (v) => "👤 " + v.replace(/^user:/, ""), "Everyone"],
      ["v", "Verdict", vOf, (v) => ({ expected: "✅ Expected", benign: "🟢 Benign", suspicious: "⚠️ Suspicious", none: "No verdict (plain note)" })[v] || v, "Any verdict"],
      ["r", "Applies to", reach, (v) => ({ event: "Its own event only", art: "Events with its artifacts", host: "⚠️ Every event on a host" })[v], "Any reach"],
      ["s", "Review", sOf, (v) => ({ approved: "✓ Approved", pending: "⏳ Awaiting approval", rejected: "✕ Rejected" })[v] || v, "Any review"],
      ["e", "Expiry", eOf, (v) => (v === "expired" ? "Expired verdicts" : "Still counting"), "Any expiry"]];
    const g = (S._kbF.ev = S._kbF.ev || {});
    FD.forEach(([k, , f]) => { if (g[k] && !all.some((n) => f(n) === g[k])) g[k] = ""; });
    const sel = ([k, lab, f, nm, any]) => { const vs = [...new Set(all.map(f))].sort(); if (vs.length < 2 && !g[k]) return "";
      return `<select class="sn-f" data-k="${k}" aria-label="${esc(lab)}" title="${esc(lab)}"><option value="">${esc(any)} (${all.length})</option>${vs.map((v) => `<option value="${esc(v)}"${g[k] === v ? " selected" : ""}>${esc(nm(v))} (${all.filter((n) => f(n) === v).length})</option>`).join("")}</select>`; };
    el.insertAdjacentHTML("beforeend", `<div class="kb-filt sn-tools" style="margin:0 0 12px"><input type="search" class="sn-q" placeholder="Filter by signature, note text, artifact or author…" aria-label="Filter" style="flex:1;min-width:200px;max-width:420px">
      ${FD.map(sel).join("")}
      <select class="sn-ty" aria-label="Note type"><option value="">All types</option>${CT.filter(([t]) => groups.some((g) => g.type === t)).map(([t, nm]) => `<option value="${esc(t)}">${esc(nm)} (${groups.filter((g) => g.type === t).length})</option>`).join("")}</select>
      <button type="button" class="sn-x" hidden title="Show every note">✕ Clear</button></div><div class="sn-list"></div>`);
    const list = el.querySelector(".sn-list"), qi = el.querySelector(".sn-q"), ty = el.querySelector(".sn-ty"), xb = el.querySelector(".sn-x");
    const pass = (n) => FD.every(([k, , f]) => !g[k] || f(n) === g[k]);
    const canEdit = (n) => !U || n.author === me;
    const sevOf = (x) => (x.severity <= 1 ? "high" : x.severity === 2 ? "medium" : "low");
    const noteHtml = (n, sig) => `<div class="kb-note kb-st-${esc(n.status || "approved")}" data-id="${esc(n.id)}" data-sig="${esc(sig)}">
      <div class="kb-meta">👤 <b>${esc(String(n.author || "").replace(/^user:/, ""))}</b> ${vBadge(n)}${stBadge(n)}
        <span class="muted small">${esc(when(n.ts))}${n.edited_at ? ` · edited ${esc(when(n.edited_at))}${n.edited_by ? " by " + esc(n.edited_by) : ""}` : ""}</span>${vExp(n)}
        <span class="muted small" title="${esc(n.eid)}">on ${esc((n.label || n.eid).slice(0, 90))}</span>
        ${evPinBadge(n)}<span style="margin-left:auto;display:inline-flex;gap:6px;align-items:center">${reviewBtns(n)}${evPinBtn(n)}${canEdit(n) ? `<button type="button" class="sn-edit" data-id="${esc(n.id)}" data-sig="${esc(sig)}" title="Edit this note">✎ Edit</button><button type="button" class="sn-del kb-del" style="margin-left:0" data-id="${esc(n.id)}" aria-label="Delete note" title="Delete">✕</button>` : ""}</span></div>
      <div class="kb-text-v">${esc(n.body || (n.verdict ? "" : n.text)) || `<span class="muted">(no reason given)</span>`}</div>${vTi(n)}
      ${n.scope?.length ? `<div class="small muted" title="Any event that shows all of these artifacts gets this verdict">Applies to any event with all of:</div>` : ""}${artChips(n)}</div>`;
    const draw = () => {
      const q = qi.value.trim().toLowerCase(), t = ty.value, on = !!(q || t || FD.some(([k]) => g[k]));
      xb.hidden = !on;
      const gs = groups.filter((g) => !t || g.type === t).map((x) => ({ ...x, notes: (q && !x.sig.toLowerCase().includes(q) ? x.notes.filter((n) => `${n.body} ${n.text} ${n.author} ${n.label} ${n.verdict} ${(n.scope || []).join(" ")} ${(n.artifacts || []).join(" ")}`.toLowerCase().includes(q)) : x.notes).filter(pass) })).filter((x) => x.notes.length);
      const grp = (g) => { const x = g.type === "ids" ? live[g.sig] : null;
        return `<div class="sn-group" data-type="${esc(g.type)}" style="border-top:1px solid var(--border);padding:8px 0">
          <div class="kb-meta"><b class="mono" style="word-break:break-word">${esc(g.sig)}</b> <span class="badge">${g.notes.length} note${g.notes.length === 1 ? "" : "s"}</span>
          ${g.type !== "ids" ? "" : x ? `${badge(sevOf(x))} <a class="small" href="#/security?sig=${encodeURIComponent(g.sig)}" title="This signature in the current snapshot's IDS events">${fn(x.count)} alert${x.count === 1 ? "" : "s"} now</a>` : `<span class="muted small">not in the current snapshot</span>`}
          ${U || g.type !== "ids" ? "" : `<button type="button" class="sn-add" data-sig="${esc(g.sig)}" style="margin-left:auto" title="Add another note to this signature's IDS event">＋ Note</button>`}</div>
          ${g.notes.map((n) => noteHtml(n, g.sig)).join("")}<div class="sn-addbox"></div></div>`; };
      list.replaceChildren();
      if (!gs.length) { const m = document.createElement("div"); m.className = "empty";
        m.textContent = groups.length ? "No notes match the filter." : "No event notes yet. Use the 📝 button next to any event's Related count to add one."; list.append(m); return; }
      CT.forEach(([type, nm]) => { const mine = gs.filter((g) => g.type === type); if (!mine.length) return;
        const all_ = groups.filter((g) => g.type === type), nn = new Set(all_.flatMap((g) => g.notes.map((n) => n.id))).size;
        const sn = new Set(mine.flatMap((g) => g.notes.map((n) => n.id))).size;
        const c = card(`${esc(nm)} (${on ? `${mine.length} of ${all_.length} · ${sn} of ${nn}` : `${all_.length} · ${nn}`} note${nn === 1 ? "" : "s"})`, mine.map(grp).join(""), "sn-card");
        c.id = "sn-" + type; c.dataset.type = type; list.appendChild(c); });
    };
    const find = (id) => all.find((n) => n.id === id);
    const wildOf = (k) => { if (!k.startsWith("dns:") || k.startsWith("dns:*.")) return [];
      const p = k.slice(4).split("."), out = []; for (let i = 0; i < p.length - 1; i++) { const b = p.slice(i).join("."); if (!(p.length - i === 2 && p[p.length - 1].length === 2 && /^(co|com|net|org|gov|edu|ac|ne|or|go)$/.test(p[i]))) out.push("dns:*." + b); } return out; };
    const editor = (n, sig, type) => { const sel = n.verdict || "", base = [...(n.scope || []), ...(type === "ids" ? ["sig:" + sig] : type === "finding" ? ["find:" + sig] : [])];
      const opts = [...new Set([...base, ...base.flatMap(wildOf)])];
      return `<form class="sn-form" style="margin-top:6px"><textarea class="kb-text sn-text" rows="3" maxlength="2000" aria-label="Note text" style="width:100%">${esc(n.body || (n.verdict ? "" : n.text))}</textarea>
        <div class="kb-vrow" style="margin:4px 0"><label class="small">Verdict <select class="sn-v">${SVOPT.map(([v, t]) => `<option value="${v}"${v === sel ? " selected" : ""}>${t}</option>`).join("")}</select></label></div>
        <div class="sn-scope"${sel === "expected" || sel === "benign" ? "" : " hidden"}><div class="small"><b>Applies to</b> <span class="muted">— ticks combine with <b>AND</b>: an event must show <i>all</i> ticked artifacts to get this verdict. Tick none for the note's own event only.</span></div>
          ${opts.map((k) => { const i = k.indexOf(":"), kind = k.slice(0, i), [ic, nm] = AK[kind] || ["•", kind];
            return kind ? scopeChip(k, "sn-cb", (n.scope || []).includes(k)) : esc(nm); }).join(" ")}
          <div class="sn-and small" role="status" aria-live="polite" style="margin-top:4px;white-space:normal"></div>
          <div class="small" style="margin-top:4px"><label>Verdict counts for <select class="sn-exp"><option value="">keep${n.expires_at ? ` (until ${esc(when(n.expires_at))})` : " (until removed)"}</option>${EXPOPT([0, 7, 30, 90, 365], -1)}</select></label></div></div>
        <div style="margin-top:6px"><button type="submit">Save</button> <button type="button" class="sn-cancel">Cancel</button>
        ${U ? `<span class="small muted">Your edit goes back to a network defender or admin for approval.</span>` : (n.status === "pending" ? `<span class="small muted">Still awaiting approval after the edit.</span>` : "")}</div></form>`; };
    qi.addEventListener("input", draw); ty.addEventListener("change", draw);
    el.querySelectorAll(".sn-f").forEach((x) => x.addEventListener("change", () => { g[x.dataset.k] = x.value; draw(); }));
    xb.addEventListener("click", () => { FD.forEach(([k]) => (g[k] = "")); qi.value = ""; ty.value = ""; el.querySelectorAll(".sn-f").forEach((x) => (x.value = "")); draw(); });
    const snMsg = (f) => showScopeMsg(f.querySelector(".sn-and"), [...f.querySelectorAll(".sn-cb:checked")].map((x) => x.value), false);
    list.addEventListener("change", (e) => { const v = e.target.closest(".sn-v"); if (v) v.closest(".sn-form").querySelector(".sn-scope").hidden = !["expected", "benign"].includes(v.value);
      const cb = e.target.closest(".sn-cb"); if (cb) snMsg(cb.closest(".sn-form")); });
    list.addEventListener("click", (e) => {
      const ed = e.target.closest(".sn-edit"), del = e.target.closest(".sn-del"), rev = e.target.closest(".kb-rev"), add = e.target.closest(".sn-add"), cx = e.target.closest(".sn-cancel");
      if (cx) return draw();
      if (rev) { rev.disabled = true; return apiPost("/api/kb/event", { action: rev.dataset.act, id: +rev.dataset.id }).then(() => V.signotes(el), (er) => { rev.disabled = false; alert(er.message); }); }
      const pe = e.target.closest(".kb-evpin"); if (pe) { pe.disabled = true; return apiPost("/api/kb/event", { action: pe.dataset.act, id: +pe.dataset.id }).then(() => V.signotes(el), (er) => { pe.disabled = false; alert(er.message); }); }
      if (del) { if (!confirm("Delete this note?")) return; return apiPost("/api/kb/event", { action: "delete", id: +del.dataset.id }).then(() => V.signotes(el), (er) => alert(er.message)); }
      if (ed) {
        const n = find(+ed.dataset.id), box = ed.closest(".kb-note"); if (!n || box.querySelector(".sn-form")) return;
        box.insertAdjacentHTML("beforeend", editor(n, ed.dataset.sig, ed.closest(".sn-group").dataset.type));
        const f = box.querySelector(".sn-form"); snMsg(f); f.querySelector(".sn-text").focus();
        f.onsubmit = (ev) => { ev.preventDefault(); const v = f.querySelector(".sn-v").value;
          f.querySelectorAll("button").forEach((b) => { b.disabled = true; });
          const ex = f.querySelector(".sn-exp")?.value ?? "";
          apiPost("/api/kb/event", { action: "edit", id: n.id, text: f.querySelector(".sn-text").value, verdict: v,
            scope: ["expected", "benign"].includes(v) ? [...f.querySelectorAll(".sn-cb:checked")].map((x) => x.value) : [],
            ...(ex === "" ? {} : { expires_days: +ex }) })
            .then(() => V.signotes(el), (er) => { f.querySelectorAll("button").forEach((b) => { b.disabled = false; }); alert(er.message); }); };
        return;
      }
      if (add) {
        const sig = add.dataset.sig, box = add.closest(".sn-group").querySelector(".sn-addbox"); if (box.firstChild) return;
        const f = document.createElement("form"); f.className = "sn-form";
        const ta = document.createElement("textarea"); ta.className = "kb-text sn-text"; ta.rows = 2; ta.maxLength = 2000; ta.style.width = "100%";
        ta.placeholder = `Note on ${sig.slice(0, 80)}…`;
        const sb = document.createElement("button"); sb.type = "submit"; sb.textContent = "Add note";
        const cb = document.createElement("button"); cb.type = "button"; cb.className = "sn-cancel"; cb.textContent = "Cancel";
        f.append(ta, sb, " ", cb); box.replaceChildren(f); ta.focus();
        f.onsubmit = (ev) => { ev.preventDefault(); const t = f.querySelector("textarea").value.trim(); if (!t) return;
          apiPost("/api/kb/event", { action: "add", eid: "ids|" + sig, label: "IDS: " + sig, text: t }).then(() => V.signotes(el), (er) => alert(er.message)); };
      }
    });
    draw();
  };

  /* ---------- Security > Pinned notes: every note kept for good, and the AI's proposals to pin ---------- */
  // kb.pinned_view: pinned host / domain / executable / artifact / signature notes, pinned event notes, and AI notes the AI
  // proposed (suggest) - Accept pins them, Dismiss rejects them. A pinned note with a benign IDS signature mutes that
  // signature for the note's device only (sig:<name> = every device); this replaced Settings > Known benign > signatures.
  const PK = [["suggested", "AI suggestions"], ["host", "Hosts"], ["executable", "Executables"], ["domain", "Domains"], ["artifact", "Other artifacts"], ["signature", "Signatures"], ["rule", "Endpoint rules"], ["event", "Events"]];
  const pnSubj = (n) => { const s = String(n.subject || ""), k = s.split(":")[0];
    if (k === "dom") { const d = s.slice(4); return `<a href="#/netnotes/${encodeURIComponent("dom:" + d)}" class="mono">${esc(d)}</a> <span class="muted small">domain</span>`; }
    if (k === "net") return `<a href="#/netnotes/${encodeURIComponent(s.slice(4))}" class="mono">${esc(s.slice(4))}</a> <span class="muted small">range</span>`;
    if (k === "sig") return `<span class="mono">${esc(s.slice(4))}</span> <span class="muted small">every device</span>`;
    if (k === "art") { const [, ak, ...v] = s.split(":"); return `<span class="mono" style="word-break:break-all">${esc(v.join(":"))}</span> <span class="muted small">${esc(ak)}</span>`; }
    if (["exe", "path", "cmd", "port"].includes(k)) return `<span class="mono" style="word-break:break-all">${esc(s.slice(k.length + 1))}</span> <span class="muted small">${esc({ exe: "program", path: "path", cmd: "command-line pattern", port: "port" }[k])}</span>`;
    return subjLink(s, n.label); };
  V.pinned = async (el) => {
    const d = await api("/api/kb/pinned");
    const ev = (d.events || []).map((n) => ({ ...n, kind: "event" }));
    const all = [...(d.suggested || []).map((n) => ({ ...n, kind: "suggested" })), ...(d.pinned || []), ...ev];
    const rules = d.benign_rules || [];
    el.innerHTML = `<div class="pn-page"><h1><img src="/pin-tack.svg" alt="" class="pin-h1">Pinned notes</h1><div class="sub">Notes kept for good: they never expire, the nightly consolidation never merges or rewrites them, and the AI may not change them. Every note a person writes is pinned. The AI can suggest pinning one of its notes; Accept pins it, Dismiss rejects it. A pinned note with a 🛡️ benign IDS signature treats that signature as noise only when it comes from the note's device (a note on the signature itself covers every device).</div></div>`;
    const pg = el.querySelector(".pn-page");
    pg.insertAdjacentHTML("beforeend", kpis([["Pinned", (d.pinned || []).length + ev.length], ["AI suggestions", (d.suggested || []).length],
      ["Benign signature rules", rules.length], ["Network-wide rules", rules.filter((r) => r.ips == null).length]]));
    const canAdd = canRev(), admin = S.me?.role === "admin", FL = d.flags || {}, FK = d.flag_kinds || {};
    if (canAdd) {
      const f = document.createElement("form"); f.className = "pn-add card"; f.style.padding = "10px 12px";
      f.innerHTML = `<b>Pin a new note</b>
        <div class="kb-filt" style="margin:6px 0;flex-wrap:wrap"><select class="pn-k" aria-label="What the note is about"><option value="host">Host (device)</option><option value="ip">IP address</option><option value="exe">Executable (program name, path, prefix or glob)</option><option value="path">File / directory path or glob</option><option value="cmd">Command-line pattern (regular expression)</option><option value="port">Port</option><option value="dom">Domain</option>${admin ? `<option value="sig">IDS signature (every device)</option>` : ""}</select>
        <select class="pn-dev" aria-label="Device"></select><input type="text" class="pn-v" maxlength="300" aria-label="Value" hidden style="flex:1;min-width:200px"></div>
        ${SUGG_HTML}
        <textarea class="kb-text pn-t" rows="2" maxlength="2000" placeholder="Why: what it is and why it is normal (or bad) here…" style="width:100%" aria-label="Note text"></textarea>
        <div class="pn-opts" style="display:flex;flex-direction:column;gap:4px;margin:4px 0">
          <input type="text" class="pn-s" maxlength="200" placeholder="Benign IDS signature (optional; text in the alert name, e.g. APT User-Agent)" aria-label="Benign IDS signature" style="width:100%">
          <input type="text" class="pn-bd" maxlength="253" placeholder="Domain whose regular check-ins are expected from this device (optional, e.g. apple.com)" aria-label="Benign beacon domain" style="width:100%">
          <input type="text" class="pn-dd" maxlength="253" placeholder="Domain cleared of DNS-tunnel suspicion for this device (optional)" aria-label="Benign DNS domain" style="width:100%">
          <label class="pn-dchk small"><input type="checkbox" class="pn-dbe"> Regular check-ins to this domain are expected from every device</label>
          <label class="pn-dchk small"><input type="checkbox" class="pn-dde"> Not DNS tunnelling, from every device</label>
          ${admin ? `<label class="small">Setting <select class="pn-fl" aria-label="Flag"><option value="">none (a plain note)</option></select></label>` : ""}
        </div>
        <button type="submit">${PIN} Pin note</button> <span class="small muted pn-hint"></span>`;
      const devs = Object.entries(S.idx?.byIp || {}).filter(([, x]) => x?.mac).map(([ip, x]) => [String(x.mac).toLowerCase(), `${x.name || ip} (${ip})`]);
      const seen = new Set(), dsel = f.querySelector(".pn-dev");
      devs.sort((a, b) => a[1].localeCompare(b[1])).forEach(([m, t]) => { if (seen.has(m)) return; seen.add(m); const o = document.createElement("option"); o.value = "mac:" + m; o.textContent = t; dsel.append(o); });
      const ks = f.querySelector(".pn-k"), vi = f.querySelector(".pn-v"), hint = f.querySelector(".pn-hint"), fl = f.querySelector(".pn-fl");
      const show = (sel, on) => f.querySelectorAll(sel).forEach((x) => { x.hidden = !on; });
      const PH = { ip: "192.168.1.20", exe: "apt, /usr/bin/apt, /opt/google/chrome/ or /home/me/tools/*", path: "/tmp/ or /Users/*/Library/LaunchAgents/*", cmd: "\\bbash -i\\b", port: "25565/tcp", dom: "example.com (covers its subdomains)", sig: "Signature name or the part of it to match" };
      const sync = () => { const k = ks.value, dev = k === "host" || k === "ip";
        dsel.hidden = k !== "host"; vi.hidden = k === "host"; vi.placeholder = PH[k] || "";
        show(".pn-s", dev); show(".pn-bd,.pn-dd", dev); show(".pn-dchk", k === "dom");
        if (fl) { const subj = k === "host" ? "mac" : k; fl.replaceChildren(new Option("none (a plain note)", ""), ...Object.entries(FK).filter(([, ks2]) => ks2.includes(subj)).map(([x]) => new Option(FL[x] || x, x))); fl.closest("label").hidden = fl.options.length < 2; }
        hint.textContent = k === "sig" ? "⚠️ A signature note is benign on every device. Prefer a host note so a new device still alerts." : k === "dom" ? "Clearing a domain for every device needs an admin; prefer the device fields on a host note." : ""; };
      ks.addEventListener("change", sync); sync();
      wireSuggest(f, () => { const k = ks.value, v = vi.value.trim(); return k === "host" ? dsel.value : !v ? "" : k === "dom" ? "dom:" + v.toLowerCase() : `${k}:${v}`; }, f.querySelector(".pn-t"));
      f.addEventListener("submit", (e) => { e.preventDefault(); const k = ks.value, v = vi.value.trim(), t = f.querySelector(".pn-t").value.trim();
        if (!t || (k !== "host" && !v)) return;
        const subject = k === "host" ? dsel.value : k === "dom" ? "dom:" + v.toLowerCase() : `${k}:${v}`;
        const val = (c) => f.querySelector(c).value.trim(), body = { action: "add", subject, category: "baseline", text: t };
        if ((k === "host" || k === "ip") && val(".pn-s")) body.benign_sig = val(".pn-s");
        if ((k === "host" || k === "ip") && val(".pn-bd")) body.benign_beacon = val(".pn-bd");
        if ((k === "host" || k === "ip") && val(".pn-dd")) body.benign_dns = val(".pn-dd");
        if (k === "dom" && f.querySelector(".pn-dbe").checked) body.benign_beacon = true;
        if (k === "dom" && f.querySelector(".pn-dde").checked) body.benign_dns = true;
        if (fl && fl.value) body.flag = fl.value;
        apiPost("/api/kb/host", body).then(() => V.pinned(el), (er) => alert(er.message)); });
      pg.append(f);
    }
    pg.insertAdjacentHTML("beforeend", `<div class="kb-filt" style="margin:10px 0"><input type="search" class="pn-q" placeholder="Filter pinned notes…" aria-label="Filter" style="flex:1;min-width:200px;max-width:420px"><select class="pn-ty" aria-label="Kind"><option value="">All kinds</option>${PK.filter(([k]) => all.some((n) => n.kind === k)).map(([k, t]) => `<option value="${esc(k)}">${esc(t)} (${all.filter((n) => n.kind === k).length})</option>`).join("")}</select></div><div class="pn-list"></div>`);
    const list = pg.querySelector(".pn-list"), qi = pg.querySelector(".pn-q"), ty = pg.querySelector(".pn-ty");
    const row = (n) => n.kind === "event"
      ? `<div class="kb-note" data-id="${esc(n.id)}"><div class="kb-meta">👤 <b>${esc(String(n.author || "").replace(/^user:/, ""))}</b> ${vBadge(n)}${evPinBadge(n)}<span class="muted small">${esc(when(n.ts))}</span>
          <span class="muted small" title="${esc(n.eid)}">on ${esc((n.label || n.eid).slice(0, 90))}</span><span style="margin-left:auto">${evPinBtn(n)}</span></div>
          <div class="kb-text-v">${esc(n.body || n.text)}</div>${artChips(n)}</div>`
      : `<div class="kb-note${n.status === "rejected" ? " kb-st-rejected" : ""}"><div class="kb-meta">${pnSubj(n)} <span class="badge">${esc(n.category)}</span> ${by(n)} ${pinBadge(n)}${pinBtns(n)}${hnEditBtn(n)}
          <span class="muted small">${esc(when(n.pinned || n.updated))}</span></div>
          ${n.suggest && !n.pinned ? `<div class="small"><b>Why pin:</b> ${esc(n.suggest)}</div>` : ""}<div class="kb-text-v">${esc(n.text)}</div></div>`;
    const draw = () => { const q = qi.value.trim().toLowerCase(), t = ty.value;
      const m = all.filter((n) => (!t || n.kind === t) && (!q || `${n.subject || ""} ${n.label || ""} ${n.text || ""} ${n.benign_sig || ""} ${n.benign_beacon || ""} ${n.benign_dns || ""} ${n.flag || ""} ${FLAGT[n.flag] || ""} ${n.eid || ""} ${n.author || ""}`.toLowerCase().includes(q)));
      list.replaceChildren();
      if (!m.length) { const x = document.createElement("div"); x.className = "empty"; x.textContent = all.length ? "No pinned note matches the filter." : "Nothing pinned yet."; list.append(x); return; }
      PK.forEach(([k, t]) => { const ns = m.filter((n) => n.kind === k).sort((a, b) => (k === "rule" ? String(a.flag).localeCompare(String(b.flag)) : 0)); if (!ns.length) return;
        const c = card(`${esc(t)} (${ns.length})`, ns.map(row).join(""), "pn-card"); c.id = "pn-" + k; list.append(c); }); };
    list.addEventListener("click", (e) => { const pe = e.target.closest(".kb-evpin"); if (!pe) return; pe.disabled = true;
      apiPost("/api/kb/event", { action: pe.dataset.act, id: +pe.dataset.id }).then(() => V.pinned(el), (er) => { pe.disabled = false; alert(er.message); }); });
    qi.addEventListener("input", draw); ty.addEventListener("change", draw);
    draw();
  };

  /* ---------- Network > Network artifacts: notes on external IPs / ranges, domains / subdomains and TLS certificates ---------- */
  // #/netnotes/<ip | cidr | dom:<name> | cert:<sha256>> = one entry's notes; bare #/netnotes = the notes part of the Network artifacts page
  const srch = (k, v) => (window.artSearchBtn ? artSearchBtn(k, v) : "");
  const srchLine = (k, v, what) => { const u = window.artSearchUrl?.(k, v);
    return u ? `<div class="small" style="margin:4px 0 10px"><button type="button" class="kib-btn art-kib" data-kib="${esc(u)}"><i class="ic ic-search" aria-hidden="true"></i> Search ${esc(what)} in Elasticsearch</button> <span class="muted">Kibana Discover, last 7 days</span></div>` : ""; };
  V.netnotes = async (el, arg) => {
    const ip = decodeURIComponent(arg || "");
    if (!ip) { V.dns(el); if (!S._scrolled) setTimeout(() => document.getElementById("notes-section")?.scrollIntoView(), 600); return; }  // old link: the notes part of Network artifacts
    if (ip.startsWith("cert:")) {  // one TLS certificate (by SHA-256 fingerprint): its notes, what the snapshot knows about it, and its names
      const sha = ip.slice(5).toLowerCase(), c = (S.snap?.raw?.tls?.certs || []).find((x) => x.sha256 === sha), cn = c ? certCN(c.subject) : "";
      el.innerHTML = `<div class="crumbs"><a href="#/dns">Network artifacts</a> › TLS certificate › ${esc(cn || sha.slice(0, 16) + "…")}</div><h1>TLS certificate ${esc(cn)}</h1><div class="sub">Notes on this certificate (SHA-256 <span class="mono">${esc(sha)}</span>). Every event that names a server this certificate was presented for carries it as an artifact, so the event reviewer and event research read these notes when judging it.</div>${srchLine("cert", sha, "this certificate (x509 records and the TLS sessions that presented it)")}`;
      if (c) { const [t, b] = tlsDetail({ cert: c }, S.snap.raw.tls || {}); el.appendChild(card(t, b)); }
      else el.insertAdjacentHTML("beforeend", `<div class="small muted" style="margin:6px 0">Not seen in the selected time range: pick a range in which it was seen for subject, issuer and names.</div>`);
      el.appendChild(kbCard([`art:cert:${sha}`], `art:cert:${sha}`));
      const names = c ? [...new Set([...(c.sni || []), ...(c.san_dns || []).map((d) => d.replace(/^\*\./, ""))])].slice(0, 30) : [];
      if (names.length) el.appendChild(card(`Its names: domain and subdomain notes (${names.length})`, `<div class="small muted" style="margin-bottom:6px">Notes on a name apply to every event about it; a note on a domain also covers its subdomains.</div>` + names.map((d) => `<div><a href="#/netnotes/${encodeURIComponent("dom:" + d)}" class="mono">${esc(d)}</a> <button type="button" class="extnote-btn" data-extdom="${esc(d)}" title="Notes on ${esc(d)}"><i class="ic ic-note" aria-hidden="true"></i></button>${srch("dns", d)}</div>`).join("")));
      return;
    }
    if (ip.startsWith("dom:")) {  // one domain / subdomain: its notes, the parent domains' notes that cover it, and subdomains with their own notes
      const dom = ip.slice(4), parts = dom.split("."), parents = parts.slice(1, -1).map((_, i) => parts.slice(i + 1).join("."));
      el.innerHTML = `<div class="crumbs"><a href="#/dns">Network artifacts</a> › DNS › ${esc(dom)}</div><h1>${esc(dom)}</h1><div class="sub">DNS notes for this name. A note on a domain also covers its subdomains; a note on a subdomain only covers that name and the names below it. The event reviewer and event research read them when judging DNS activity.</div>${srchLine("dns", dom, dom + " and its subdomains")}`;
      el.appendChild(kbCard([`dom:${dom}`, `art:dns:${dom}`], `dom:${dom}`));
      if (parents.length) { el.insertAdjacentHTML("beforeend", `<div class="small muted" style="margin:10px 0 4px">Notes on parent domains that also apply: ${parents.map((p) => `<a href="#/netnotes/${encodeURIComponent("dom:" + p)}">${esc(p)}</a>`).join(", ")}</div>`);
        el.appendChild(kbCard(parents.flatMap((p) => [`dom:${p}`, `art:dns:${p}`]), `dom:${parents[0]}`)); }
      api("/api/kb/dns").then((d) => { const subs = (d.domains || []).filter((r) => r.domain.endsWith("." + dom));
        if (subs.length) el.appendChild(card(`Subdomains with their own notes (${subs.length})`, table(null, [
          { k: "domain", t: "Subdomain", fmt: (v) => `<a href="#/netnotes/${encodeURIComponent("dom:" + v)}"><b class="mono">${esc(v)}</b></a>` }, { k: "n", t: "Notes", num: true },
          { k: "notes", t: "Latest note", fmt: (v) => `<div class="kb-text-v small">${esc(String(v[0]?.text || "").replace(/^\[[^\]]*\]\s*/, "").slice(0, 200))}</div>` },
          expCol, { k: "updated", t: "Updated", fmt: (v) => esc(when(v)) }], subs, { sort: "updated" }))); }).catch(() => {});
      return;
    }
    if (ip && ip.includes("/")) {  // a CIDR range: its notes cover every address in it
      el.innerHTML = `<div class="crumbs"><a href="#/dns">Network artifacts</a> › ${esc(ip)}</div><h1>${esc(ip)}</h1><div class="sub">Notes about this address range. They cover every address in ${esc(ip)}: the event reviewer and event research read them for each of those addresses.</div>${srchLine("net", ip, ip)}`;
      el.appendChild(kbCard([`net:${ip}`], `net:${ip}`));
      return;
    }
    if (ip) {
      el.innerHTML = `<div class="crumbs"><a href="#/dns">Network artifacts</a> › ${esc(ip)}</div><h1>${esc(ip)}</h1><div class="sub">Notes about this external address. The event reviewer and event research read them when judging whether traffic to it is benign or expected.</div>${srchLine("ip", ip, ip)}`;
      el.appendChild(kbCard([`ip:${ip}`, `art:ip:${ip}`], `ip:${ip}`));
      api("/api/kb/covering?ip=" + encodeURIComponent(ip)).then((d) => { const rs = [...new Set((d.covering || []).map((r) => r.scope))];
        if (!rs.length) return;
        el.insertAdjacentHTML("beforeend", `<div class="small muted" style="margin:10px 0 4px">Notes on address ranges that also apply: ${rs.map((p) => `<a href="#/netnotes/${encodeURIComponent(p)}">${esc(p)}</a>`).join(", ")}</div>`);
        el.appendChild(kbCard(rs.map((p) => `net:${p}`), `net:${rs[0]}`)); }).catch(() => {});
      return;
    }
  };
  // The notes part of Network > Network artifacts: external IPs / ranges, domains / subdomains and TLS certificates with notes.
  // An entry is listed only while it has a note: when its last note times out (unused for the expiry days) the entry is deleted.
  window.netNotesSections = async (el) => {
    const redraw = () => { el.innerHTML = ""; window.netNotesSections(el); };
    el.insertAdjacentHTML("beforeend", `<h1 id="notes-section" style="margin-top:28px;padding-top:14px;border-top:1px solid var(--border)">Notes: IPs, domains and TLS certificates</h1><div class="sub">Every external (public) IP address, DNS name and TLS certificate that has a note: what it is, who runs it and why this network talks to it. The event reviewer and event research write them as they find out, people can add or delete them, and both read them when deciding whether activity is benign or expected. Events show the notes on the IPs, domains (including parent-domain notes) and certificates they carry. 🔍 searches an entry in Elasticsearch. An entry whose notes have all timed out is deleted.</div>`);
    const [d, dd, cd] = await Promise.all([api("/api/kb/internet"), api("/api/kb/dns").catch(() => ({ domains: [] })), api("/api/kb/certs").catch(() => ({ certs: [] }))]);
    // "Written by" narrows all three lists to entries with a note by that AI model / person / Syn, and shows that author's latest note
    const every = [...(d.ips || []), ...(dd.domains || []), ...(cd.certs || [])].flatMap((r) => r.notes || []), na = every.some((n) => byOk(n, S._kbF.na)) ? S._kbF.na || "" : "";
    const narrow = (rs) => !na ? rs : rs.map((r) => { const ns = (r.notes || []).filter((n) => byOk(n, na)); return ns.length ? { ...r, notes: ns, n: ns.length } : null; }).filter(Boolean);
    if (every.length) { el.insertAdjacentHTML("beforeend", `<div class="kb-filt" style="margin:0 0 12px"><label class="small">Written by <select class="kbf-na" aria-label="Notes written by" title="Show only IPs, domains and certificates with a note by this AI model, person or Syn">${authorOpts(every, na, "Everyone")}</select></label>${na ? ` <span class="muted small">Notes column counts only that author's notes</span>` : ""}</div>`);
      el.querySelector(".kbf-na").addEventListener("change", (e) => { S._kbF.na = e.target.value; const y = scrollY; redraw(); setTimeout(() => scrollTo(0, y), 0); }); }
    const rows = narrow(d.ips || []);
    el.insertAdjacentHTML("beforeend", kpis([["IPs with notes", rows.filter((r) => !r.range).length], ["CIDR ranges", rows.filter((r) => r.range).length], ["Notes", rows.reduce((a, r) => a + r.n, 0)], ["By AI", rows.filter((r) => r.notes.some((n) => n.author === "ai")).length], ["With a person's note", rows.filter((r) => r.notes.some((n) => n.author !== "ai")).length]]));
    el.appendChild(card("Add a note about an external IP or CIDR range (covers every address in it)", `<form class="kb-form" id="inForm"><input class="kb-ip mono" placeholder="8.8.8.8 or 203.0.113.0/24" aria-label="External IP or CIDR range" size="22"><select class="kb-cat" aria-label="Category">${CATS.map((x) => `<option${x === "other" ? " selected" : ""}>${x}</option>`).join("")}</select><textarea class="kb-text" rows="2" maxlength="2000" placeholder="What is this address, who runs it, why do we talk to it?"></textarea><button type="submit">Add note</button></form>`));
    el.querySelector("#inForm").addEventListener("submit", (e) => { e.preventDefault();
      const f = e.target, i = f.querySelector(".kb-ip").value.trim(), t = f.querySelector(".kb-text").value.trim(); if (!i || !t) return;
      apiPost("/api/kb/host", { action: "add", subject: (i.includes("/") ? "net:" : "ip:") + i, category: f.querySelector(".kb-cat").value, text: t }).then(redraw, (er) => alert(er.message)); });
    el.appendChild(card(`External IPs and ranges (${rows.length})`, rows.length ? table(null, [
      { k: "ip", t: "IP / range", fmt: (v) => `<a href="#/netnotes/${encodeURIComponent(v)}"><b class="mono">${esc(v)}</b></a> ${srch(v.includes("/") ? "net" : "ip", v)}` },
      { k: "n", t: "Notes", num: true },
      { k: "notes", t: "Latest note", fmt: (v) => `<div class="kb-text-v small">${esc(String(v[0]?.text || "").replace(/^\[\w+:[^\]]*\]\s*/, "").slice(0, 260))}</div>`, sort: (r) => r.n },
      { k: "notes", t: "By", fmt: (v) => v[0] ? by(v[0]) : "" , sort: (r) => r.notes[0]?.author || "" },
      { k: "notes", t: "Review", fmt: (v) => { const a = v.filter((n) => n.status === "approved").length, r = v.filter((n) => n.status === "rejected").length; return (a ? `<span class="badge sev-info">✓ ${a}</span> ` : "") + (r ? `<span class="badge sev-high">✕ ${r}</span>` : ""); }, sort: (r) => r.notes.filter((n) => n.status).length },
      expCol, { k: "updated", t: "Updated", fmt: (v) => esc(when(v)) }], rows, { sort: "updated", filter: true, onclick: (r) => go("netnotes/" + encodeURIComponent(r.ip)) })
      : `<div class="empty">No external IP has a note yet. The event reviewer and event research add them as they investigate; you can add one above.</div>`));
    // ---- DNS notes: frequent DNS patterns by domain or subdomain (the event reviewer and event research write them, people can too)
    const drows = narrow(dd.domains || []);
    el.insertAdjacentHTML("beforeend", `<h2 style="margin:18px 0 6px">DNS notes</h2>`);
    el.insertAdjacentHTML("beforeend", kpis([["Domains with notes", drows.length], ["Notes", drows.reduce((a, r) => a + r.n, 0)], ["Subdomains", drows.filter((r) => r.parent).length], ["By AI", drows.filter((r) => r.notes.some((n) => n.author === "ai")).length]]));
    el.appendChild(card("Add a DNS note", `<form class="kb-form" id="dnsForm"><input class="kb-dom mono" placeholder="example.com, *.example.com or sub.example.com" aria-label="Domain or subdomain" size="30"><select class="kb-cat" aria-label="Category">${CATS.map((x) => `<option${x === "other" ? " selected" : ""}>${x}</option>`).join("")}</select><textarea class="kb-text" rows="2" maxlength="2000" placeholder="What is this DNS name, who queries it and how often, is it normal? A note on a domain also covers its subdomains; a note on a subdomain covers only that name."></textarea><button type="submit">Add note</button></form><div class="small muted">The event reviewer and the research job read these when judging DNS activity, and add their own as they find recurring patterns (✨).</div>`));
    el.querySelector("#dnsForm").addEventListener("submit", (e) => { e.preventDefault();
      const f = e.target, d = f.querySelector(".kb-dom").value.trim().toLowerCase().replace(/\.$/, "").replace(/^\*\./, ""), t = f.querySelector(".kb-text").value.trim(); if (!d || !t) return;
      apiPost("/api/kb/host", { action: "add", subject: "dom:" + d, category: f.querySelector(".kb-cat").value, text: t }).then(redraw, (er) => alert(er.message)); });
    el.appendChild(card(`Domains and subdomains (${drows.length})`, drows.length ? table(null, [
      { k: "domain", t: "Domain", fmt: (v) => `<a href="#/netnotes/${encodeURIComponent("dom:" + v)}"><b class="mono">${esc(v)}</b></a> ${srch("dns", v)}` },
      { k: "n", t: "Notes", num: true },
      { k: "notes", t: "Latest note", fmt: (v) => `<div class="kb-text-v small">${esc(String(v[0]?.text || "").replace(/^\[[^\]]*\]\s*/, "").slice(0, 260))}</div>`, sort: (r) => r.n },
      { k: "notes", t: "By", fmt: (v) => v[0] ? by(v[0]) : "", sort: (r) => r.notes[0]?.author || "" },
      { k: "notes", t: "Review", fmt: (v) => { const a = v.filter((n) => n.status === "approved").length, r = v.filter((n) => n.status === "rejected").length; return (a ? `<span class="badge sev-info">✓ ${a}</span> ` : "") + (r ? `<span class="badge sev-high">✕ ${r}</span>` : ""); }, sort: (r) => r.notes.filter((n) => n.status).length },
      expCol, { k: "updated", t: "Updated", fmt: (v) => esc(when(v)) }], drows, { sort: "updated", filter: true, onclick: (r) => go("netnotes/" + encodeURIComponent("dom:" + r.domain)) })
      : `<div class="empty">No DNS notes yet. The event reviewer and event research add them when they see a recurring domain; you can add one above.</div>`));
    // ---- TLS certificates (artifacts by SHA-256 fingerprint); add one with 📝 in the Certificates table above or on a certificate's page
    const crows = narrow(cd.certs || []), CS = S.snap?.raw?.tls?.certs || [];
    const cinfo = (sha) => CS.find((x) => x.sha256 === sha);
    el.insertAdjacentHTML("beforeend", `<h2 style="margin:18px 0 6px">TLS certificate notes</h2>`);
    el.appendChild(card(`TLS certificates (${crows.length})`, crows.length ? table(null, [
      { k: "sha256", t: "Certificate", fmt: (v) => { const c = cinfo(v); return `<a href="#/netnotes/${encodeURIComponent("cert:" + v)}"><b>${esc(c ? certCN(c.subject) : "")}</b> <span class="mono small">${esc(v.slice(0, 16))}…</span></a> ${srch("cert", v)}${c ? `<div class="small muted">${esc((c.sni || []).slice(0, 3).join(", "))}</div>` : ""}`; } },
      { k: "n", t: "Notes", num: true },
      { k: "notes", t: "Latest note", fmt: (v) => `<div class="kb-text-v small">${esc(String(v[0]?.text || "").replace(/^\[[^\]]*\]\s*/, "").slice(0, 260))}</div>`, sort: (r) => r.n },
      { k: "notes", t: "By", fmt: (v) => v[0] ? by(v[0]) : "", sort: (r) => r.notes[0]?.author || "" },
      expCol, { k: "updated", t: "Updated", fmt: (v) => esc(when(v)) }], crows, { sort: "updated", filter: true, onclick: (r) => go("netnotes/" + encodeURIComponent("cert:" + r.sha256)) })
      : `<div class="empty">No TLS certificate has a note yet. Click 📝 on a certificate in the Certificates table above (or on an event's cert artifact) to add one.</div>`));
    // ---- Ports: every port in the snapshot (served inbound / used outbound) plus every port with a note; 📝 opens its notes
    const pd = await api("/api/kb/ports").catch(() => ({ ports: [] })), pnotes = Object.fromEntries(narrow(pd.ports || []).map((r) => [r.port, r]));
    const seen = {}, mk = (k) => (seen[k] ||= { port: k, served: new Set(), out: new Set(), conns: 0, ext: 0, service: "" });
    for (const [ip, dv] of entries(S.snap?.raw?.devices || {})) {
      for (const [k, v] of entries(dv.served_ports)) { const r = mk(k); r.served.add(ip); r.conns += +v.conns || 0; r.ext += +v.ext_conns || 0; r.service ||= v.service || ""; }
      for (const [k, v] of entries(dv.dports_out)) { const r = mk(k); r.out.add(ip); r.conns += +v.conns || 0; r.ext += +v.ext_conns || 0; r.service ||= v.service || ""; }
    }
    Object.keys(pnotes).forEach(mk);
    const prows = Object.values(seen).map((r) => ({ ...r, served: r.served.size, out: r.out.size, note: pnotes[r.port] || null, n: pnotes[r.port]?.n || 0 }))
      .filter((r) => !na || r.note);
    const FLN = { game: "game port", net_suspicious_ports: "suspicious outbound" };
    el.insertAdjacentHTML("beforeend", `<h2 id="ports-section" style="margin:18px 0 6px">Ports</h2>`);
    el.insertAdjacentHTML("beforeend", kpis([["Ports seen", prows.filter((r) => r.served || r.out).length], ["Ports with notes", Object.keys(pnotes).length],
      ["Served (inbound)", prows.filter((r) => r.served).length], ["Used to / from the internet", prows.filter((r) => r.ext).length]]));
    el.appendChild(card("Add a note about a port", `<form class="kb-form" id="portForm"><input class="kb-port mono" placeholder="25565, 4444/tcp or 5353/udp" aria-label="Port" size="16"> <select class="kb-cat" aria-label="Category">${CATS.map((x) => `<option${x === "other" ? " selected" : ""}>${x}</option>`).join("")}</select>
      ${canRev() ? SUGG_HTML : ""}<textarea class="kb-text" rows="2" maxlength="2000" placeholder="What runs on this port here, and whether it is normal…" aria-label="Note text"></textarea><button type="submit">Add note</button></form>`));
    const pf = el.querySelector("#portForm"), pv = () => { const v = pf.querySelector(".kb-port").value.trim().toLowerCase(); return v ? "port:" + v : ""; };
    if (canRev()) wireSuggest(pf, pv, pf.querySelector(".kb-text"));
    pf.addEventListener("submit", (e) => { e.preventDefault(); const t = pf.querySelector(".kb-text").value.trim(); if (!pv() || !t) return;
      apiPost("/api/kb/host", { action: "add", subject: pv(), category: pf.querySelector(".kb-cat").value, text: t }).then(redraw, (er) => alert(er.message)); });
    const pbtn = (r) => `<button type="button" class="extnote-btn${r.n ? " has" : ""}" data-extport="${esc(r.port)}" title="Notes on port ${esc(r.port)}"><i class="ic ic-note" aria-hidden="true"></i>${r.n ? " " + Number(r.n) : ""}</button>`;
    el.appendChild(card(`Ports (${prows.length})`, prows.length ? table(null, [
      { k: "port", t: "Port", fmt: (v, r) => `<b class="mono">${esc(v)}</b> ${pbtn(r)}`, sort: (r) => parseInt(r.port, 10) },
      { k: "service", t: "Service", fmt: (v) => esc(v || "") },
      { k: "served", t: "Serving devices", num: true }, { k: "out", t: "Devices using it", num: true },
      { k: "conns", t: "Conns", num: true, fmt: (v) => fn(v) }, { k: "ext", t: "Internet conns", num: true, fmt: (v) => fn(v) },
      { k: "n", t: "Notes", num: true },
      { k: "note", t: "Latest note", fmt: (v) => v ? `${(v.flags || []).map((f) => `<span class="badge sev-info">⚙️ ${esc(FLN[f] || f)}</span> `).join("")}<div class="kb-text-v small">${esc(String(v.notes[0]?.text || "").slice(0, 200))}</div>` : "", sort: (r) => r.n }],
      prows, { sort: "conns", filter: true }) : `<div class="empty">No ports in this snapshot and no port notes yet.</div>`));
  };

  /* ---------- event notes popover (📝) ---------- */
  let pop = null;
  const close = () => { pop?.remove(); pop = null; };
  function refreshBtns(eid) {
    const ns = S.corr?.unotes?.[eid] || [], n = ns.length, p = ns.some((x) => x.status === "pending");
    document.querySelectorAll(".unote-btn").forEach((b) => { if (b.dataset.unote === eid) { b.innerHTML = `<i class="ic ic-note" aria-hidden="true"></i>${n ? ` ${Number(n)}${p ? " ⏳" : ""}` : ""}`; b.classList.toggle("has", n > 0); } });
  }
  function render(btn) {
    const eid = btn.dataset.unote, me = S.corr?.events?.[eid], ns = S.corr?.unotes?.[eid] || [], U = isUserRole();
    const cur = ns.filter((n) => n.verdict && n.status !== "rejected").sort((a, b) => b.ts - a.ts)[0];
    pop.innerHTML = `<div class="rel-head"><b>Your notes</b> <span class="muted small">${esc(me ? me.label.slice(0, 90) : eid)}</span><button type="button" class="rel-x" aria-label="Close">✕</button></div>
      <div class="note-body">
        ${ns.map((n) => `<div class="kb-note kb-st-${esc(n.status || "approved")}"><div class="kb-meta">👤 <b>${esc(n.author)}</b> ${vBadge(n)}${stBadge(n)} <span class="muted small">${esc(when(n.ts))}${n.same_event ? "" : " · written on an earlier run of this event"}</span>${vExp(n)}
          ${reviewBtns(n)}<button type="button" class="kb-del" data-id="${esc(n.id)}" aria-label="Delete note" title="Delete">✕</button></div><div class="kb-text-v">${esc(n.verdict ? String(n.text).replace(/^ANALYST VERDICT: [^)]*\)\.?\s*/, "") : n.text)}</div>${vTi(n)}${n.scope?.length ? `<div class="small muted" title="The decision model weighs this verdict very heavily on any event that shows all of these artifacts">Applies to any event with all of:</div>` : ""}${artChips(n)}</div>`).join("") || `<div class="muted small">No notes on this event yet.</div>`}
        ${U ? "" : SUGG_HTML}
        <textarea class="kb-text" rows="3" maxlength="2000" placeholder="e.g. Expected: this is my nightly backup. / Escalate if seen again from this host."></textarea>
        <div class="kb-vrow">${VBTN.map(([v, ic, tip]) => `<button type="button" class="kb-verdict kb-v-${v}${cur?.verdict === v ? " on" : ""}" data-v="${v}" title="${esc(tip)}">${ic} ${v[0].toUpperCase() + v.slice(1)}</button>`).join(" ")}
          <button type="button" class="kb-save">Save note</button></div>
        <div class="kb-scope" hidden><div class="small"><b>Applies to</b> <span class="muted">— ticks combine with <b>AND</b>: an event must show <i>all</i> ticked artifacts to get your verdict. Tick the device too to keep it to this device; tick none for this event only.</span></div>
          <div class="kb-scope-list small muted">Loading artifacts…</div>
          <div class="kb-and small" role="status" aria-live="polite" style="margin-top:4px;white-space:normal"></div>
          <div class="small" style="margin-top:4px"><label>Verdict counts for <select class="kb-exp"><option value="0">until removed</option></select></label> <span class="kb-ti-note muted"></span></div></div>
        ${cur ? `<div class="small">Current verdict: ${vBadge(cur)} <span class="muted">by ${esc(String(cur.author).replace(/^user:/, ""))}, ${esc(when(cur.ts))}${cur.status === "pending" ? " (awaiting approval)" : ""}</span></div>` : ""}
        <div class="small muted">${U ? "Tell the network defenders what this event is (e.g. 'that was me installing an app'). Your note goes to them for review; the AI only reads it after a defender or admin approves it."
          : "The AI reads approved notes on this event (and on later repeats of it) in every review run, in event research and when deciding which events are related, and treats them as authoritative guidance. Notes written by User accounts need your approval first."}</div>
      </div>
      <div class="rs-box small" style="border-top:1px solid var(--line,#444);margin-top:8px;padding-top:6px"><span class="muted">Checking research status…</span></div>`;
    pop.querySelector(".rel-x").onclick = close;
    const rs = pop.querySelector(".rs-box");
    const rsShow = (r) => {
      if (r.state === "researched") rs.innerHTML = '<span class="muted">Already researched by the AI. Its findings are in the event\'s research note.</span>';
      else if (r.state === "running") rs.innerHTML = '<span class="muted">🔬 Research started. The AI is working on it now; the note appears in a few minutes.</span>';
      else if (r.state === "queued") rs.innerHTML = `<span class="muted">⏳ Queued for research${r.by ? ` (requested by ${esc(r.by)})` : ""}. ${r.note ? ` ${esc(r.note)}.` : ""} It starts as soon as the research model is free.</span>`;
      else { rs.innerHTML = (r.testing ? '<span class="badge sev-unknown" title="test mode: listed in the queue">testing</span> ' : "") + '<button type="button" class="rs-send">🔬 Send to research</button> <span class="muted">Not researched yet. Sends this event to the AI right now.</span>';
        rs.querySelector(".rs-send").onclick = () => apiPost("/api/research/request", { action: "send", eid }).then(rsShow, (er) => { rs.textContent = "error: " + er.message; }); }
    };
    apiPost("/api/research/request", { action: "status", eid }).then(rsShow, () => { rs.textContent = ""; });
    const save = (verdict) => {
      const t = pop.querySelector(".kb-text").value.trim(); if (!t && !verdict) return;
      const scoped = verdict === "expected" || verdict === "benign";
      const scope = scoped ? [...pop.querySelectorAll(".kb-scope-cb:checked")].map((x) => x.value) : [];
      const expires_days = scoped ? +(pop.querySelector(".kb-exp")?.value || 0) : 0;
      pop.querySelectorAll(".kb-verdict, .kb-save").forEach((b) => { b.disabled = true; });
      apiPost("/api/kb/event", { action: "add", eid, label: me?.label || "", text: t, verdict, scope, expires_days }).then((r) => { (S.corr.unotes ||= {})[eid] = r.notes || []; refreshBtns(eid); render(btn); }, (er) => { alert(er.message); render(btn); });
    };
    // Expected / Benign only pick the verdict: the person adds why and which artifacts it covers, then presses Save.
    // Suspicious is saved at once (it reopens the event).
    let pick = "", artsLoaded = false;
    const sv = pop.querySelector(".kb-save"), ta = pop.querySelector(".kb-text"), sc = pop.querySelector(".kb-scope");
    const loadArts = () => {
      if (artsLoaded) return; artsLoaded = true;
      apiPost("/api/kb/event", { action: "arts", eid }).then((r) => {
        const L = pop?.querySelector(".kb-scope-list"); if (!L) return;
        const a = r.arts || [];
        L.classList.remove("muted");
        const wl = r.wild || [];
        L.innerHTML = (a.length ? a.map((k) => scopeChip(k, "kb-scope-cb", false)).join("")
          : `<span class="muted">No artifacts found on this event: the verdict applies to this event only.</span>`)
          + (wl.length ? `<div class="kb-wild" style="white-space:normal;overflow-wrap:anywhere;max-width:100%"><b>Or a whole domain</b> <span class="muted">— *.name covers the name and every name under it (random-prefix variants).</span><div>${wl.map((k) => scopeChip(k, "kb-scope-cb", false)).join("")}</div></div>` : "");
        const X = pop.querySelector(".kb-exp"), days = r.expiry_days || [0, 7, 30, 90, 365], def = r.ti ? 30 : 0;
        if (X) X.replaceChildren(...days.map((d) => { const o = document.createElement("option"); o.value = String(d); o.textContent = d ? `${d} days` : "until removed"; o.selected = d === def; return o; }));  // over threat intel: 30 days, then looked at again
        const am = pop.querySelector(".kb-and"), upd = () => showScopeMsg(am, [...pop.querySelectorAll(".kb-scope-cb:checked")].map((x) => x.value), !!r.ti);
        L.addEventListener("change", upd); upd();
        const tn = pop.querySelector(".kb-ti-note");
        if (tn && r.ti) tn.textContent = `Threat intel on this event (${(r.ti.feeds || []).join(", ")}). To override it, tick the listed domain (or its whole domain). A new feed or a higher score re-opens it.`;
      }, () => { const L = pop?.querySelector(".kb-scope-list"); if (L) L.textContent = "Artifacts unavailable: the verdict applies to this event only."; });
    };
    const setPick = (v) => {
      pick = pick === v ? "" : v;
      pop.querySelectorAll(".kb-verdict").forEach((b) => b.classList.toggle("on", b.dataset.v === pick || (!pick && cur?.verdict === b.dataset.v)));
      sc.hidden = !pick;
      sv.textContent = pick ? `Save ${pick === "expected" ? "✅ Expected" : "🟢 Benign"}` : "Save note";
      ta.placeholder = pick ? `Why is this ${pick}? e.g. nightly backup job to the NAS, started by the backup service account.` : "e.g. Expected: this is my nightly backup. / Escalate if seen again from this host.";
      if (pick) { loadArts(); ta.focus(); }
    };
    sv.onclick = () => save(pick);
    if (!U) wireSuggest(pop, () => ({ eid }), pop.querySelector(".kb-text"), (v) => { if (v !== "suspicious" && pick !== v) setPick(v); });  // a benign / expected draft also picks that verdict (opens Applies to); Suspicious still needs its own click (it saves at once)
    pop.querySelectorAll(".kb-verdict").forEach((b) => b.onclick = () => (b.dataset.v === "suspicious" ? save("suspicious") : setPick(b.dataset.v)));
    pop.querySelectorAll(".kb-rev").forEach((b) => b.onclick = () => {
      apiPost("/api/kb/event", { action: b.dataset.act, id: +b.dataset.id, eid }).then((r) => { (S.corr.unotes ||= {})[eid] = r.notes || []; refreshBtns(eid); render(btn); }, (er) => alert(er.message));
    });
    pop.querySelectorAll(".kb-del").forEach((b) => b.onclick = () => {
      if (!confirm("Delete this note?")) return;
      apiPost("/api/kb/event", { action: "delete", id: +b.dataset.id, eid }).then((r) => { (S.corr.unotes ||= {})[eid] = r.notes || []; refreshBtns(eid); render(btn); }, (er) => alert(er.message));
    });
  }
  function open(btn) {
    close();
    pop = document.createElement("div"); pop.className = "rel-pop note-pop unote-pop"; pop.setAttribute("role", "dialog"); pop._for = btn;
    document.body.appendChild(pop); render(btn);
    const r = btn.getBoundingClientRect(), w = Math.min(480, innerWidth - 16);
    pop.style.width = w + "px";
    pop.style.left = Math.max(8, Math.min(innerWidth - w - 8, r.right - w)) + "px";
    const below = r.bottom + 6, h = pop.offsetHeight;
    pop.style.top = (below + h > innerHeight - 8 && r.top - h - 6 > 8 ? r.top - h - 6 : Math.min(below, innerHeight - Math.min(h, innerHeight - 16) - 8)) + "px";
    pop.querySelector(".kb-text")?.focus();
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".unote-btn");
    if (b) { e.stopPropagation(); e.preventDefault(); if (pop && pop._for === b) return close(); return open(b); }
    if (pop && !e.target.closest(".unote-pop")) close();
  }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
  addEventListener("hashchange", close);

  /* ---------- external IP / domain notes popover (📝 inline wherever linkifyIps shows one) ---------- */
  let epop = null;
  const eclose = () => { epop?.remove(); epop = null; };
  const extInfo = (btn) => (btn.dataset.extport ? { v: btn.dataset.extport, subj: "port:" + btn.dataset.extport, what: "port" }
    : btn.dataset.extart?.startsWith("cert:") ? { v: btn.dataset.extart.slice(5).toLowerCase(), subj: "art:" + btn.dataset.extart.toLowerCase(), what: "TLS certificate" }
    : btn.dataset.extart ? { v: btn.dataset.extart.replace(/^[^:]*:/, ""), subj: "art:" + btn.dataset.extart, what: btn.dataset.extart.split(":")[0] + " artifact" }
    : btn.dataset.extip ? { v: btn.dataset.extip, subj: "ip:" + btn.dataset.extip, what: "external IP" }
    : { v: btn.dataset.extdom, subj: "dom:" + btn.dataset.extdom, what: "domain" });
  // where a new note goes: this exact name / address, or a wider scope that covers it (a parent domain = all its subdomains,
  // a CIDR range = every address in it); the event reviewer and event research read wider-scope notes for every name / address under them
  const v4 = (ip) => { const p = String(ip).split("."); return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x)); };
  const scopes = (v, subj, what) => {
    if (what.startsWith("dns") || what === "domain") {
      const p = v.toLowerCase().replace(/^\*\./, "").split("."), parents = p.slice(1, -1).map((_, i) => p.slice(i + 1).join("."));
      return [{ s: subj, t: `${v} (this name)` }, ...parents.map((d) => ({ s: "dom:" + d, t: `*.${d} (all of ${d} and its subdomains)` }))];
    }
    if (what === "TLS certificate") {  // the certificate itself, or one of the names it was presented for / carries (domain + subdomain notes)
      const c = (S.snap?.raw?.tls?.certs || []).find((x) => x.sha256 === v), names = c ? [...new Set([...(c.sni || []), ...(c.san_dns || [])].map((d) => d.toLowerCase()))].slice(0, 12) : [];
      return [{ s: subj, t: `this certificate${c ? " (" + certCN(c.subject) + ")" : ""}` }, ...names.map((d) => d.startsWith("*.") ? { s: "dom:" + d.slice(2), t: `${d} (all of ${d.slice(2)} and its subdomains)` } : { s: "dom:" + d, t: `${d} (this name)` })];
    }
    if (v4(v)) { const o = v.split(".");
      return [{ s: subj, t: `${v} (this address)` }, { s: `net:${o.slice(0, 3).join(".")}.0/24`, t: `${o.slice(0, 3).join(".")}.0/24 (256 addresses)` },
        { s: `net:${o.slice(0, 2).join(".")}.0.0/16`, t: `${o.slice(0, 2).join(".")}.0.0/16 (65,536 addresses)` }, { s: "custom", t: "Other CIDR range…" }]; }
    return [{ s: subj, t: v }];
  };
  const covLink = (sub) => `#/netnotes/${encodeURIComponent(sub.startsWith("dom:") || sub.startsWith("art:dns:") ? "dom:" + sub.replace(/^(dom|art:dns):/, "") : sub.replace(/^(net|ip|art:ip):/, ""))}`;
  // ✨ Suggest: the event reviewer drafts a benign / expected / suspicious note from what Syn knows about the artifact
  // (POST /api/kb/suggest, notesuggest.py). The draft only fills the text box; the person edits it and presses Add note.
  const SUGG_HTML = `<div class="kb-sugg-row small" style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:4px 0">Draft with the event reviewer:
    <button type="button" class="kb-sugg" data-v="benign" title="Draft a Benign note (fills the text box only)">✨ Benign</button><button type="button" class="kb-sugg" data-v="expected" title="Draft an Expected note (fills the text box only)">✨ Expected</button><button type="button" class="kb-sugg" data-v="suspicious" title="Draft a Suspicious note (fills the text box only)">✨ Suspicious</button>
    <span class="kb-sugg-msg muted"></span></div>`;
  function wireSuggest(root, subjectOf, ta, onDraft) {
    const msg = root.querySelector(".kb-sugg-msg"), bs = [...root.querySelectorAll(".kb-sugg")];
    bs.forEach((b) => b.onclick = () => {
      const subject = subjectOf(); if (!subject) { msg.textContent = "Fill in what the note is about first."; return; }
      const body = typeof subject === "object" ? { ...subject, verdict: b.dataset.v } : { subject, verdict: b.dataset.v };
      if (ta.value.trim() && !confirm("Replace the text you typed with the AI draft?")) return;
      bs.forEach((x) => { x.disabled = true; }); msg.textContent = "The event reviewer is drafting…"; msg.style.color = "";
      apiPost("/api/kb/suggest", body).then((r) => {
        ta.value = r.text || ""; ta.focus(); onDraft?.(b.dataset.v, r);
        msg.textContent = r.fits === false ? `⚠️ ${r.caveat || "The evidence does not support this call."}` : `Draft from ${body.eid ? "this event" : `${r.events} event${r.events === 1 ? "" : "s"}`} and ${r.notes} note${r.notes === 1 ? "" : "s"} (${r.model}). Review it, then add the note.`;
        msg.style.color = r.fits === false ? "var(--sev-high, #e06a5f)" : "";
      }, (er) => { msg.textContent = er.message; msg.style.color = "var(--sev-high, #e06a5f)"; }).finally(() => bs.forEach((x) => { x.disabled = false; }));
    });
  }
  function erender(btn) {
    const { v, subj, what } = extInfo(btn), isDns = what.startsWith("dns") || what === "domain", isIp = !isDns && v4(v), sc = scopes(v, subj, what);
    const sk = btn.dataset.extport ? "port" : btn.dataset.extip ? "ip" : btn.dataset.extdom ? "dns" : String(btn.dataset.extart || "").split(":")[0];
    const page = what === "TLS certificate" ? ` <a class="small" href="#/netnotes/${encodeURIComponent("cert:" + v)}">page</a>` : "";
    epop.innerHTML = `<div class="rel-head"><b>Notes on ${esc(what)}</b> <span class="muted small mono">${esc(what === "TLS certificate" ? v.slice(0, 16) + "…" : v)}</span>${srch(sk, v)}${page}<button type="button" class="rel-x" aria-label="Close">✕</button></div>
      <div class="note-body"><div class="loading inline">Loading notes…</div></div>`;
    epop.querySelector(".rel-x").onclick = eclose;
    const noteHtml = (n, scope) => `<div class="kb-note${n.status === "rejected" ? " kb-st-rejected" : ""}"><div class="kb-meta">${by(n)} ${hnBadge(n)}${hnBtns(n)}${hnEditBtn(n)} <span class="muted small" title="${esc(n.ts ? "Created " + when(n.ts) : "")}">${esc(when(n.updated))}</span> ${expTxt(n)}
          ${scope ? `<a class="badge" href="${covLink(n.subject)}" title="Written on a wider scope; applies to ${esc(v)} too">${isDns ? "*." : ""}${esc(scope)}</a>` : ""}
          <button type="button" class="kb-del" data-id="${esc(n.id)}" aria-label="Delete note" title="Delete">✕</button></div><div class="kb-text-v">${esc(n.text)}</div>${artChips(n)}</div>`;
    Promise.all([api("/api/kb/host?s=" + encodeURIComponent(subj)),
      (isDns || isIp) ? api("/api/kb/covering?" + (isDns ? "dom=" : "ip=") + encodeURIComponent(v)).catch(() => ({ covering: [] })) : Promise.resolve({ covering: [] })]).then(([d, cv]) => {
      const ns = d.notes || [], cov = cv.covering || [];
      epop.querySelector(".note-body").innerHTML = `<div class="kb-fbar"></div><div class="kb-plist"></div>
        ${canRev() ? SUGG_HTML : ""}
        <textarea class="kb-text" rows="3" maxlength="2000" placeholder="e.g. Known CDN / expected contact. / Flag if seen talking to other hosts."></textarea>
        ${sc.length > 1 ? `<div class="kb-scope-row small" style="margin:4px 0"><label>Applies to <select class="kb-scope" aria-label="Note scope">${sc.map((o) => `<option value="${esc(o.s)}">${esc(o.t)}</option>`).join("")}</select></label>
          <input class="kb-cidr mono" placeholder="${isIp ? esc(v.split(".").slice(0, 2).join(".")) + ".0.0/12" : ""}" aria-label="CIDR range" size="18" style="display:none"></div>` : ""}
        <div><button type="button" class="kb-save">Add note</button></div>
        <div class="small muted">${isDns ? "A note on a parent domain (*.example.com) covers every subdomain under it; the event reviewer and event research read it for all of them."
          : isIp ? "A note on a CIDR range covers every address in it; the event reviewer and event research read it for each of them."
          : subj.startsWith("port:") ? "A note on a port applies to every device using it (e.g. a game server you run, or a port that is never normal here)."
          : subj.startsWith("art:") ? "The event reviewer reads these notes when it decides whether events are related and which artifacts matter." : `Treated the same as device notes: the AI reads these before judging traffic to/from this ${esc(what)}.`}</div>`;
      const pbar = epop.querySelector(".kb-fbar"); pbar._q = epop._q || "";
      mountNoteFilter(pbar, [...ns, ...cov.map((r) => r.note)], (m, shown) => { epop._q = pbar._q; const ok = new Set(m), cv2 = cov.filter((r) => ok.has(r.note));
        epop.querySelector(".kb-plist").innerHTML = `${ns.filter((n) => ok.has(n)).map((n) => noteHtml(n, "")).join("") || `<div class="muted small">${ns.length ? "No note on it matches this filter." : `No notes on this ${esc(what)} yet.`}</div>`}
        ${cv2.length ? `<div class="small muted" style="margin:8px 0 2px">Also applies: notes on ${isDns ? "parent domains" : "address ranges"} that cover ${esc(v)}</div>${cv2.map((r) => noteHtml(r.note, r.scope)).join("")}` : ""}`;
        epop.querySelectorAll(".kb-plist .kb-del").forEach((x) => x.onclick = () => {
          if (!confirm("Delete this note?")) return;
          apiPost("/api/kb/host", { action: "delete", id: +x.dataset.id }).then(() => erender(btn), (er) => alert(er.message));
        }); });
      const sel = epop.querySelector(".kb-scope"), ci = epop.querySelector(".kb-cidr");
      if (canRev()) wireSuggest(epop, () => { const s = sel ? sel.value : subj; return s === "custom" ? subj : s; }, epop.querySelector(".kb-text"));
      if (sel) sel.onchange = () => { ci.style.display = sel.value === "custom" ? "" : "none"; if (sel.value === "custom") ci.focus(); };
      epop.querySelector(".kb-save").onclick = () => {
        const t = epop.querySelector(".kb-text").value.trim(); if (!t) return;
        let to = sel ? sel.value : subj;
        if (to === "custom") { const c = ci.value.trim(); if (!/^[\d.]+\/\d{1,2}$/.test(c)) return alert("Enter a CIDR range such as 203.0.113.0/24"); to = "net:" + c; }
        apiPost("/api/kb/host", { action: "add", subject: to, category: "watch", text: t }).then(() => erender(btn), (er) => alert(er.message));
      };
    }).catch((er) => { epop.querySelector(".note-body").innerHTML = `<div class="empty">Notes unavailable: ${esc(er.message)}</div>`; });
  }
  function eopen(btn) {
    eclose();
    epop = document.createElement("div"); epop.className = "rel-pop note-pop unote-pop"; epop.setAttribute("role", "dialog"); epop._for = btn;
    document.body.appendChild(epop); erender(btn);
    const r = btn.getBoundingClientRect(), w = Math.min(420, innerWidth - 16);
    epop.style.width = w + "px";
    epop.style.left = Math.max(8, Math.min(innerWidth - w - 8, r.right - w)) + "px";
    const below = r.bottom + 6, h = epop.offsetHeight;
    epop.style.top = (below + h > innerHeight - 8 && r.top - h - 6 > 8 ? r.top - h - 6 : Math.min(below, innerHeight - Math.min(h, innerHeight - 16) - 8)) + "px";
  }
  document.addEventListener("click", (e) => {
    const b = e.target.closest(".extnote-btn");
    if (b) { e.stopPropagation(); e.preventDefault(); if (epop && epop._for === b) return eclose(); return eopen(b); }
    if (epop && !e.target.closest(".unote-pop")) eclose();
  }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") eclose(); });
  addEventListener("hashchange", eclose);
})();
