/* Syn dashboard SPA — vanilla JS + Chart.js */
"use strict";

// Endpoint (Elastic agent) hostname -> IP hints, from the server's site config (/api/site; never hard-coded here).
const HOST_IP_HINTS = {};
const SITE = { site_name: "", internal_prefixes: [], display_names: {} };
const isInternal = (ip) => SITE.internal_prefixes.some((p) => String(ip).startsWith(p));

const S = { snaps: [], snap: null, hist: [], reg: {}, charts: [], idx: null, acks: {}, showAcked: {}, me: { role: "user" } };
// roles (docs/ACCESS_CONTROL.md): the server enforces them; the UI only hides what a role can't use
const isAdmin = () => S.me.role === "admin", isUserRole = () => S.me.role === "user";
const USER_VIEWS = new Set(["alerts", "my", "account"]);
const $ = (s, r = document) => r.querySelector(s);
const PALETTE = ["#d9b65d", "#6cc287", "#e1a948", "#e06a5f", "#bc8cff", "#39c5cf", "#ff9bce", "#e3b341",
  "#7ee787", "#a5d6ff", "#ffa657", "#d2a8ff", "#56d4dd", "#ec7d72", "#a3a3a6"];

/* ---------- formatting ---------- */
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function fb(n) {
  n = +n || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (Math.abs(n) >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0) : n.toFixed(0)) + " " + u[i];
}
const fn = (n) => (n == null || n === "" ? "" : (+n).toLocaleString());
// one shared formatter: toLocaleString(locale, options) builds a new one on every call (~30 us; 8,000 chart labels = 0.3 s)
const _FT = new Intl.DateTimeFormat([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
const ft = (t) => { if (!t) return ""; const d = new Date(t); return isNaN(d) ? esc(t) : _FT.format(d); };
const sevCls = (s) => "sev-" + String(s ?? "unknown").toLowerCase().replace(/[^a-z]/g, "");
const badge = (s) => `<span class="badge ${sevCls(s)}">${esc(s ?? "—")}</span>`;
const sevRank = (s) => ({ critical: 0, very_high: 0, investigate: 0, high: 1, review: 2, medium: 2, low: 3, info: 4, fyi: 4 }[String(s).toLowerCase()] ?? 5);
const entries = (o) => Object.entries(o || {});
const sortDesc = (o) => entries(o).sort((a, b) => (typeof b[1] === "object" ? (b[1].bytes ?? b[1].conns ?? 0) - (a[1].bytes ?? a[1].conns ?? 0) : b[1] - a[1]));

/* ---------- networking ---------- */
function toLogin() { sessionStorage.setItem("netmon_next", location.hash || ""); location.href = "/login"; }
async function api(p) { const r = await fetch(p, { cache: "no-store" }); if (r.status === 401) { toLogin(); throw new Error("login required"); } if (!r.ok) throw new Error(p + " → " + r.status); return r.json(); }
async function apiPost(p, body) {
  const r = await fetch(p, { method: "POST", headers: { "Content-Type": "application/json", "X-Netmon": "1" }, body: JSON.stringify(body) });
  if (r.status === 401 && p !== "/api/users") { toLogin(); throw new Error("login required"); }
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j;
}

/* ---------- zones / policy ---------- */
function ip2n(ip) { const p = String(ip).split(".").map(Number); return p.length === 4 && p.every((x) => x >= 0 && x < 256) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null; }
function zoneOf(ip) {
  const n = ip2n(ip); if (n == null) return "";
  for (const [z, cidr] of entries(S.reg.policy?.zones)) {
    const [base, bits] = cidr.split("/"); const b = ip2n(base); const m = bits == 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    if (b != null && ((n & m) >>> 0) === ((b & m) >>> 0)) return z;
  }
  const p = String(ip).split(".").map(Number);
  if (p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] < 32) || (p[0] === 192 && p[1] === 168)) return "private";
  return "internet";
}

/* ---------- index the snapshot for drill-downs ---------- */
function buildIndex() {
  const b = S.snap, raw = b.raw || {}, an = b.analysis || {}, tr = b.triage || {};
  const devs = raw.devices || {};
  const seen = S.reg.devices_seen || {};
  const seenByIp = {};
  for (const [k, v] of entries(seen)) for (const ip of v.ips || []) seenByIp[ip] = { key: k, ...v };
  const nameOf = (ip) => devs[ip]?.name || raw.inventory_ips?.[ip] || seenByIp[ip]?.name || HOST_NAME_BY_IP()[ip] || (devs[ip] && /\.1$/.test(ip) ? `gateway (${zoneOf(ip)})` : "");
  // endpoint host <-> ip
  const fleet = raw.hosts?.fleet || [];
  const hostNames = new Set([...fleet.map((f) => f.host), ...Object.keys(raw.hosts?.telemetry || {}), ...Object.keys(raw.hosts?.syslog || {}), ...Object.keys(raw.hosts?.network?.hosts || {})]);
  const hostIp = {}, ipHosts = {};
  for (const h of hostNames) {
    let ip = HOST_IP_HINTS[h.toLowerCase()];
    if (!ip) {
      const short = h.toLowerCase().split(".")[0];
      for (const [dip, d] of entries(devs)) {
        const nm = String(d.name || "").toLowerCase().split(/[ .]/)[0], hn = String(d.hostname || "").toLowerCase().split(".")[0];
        if (short && short.length > 3 && (nm === short || hn === short)) { ip = dip; break; }
      }
    }
    if (ip) { hostIp[h] = ip; (ipHosts[ip] = ipHosts[ip] || []).push(h); }
  }
  // per-device rows
  const findings = baseFind(an);
  const rows = entries(devs).map(([ip, d]) => {
    const f = findings.filter((x) => x.device === ip);
    const worst = f.length ? f.map((x) => x.severity).sort((a, c) => sevRank(a) - sevRank(c))[0] : "";
    return {
      ip, name: d.name || seenByIp[ip]?.name || HOST_NAME_BY_IP()[ip] || (/\.1$/.test(ip) ? `gateway (${zoneOf(ip)})` : ""), mac: d.mac || seenByIp[ip]?.mac || "", oui: d.oui || "", hostname: d.hostname || "",
      known: !!d.known, zone: zoneOf(ip), cls: deviceClass(ip, d.mac), total: d.total_bytes || 0, sent: d.total_sent || 0, recv: d.total_recv || 0,
      conns: (d.orig_conns || 0) + (d.resp_conns || 0), ext_peers: d.ext_peers || 0, ext_out: d.ext_out_bytes || 0, peers: d.peers || 0,
      rejected: d.rejected_conns || 0, dnsq: d.dns?.queries || 0, nx: d.dns?.nxdomain || 0, findings: f.length, worst,
      note: tr.device_notes?.[ip] || "", hosts: ipHosts[ip] || [], first: seenByIp[ip]?.first_seen || d.zeek_first_seen || "",
    };
  });
  S.idx = { rows, byIp: Object.fromEntries(rows.map((r) => [r.ip, r])), nameOf, hostIp, ipHosts, seenByIp };
}
let _hnbi = null;
function HOST_NAME_BY_IP() { if (!_hnbi) { _hnbi = {}; for (const [h, ip] of entries(HOST_IP_HINTS)) if (!_hnbi[ip]) _hnbi[ip] = h; } return _hnbi; }
function deviceClass(ip, mac) { const dc = S.reg.policy?.device_classes || {}; return dc[mac] || dc[ip] || dc[String(mac || "").toLowerCase()] || ""; }

/* ---------- link helpers ---------- */
function ipLink(ip, withName = true) {
  if (!ip) return "";
  const z = zoneOf(ip), internal = z && z !== "internet";
  const nm = withName ? S.idx?.nameOf(ip) : "";
  const label = nm ? `${esc(nm)} <span class="muted small">${esc(ip)}</span>` : esc(ip);
  return internal && S.snap?.raw?.devices?.[ip] ? `<a href="#/device/${encodeURIComponent(ip)}">${label}</a>` : label;
}
// host (endpoint) a host finding belongs to: its key is "<kind>|<host>|..." (Elastic Agent / osquery / syslog host name)
const hfHost = (key) => String(key || "").replace(/^hf\|/, "").split("|")[1] || "";
// "To" of a host finding, like the IDS From/To: the remote end of an outbound connection or lookup, or this host (and port)
// for inbound connections / logins / new listeners, with where it came from. Read from the finding's key, "" when the kind
// has no network side (accounts, files, processes, syslog, agent health).
function hfTo(key, text) {
  const p = String(key || "").replace(/^hf\|/, "").split("|"), [kind, host] = p, port = (x) => (String(x || "").match(/:(\d+)$/) || [])[1];
  const self = (pt) => `${hostLink(host)}${pt ? `<span class="mono">:${esc(pt)}</span>` : ""}`, from = (ip) => (ip ? ` <span class="muted small">from ${linkifyIps(ip)}</span>` : "");
  switch (kind) {
    case "hnet-proc": case "hnet-dns-long": return linkifyIps(p.slice(3).join("|"));
    case "net-new": return linkifyIps((p[3] || "").split(",").join(", "));
    case "hnet-interp": { const m = String(text || "").match(/destination\(s\):\s*(.*?)(?:\s+-\s|$)/); return m ? linkifyIps(m[1]) : ""; }
    case "hnet-in": return self(port(p[2])) + from(p[3]);
    case "hnet-newlisten": { const m = String(text || "").match(/\(from ([^)]+)\)/); return self(port(p[2])) + from(m && m[1]); }
    case "authfail": return self() + from(p[2]);
    case "login-new": return `${self()} <span class="muted small">as ${esc(p[2] || "?")} via ${esc(p[4] || "?")}</span>` + from(p[3]);
    default: return "";
  }
}
// a grouped Open-events row (x.members: the event ids of its variants, e.g. one process to several remotes) lists the
// remote side of every variant; a single finding shows its own
const hfRemote = (key) => { const p = String(key || "").replace(/^hf\|/, "").split("|");
  return { "hnet-in": p[3], "hnet-proc": p.slice(3).join("|"), "hnet-dns-long": p.slice(3).join("|"), "net-new": p[3], authfail: p[2], "login-new": p[3] }[p[0]] || ""; };
function hfToRow(key, text, members) {
  const rem = [...new Set((members || []).flatMap((m) => hfRemote(m).split(",")).filter(Boolean))];
  if (rem.length < 2) return hfTo(key, text);
  const p = String(key || "").replace(/^hf\|/, "").split("|");
  const list = linkifyIps(rem.slice(0, 4).join(", ")) + (rem.length > 4 ? ` <span class="muted small">+${rem.length - 4} more</span>` : "");
  return ["hnet-in", "authfail", "login-new"].includes(p[0]) ? `${hostLink(p[1])}<span class="mono">${(String(p[2] || "").match(/:\d+$/) || [""])[0]}</span> <span class="muted small">from</span> ${list}` : list;
}
const hfToCol = (keyOf, textOf) => ({ k: "hf_to", t: "To", fmt: (v, x) => hfToRow(keyOf(x), textOf(x), x.members) || "—",
  sort: (x) => new DOMParser().parseFromString(hfToRow(keyOf(x), textOf(x), x.members), "text/html").body.textContent || "~" });
const hfHostCol = (keyOf) => ({ k: "hf_host", t: "Host", fmt: (v, x) => { const h = hfHost(keyOf(x)); return h ? hostLink(h) : "—"; }, sort: (x) => hfHost(keyOf(x)).toLowerCase() || "~" });
const hostLink = (h) => `<a href="#/endpoint/${encodeURIComponent(h)}">${esc(h)}</a>`;
const DOM_RE = /\b((?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|us|co|me|app|dev|cloud|online|site))\b/gi;
const isInternalDom = (d) => /\.(lan|local|hades)$/i.test(d);
const extNoteBtn = (kind, v) => `<button type="button" class="extnote-btn" data-ext${kind}="${esc(v)}" title="Your notes on ${kind === "ip" ? "external IP" : "domain"} ${esc(v)}"><i class="ic ic-note" aria-hidden="true"></i></button>`;
const domFmt = (d) => `${esc(d)}${!isUserRole() && !isInternalDom(String(d)) ? " " + extNoteBtn("dom", String(d).toLowerCase()) : ""}`;
function linkifyIps(text) {
  const seenIp = new Set(), seenDom = new Set(), U = isUserRole();
  let html = esc(text).replace(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g, (m) => {
    if (isInternal(m)) return S.snap?.raw?.devices?.[m] ? `<a href="#/device/${m}">${m}</a>` : m;
    if (U || seenIp.has(m)) return m;
    seenIp.add(m);
    return `${m} ${extNoteBtn("ip", m)}`;
  });
  if (!U) html = html.replace(DOM_RE, (m) => {
    const d = m.toLowerCase();
    if (isInternalDom(d) || seenDom.has(d)) return m;
    seenDom.add(d);
    return `${m} ${extNoteBtn("dom", d)}`;
  });
  return html;
}

/* ---------- chart drill-down: charts link to lists filtered via hash query params ---------- */
const hq = () => new URLSearchParams(location.hash.split("?")[1] || "");
const eqi = (a, b) => String(a ?? "").toLowerCase() === String(b ?? "").toLowerCase();
function hashWith(view, params) { const p = new URLSearchParams(); entries(params).forEach(([k, v]) => v != null && v !== "" && p.set(k, v)); const s = p.toString(); return "#/" + view + (s ? "?" + s : ""); }
function hashWithout(keys) { const p = hq(); [].concat(keys).forEach((k) => p.delete(k)); const s = p.toString(); return location.hash.split("?")[0] + (s ? "?" + s : ""); }
function drill(view, params) { location.hash = hashWith(view, params); }
// same view, merge params into the current query (keeps e.g. ?host=)
function drillHere(params) { const p = hq(); entries(params).forEach(([k, v]) => p.set(k, v)); location.hash = location.hash.split("?")[0] + "?" + p.toString(); }
const clickable = (fn) => ({ onClick: (e, els) => els.length && fn(els[0].index, els[0].datasetIndex), onHover: (e, els) => (e.native.target.style.cursor = els.length ? "pointer" : "default") });

/* ---------- "Pending review": the event's correlated group has not settled yet (corr_llm.event_pass) ---------- */
// c = a classes[] entry; c.pending = {settles (epoch), links (a link is still undecided), rereview (it has an older label), n (group size)}
const pendSettles = (p) => (p?.settles ? new Date(p.settles * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "");
function pendTitle(p) {
  if (p?.queued) return "Pending review: this event opened after the event reviewer's last pass; it is queued and its correlated group is labelled once it settles.";
  const at = pendSettles(p);
  return `Pending review: the event reviewer labels this event's correlated group${p?.n > 1 ? ` (${p.n} events)` : ""} once, when its newest event is one event window old`
    + ` (More > Settings > Site > event_window_minutes, plus 5 min for late log arrivals) and no link is still undecided.`
    + (p?.links ? " Some of its links are still being decided, so it may settle later than shown." : "")
    + (at ? ` Settles at ${at}.` : "") + (p?.rereview ? " It has an earlier label (shown) and gained new events since." : "");
}
// c.label "unreviewed" + c.unreviewed = the reason the event reviewer will never label this event as things stand
const unrevBadge = (c) => (c?.label === "unreviewed" ? `<span class="unrev-flair small muted" title="${esc(c.reason || "")}">⊘ Not reviewed: ${esc(c.unreviewed || "no reason recorded")}</span>` : "");
// any AI verdict badge (label, Pending review, Not reviewed): tap opens the verdict pop-up (related.js openVerdict, GET /api/verdict)
function vdTap(eid, html, t, k) {
  if (!html || (!eid && !(t && k)) || S.me?.role === "user") return html || "";
  return `<span class="vd-tap" role="button" tabindex="0" data-vd="${esc(eid || "")}"${t && k ? ` data-vdt="${esc(t)}" data-vdk="${esc(k)}"` : ""}>${html}</span>`;
}
// golden recycle logo next to a verdict that was recycled (reused) from an earlier AI pipeline run of the same event on the
// same host; ru = class.reuse {src, src_label, run, next}
function recycleTitle(ru) {
  const d = (s) => s ? new Date(s * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "?";
  return `Verdict recycled: this repeat of${ru.src_label ? ` "${String(ru.src_label).slice(0, 120)}"` : " the event"} on the same host took the verdict of the AI pipeline run at ${d(ru.run)} instead of running again. It runs again after ${d(ru.next)}.`;
}
function recycleBadge(ru) { return ru ? `<span class="recyc" role="img" aria-label="verdict recycled" title="${esc(recycleTitle(ru))}"></span>` : ""; }
function recycleEl(ru) { const e = document.createElement("span"); e.className = "recyc"; e.setAttribute("role", "img"); e.setAttribute("aria-label", "verdict recycled"); e.title = recycleTitle(ru); return e; }
function pendBadge(c, short) {
  const p = c?.pending; if (!p) return "";
  const at = pendSettles(p);
  if (p.queued) return `<span class="pend-flair" title="${esc(pendTitle(p))}">⏳ Pending review</span>${short ? "" : ` <span class="small muted" title="${esc(pendTitle(p))}">queued</span>`}`;
  return `<span class="pend-flair" title="${esc(pendTitle(p))}">⏳ Pending review</span>${!short && at ? ` <span class="small muted" title="${esc(pendTitle(p))}">settles at ${esc(at)}${p.links ? " (links deciding)" : ""}</span>` : ""}`;
}

/* ---------- AI provenance flare: every piece of LLM-written text says which model wrote it ---------- */
// g = {model, via, at}. Unknown provenance still gets a flare ("AI") so LLM text is never mistaken for raw data.
function aiFlare(g, fallbackVia = "") {
  if (!g) return "";
  const m = String(g.model || "").trim(), via = g.via || fallbackVia, at = g.at ? " · " + ft(g.at) : "";
  const short = !m || m === "unknown" ? "AI" : m.replace(/^.*\//, "").replace(/-(qat|gguf|instruct)$/i, "");
  return `<span class="ai-flare" title="${esc(`AI-generated${m && m !== "unknown" ? " by " + m : " (model not recorded)"}${via ? " · " + via : ""}${at}. Verify before acting.`)}">✨ ${esc(short)}</span>`;
}
const trFlare = () => (S.snap?.triage ? aiFlare(S.snap.triage.generated_by || {}, "AI triage") : "");

/* ---------- correlation (related.js fills the cells once /api/correlate is loaded) ---------- */
const relCol = (idFn) => ({ k: "_rel", t: "Related", sort: (x) => (S.corr?.related?.[idFn(x)] || []).length,
  fmt: (v, x) => { const i = idFn(x); return i ? `<button type="button" class="rel-btn" data-rel="${esc(i)}" title="Related events">${S.corr ? (S.corr.related?.[i] || []).length || "–" : "…"}</button>` : ""; } });
const evLabel = (id) => { const e = S.corr?.events?.[id]; const l = e ? e.label : String(id).split("|").slice(1).join(" "); return l.length > 70 ? l.slice(0, 68) + "…" : l; };

/* ---------- table component ---------- */
// cols: [{k, t, num, fmt(v,row)->html, sort(row)->val, cls}]
// opts.urlFilter: {param: [label, (row, value) => bool]} — hash query params filter the rows (chart drill-down) and show removable chips
// opts.loadMore: async () => [rows] | null — infinite scroll: the rows given are the first page; when the end of the list
// scrolls into view the next page is fetched and appended (null / [] = no more). opts.total() = rows on the server, for the count.
// opts.evId(row) -> correlation event id ("f|...", "ids|...", "adm|...", "iss|...", "alert|...", "hf|...", "ti|...").
// Adds a "Related" column (filled by related.js) and the ?ev=<id> drill-down filter for rows of that type.
function table(id, cols, rows, opts = {}) {
  // A table rebuilt by a re-render (check-off, refresh) keeps its sort, filter text and "show all": same view + same
  // columns + same position on the page = same table. Without this the list snaps back to the default top-N order.
  const tsq = S._tseq && S._tseq.gen === S._gen ? S._tseq : (S._tseq = { gen: S._gen, n: {} });
  const tbase = [$("#main")?.dataset.view, id || "", cols.map((c) => c.k).join(",")].join("|"), tkey = tbase + "|" + (tsq.n[tbase] = (tsq.n[tbase] || 0) + 1);
  S._tstate = S._tstate || new Map();
  const st = S._tstate.get(tkey) || { key: opts.sort ?? null, dir: opts.dir ?? -1, q: "" };
  S._tstate.set(tkey, st);
  const wrap = document.createElement("div");
  if (opts.evId) {
    cols = [...cols, relCol(opts.evId)];
    const evv = hq().get("ev") || "", pre = (opts.evId(rows[0] || {}) || "").split("|")[0];
    if (evv && rows.length && evv.split("|")[0] === pre && !(evv.startsWith("ti|") && evv.split("|")[1] !== (opts.evId(rows[0]) || "").split("|")[1]))
      opts = { ...opts, urlFilter: { ...(opts.urlFilter || {}), ev: ["Event", (x, v) => opts.evId(x) === v] } };
  }
  const P = hq(), act = entries(opts.urlFilter || {}).filter(([p]) => P.has(p)); let chipHtml = "";
  if (act.length) {
    const before = rows;
    rows = rows.filter((x) => act.every(([p, [, f]]) => f(x, P.get(p))));
    if (!rows.length && act.length === 1 && act[0][0] === "ev") {  // the event lives in another list on this page
      wrap.innerHTML = `<div class="muted small">The selected event is in another list on this page. <a href="${esc(hashWithout("ev"))}">Show this list</a></div>`;
      return wrap;
    }
    void before;
    chipHtml = `<div class="fchips">Filtered: ${act.map(([p, [l]]) => `<span class="chip">${esc(l)}: <b${p === "ev" ? ` data-ev="${esc(P.get(p))}"` : ""}>${esc(p === "ev" ? evLabel(P.get(p)) : P.get(p))}</b> <a href="${esc(hashWithout(p))}" title="Remove filter">✕</a></span>`).join(" ")}${act.length > 1 ? ` <a href="${esc(hashWithout(act.map(([p]) => p)))}" class="small">clear all</a>` : ""}</div>`;
    if (!S._noScroll && !S._scrolled) { S._scrolled = true; setTimeout(() => (wrap.closest(".card") || wrap).scrollIntoView({ block: "start" }), 0); }
  }
  // mobile list layout (see listMode below): which column is the row title, which are badges / action buttons
  const lc = {}, TITLE = ["name", "label", "title", "text", "detail", "signature", "sig", "a_label", "device", "host", "hostname", "domain", "ip", "src", "key", "k"],
    BADGE = ["severity", "priority", "status", "level", "related", "verdict", "result", "state", "sev"];
  const labelled = cols.filter((c) => c.t && !c.k.startsWith("_"));
  const tcol = opts.titleKey ? cols.find((c) => c.k === opts.titleKey) : (TITLE.map((k) => labelled.find((c) => c.k === k && !c.num)).find(Boolean) || labelled.find((c) => !c.num && !BADGE.includes(c.k)));
  cols.forEach((c) => { lc[c.k] = c === tcol ? "lc-title" : !c.t || c.k === "_rel" || c.k === "_ack" ? "lc-act" : BADGE.includes(c.k) ? "lc-badge" : ""; });
  // search text per row: raw values (object keys for maps such as sources/destinations) plus the visible text of formatted cells
  const hayC = new Map(), txt = document.createElement("template");
  const corrOk = () => S.corr && S.corr._snap === S.snap?.id;
  // AI verdict / classification (expected, benign, suspicious…) are drawn as buttons by related.js, so add them to the searchable text
  const aiTxt = (x) => { if (!opts.evId || !corrOk()) return ""; let id = ""; try { id = opts.evId(x) || ""; } catch (e) { /* ignore */ } return id ? ` \n${S.corr.notes?.[id]?.verdict || ""} ${S.corr.classes?.[id]?.label || ""} ${window.netmonPendingReview?.(id) ? "pending review" : ""}` : ""; };
  const hay = (x) => { let h = hayC.get(x); if (h != null) return h;
    h = cols.filter((c) => c.k !== "_rel" && c.k !== "_ack").map((c) => { const v = c.sort ? c.sort(x) : x[c.k]; let o = v != null && typeof v === "object" ? Object.keys(v).join(" ") : String(v ?? "");
      if (c.fmt) { try { txt.innerHTML = String(c.fmt(x[c.k], x) ?? ""); o += " " + txt.content.textContent; } catch (e) { /* ignore */ } } return o; }).join(" \n").toLowerCase();
    h += aiTxt(x).toLowerCase(); if (!opts.evId || corrOk()) hayC.set(x, h); return h; };
  const render = () => {
    let r = rows;
    if (st.q) { const qs = st.q.toLowerCase().split(/\s+/).filter(Boolean); r = r.filter((x) => { const h = hay(x); return qs.every((q) => h.includes(q)); }); }
    if (st.key != null) {
      const c = cols.find((c) => c.k === st.key); const g = c?.sort || ((x) => x[st.key]);
      r = [...r].sort((a, b) => { const A = g(a), B = g(b); return (typeof A === "number" && typeof B === "number" ? A - B : String(A ?? "").localeCompare(String(B ?? ""))) * st.dir; });
    }
    const lim = opts.limit && !st.q ? r.slice(0, st.showAll ? undefined : opts.limit) : r;
    const max = {}; cols.filter((c) => c.bar).forEach((c) => (max[c.k] = Math.max(1, ...r.map((x) => +x[c.k] || 0))));
    wrap.querySelector("tbody").innerHTML = lim.length ? lim.map((x) => `<tr class="${opts.onclick ? "click" : ""} ${opts.rowClass ? opts.rowClass(x) : ""}" data-i="${rows.indexOf(x)}">` + cols.map((c) => {
      const v = x[c.k]; let h = c.fmt ? c.fmt(v, x) : esc(v);
      if (c.bar) h = `<div style="display:flex;gap:8px;align-items:center;justify-content:flex-end"><span>${h}</span><div class="bar" style="width:70px"><span style="width:${(100 * (+v || 0)) / max[c.k]}%"></span></div></div>`;
      return `<td class="${c.num ? "num" : ""} ${c.cls || ""} ${lc[c.k] || ""}"${c.t ? ` data-l="${esc(c.t)}"` : ""}>${h}</td>`;
    }).join("") + "</tr>").join("") : `<tr><td colspan="${cols.length}" class="empty">No data</td></tr>`;
    const more = wrap.querySelector(".more");
    if (more) more.innerHTML = opts.limit && r.length > opts.limit && !st.q ? `<button>${st.showAll ? "Show top " + opts.limit : "Show all " + r.length}</button>` : `<span class="muted small">${r.length} rows</span>`;
    wrap.querySelectorAll("th").forEach((th) => { th.classList.remove("sorted-asc", "sorted-desc"); if (th.dataset.k === String(st.key)) th.classList.add(st.dir > 0 ? "sorted-asc" : "sorted-desc"); });
    st.vis = r; ackAllBtn(); if (opts.loadMore) pageState();
  };
  // infinite scroll (opts.loadMore): a sentinel under the table fetches the next page when it comes near the screen
  let paging = false, pageEnd = false, sentinel = null;
  function pageState() {
    const more = wrap.querySelector(".more"), tot = opts.total ? opts.total() : null;
    if (more) more.textContent = tot != null && tot > rows.length ? `${fn(rows.length)} of ${fn(tot)} loaded · scroll for more` : `${fn(st.vis ? st.vis.length : rows.length)} rows`;
    if (sentinel) { sentinel.hidden = pageEnd; sentinel.classList.toggle("busy", paging); sentinel.querySelector("span").textContent = paging ? "Loading more…" : "Load more"; }
  }
  async function nextPage() {
    if (paging || pageEnd) return;
    paging = true; pageState();
    try {
      let add = await opts.loadMore();
      if (!add || !add.length) pageEnd = true;
      else { if (act.length) add = add.filter((x) => act.every(([p, [, f]]) => f(x, P.get(p)))); rows.push(...add); }
      if (opts.total && rows.length >= opts.total()) pageEnd = true;
    } catch (e) { console.error("loadMore", e); if (sentinel) sentinel.title = String(e.message || e); }
    paging = false; render();
    if (!pageEnd && sentinel && sentinel.isConnected) { const b = sentinel.getBoundingClientRect(); if (b.top < innerHeight + 300 && b.bottom > -300) nextPage(); }  // still in view: keep filling
  }
  // "Check all": when the list has check-off boxes, one button checks off every unchecked row currently matching the filter
  const ackC = cols.find((c) => c.k === "_ack" && c.fmt);
  const unchecked = () => { if (!ackC) return []; const tp = document.createElement("template");
    return (st.vis || []).map((x) => { tp.innerHTML = String(ackC.fmt(x[ackC.k], x) ?? ""); const i = tp.content.querySelector("input.ack-cb"); return i && !i.checked ? { t: i.dataset.t, k: i.dataset.k, l: i.dataset.l, more: i.dataset.more } : null; }).filter(Boolean); };
  function ackAllBtn() {
    if (!ackC) return; let b = wrap.querySelector(".ack-all");
    if (!b) { b = document.createElement("button"); b.type = "button"; b.className = "ack-all small"; b.style.marginLeft = "8px";
      b.onclick = async () => { const it = unchecked(); if (!it.length) return;
        if (!confirm(`Check off ${it.length} item${it.length > 1 ? "s" : ""}${st.q || act.length ? " matching the current filter" : ""}?`)) return;
        b.disabled = true; let seg = false;
        try { const items = []; for (const a of it) { items.push({ type: a.t, key: a.k, label: a.l }); for (const m of JSON.parse(a.more || "[]")) items.push({ type: m.type, key: m.key, label: a.l }); if (a.t === "seg") seg = true; }
          S.acks = await apiPost("/api/acks", { items, checked: true }); } catch (err) { alert(err); }
        if (seg) { S.lateral = null; S.corr = null; try { S.risk = await api("/api/risk?id=" + encodeURIComponent(S.snap.id)); } catch (_) {} }
        rerender(); };
      (wrap.querySelector(".tbltools") || wrap).appendChild(b); }
    const n = unchecked().length; b.hidden = !n; b.textContent = `✓ Check all ${n}${st.q || act.length ? " filtered" : ""}`;
  }
  wrap.innerHTML = chipHtml + (opts.search !== false && (opts.filter || rows.length > 8) ? `<div class="tfrow" style="margin-bottom:8px"><input placeholder="Filter…" type="search" aria-label="Filter list" style="width:100%;box-sizing:border-box"></div><div class="tbltools"><span class="more"></span></div>` : `<div class="tbltools" style="margin:0"><span class="more"></span></div>`) +
    `<div class="tblwrap ${opts.short ? "short" : ""}"><table><thead><tr>${cols.map((c) => `<th data-k="${esc(c.k)}" class="${c.num ? "num" : ""}">${esc(c.t)}</th>`).join("")}</tr></thead><tbody></tbody></table></div>`;
  wrap.querySelector("thead").onclick = (e) => { const k = e.target.closest("th")?.dataset.k; if (!k) return; st.dir = st.key === k ? -st.dir : (cols.find((c) => c.k === k)?.num ? -1 : 1); st.key = k; render(); };
  const inp = wrap.querySelector("input"); if (inp && st.q) inp.value = st.q;
  if (inp) inp.oninput = () => { st.q = inp.value; render(); };
  wrap.addEventListener("click", (e) => { if (e.target.closest(".more button")) { st.showAll = !st.showAll; render(); return; }
    if (opts.onclick && !e.target.closest("a, input, button, summary, label, select")) { const tr = e.target.closest("tr[data-i]"); if (tr) opts.onclick(rows[+tr.dataset.i], tr); } });
  if (opts.loadMore) {
    pageEnd = opts.total ? rows.length >= opts.total() : false;
    sentinel = document.createElement("div"); sentinel.className = "tbl-more";
    const sp = document.createElement("span"); sp.textContent = "Load more"; sentinel.appendChild(sp);
    sentinel.onclick = () => nextPage();
    wrap.appendChild(sentinel);
    if (window.IntersectionObserver) new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) nextPage(); }, { rootMargin: "300px 0px" }).observe(sentinel);
  }
  render();
  listMode(wrap, cols, st, render);
  return wrap;
}
// Phones: a table that would need a lot of sideways scrolling becomes a list of cards (like the triage alarms):
// title line, badges + action buttons, then "Label: value" lines. Decided per table from its real width, re-checked
// on resize/rotation; a "Sort" picker replaces the hidden column headers.
const LIST_MQ = window.matchMedia("(max-width: 900px)");
function listMode(wrap, cols, st, render) {
  if (wrap.dataset.lm) return; wrap.dataset.lm = "1";
  const tw = () => wrap.querySelector(".tblwrap"), tbl = () => wrap.querySelector("table");
  let lastW = 0, sortSel = null;
  const sortable = cols.filter((c) => c.t && (!c.k.startsWith("_") || c.sortT));
  // time columns open newest first (sortDesc, or a time-like title); occCol/"last" sorts are already negated, so they stay ascending
  const firstDir = (c) => (c?.num || c?.sortDesc || (!c?.sort && /^(last|when|time|first seen|last seen|checked in)/i.test(c?.t || "")) ? -1 : 1);
  const decide = () => {
    const w = wrap.clientWidth; if (!w || !tw()) return;
    if (w === lastW) return; lastW = w;
    const t = tw();
    t.classList.remove("as-list");
    const wide = LIST_MQ.matches && tbl().scrollWidth > t.clientWidth + 40;
    t.classList.toggle("as-list", wide);
    if (wide && !sortSel && sortable.length > 1) {
      sortSel = document.createElement("select"); sortSel.className = "lm-sort"; sortSel.setAttribute("aria-label", "Sort list");
      [...sortable.map((c) => [c.k, "Sort: " + (c.sortT || c.t)]), ["__dir", "⇅ Reverse order"]].forEach(([v, t]) => sortSel.add(new Option(t, v)));
      sortSel.onchange = () => { if (sortSel.value === "__dir") st.dir = -st.dir; else { st.dir = st.key === sortSel.value ? st.dir : firstDir(cols.find((c) => c.k === sortSel.value)); st.key = sortSel.value; }
        sortSel.value = st.key ?? sortable[0].k; render(); };
      (wrap.querySelector(".tbltools") || wrap).prepend(sortSel);
    }
    if (sortSel) { sortSel.hidden = !wide; if (st.key != null) sortSel.value = st.key; }
  };
  new ResizeObserver(decide).observe(wrap);
  LIST_MQ.addEventListener("change", () => { lastW = 0; decide(); });
}
// object {k: number | {conns,bytes,..}} -> table
function kvTable(obj, keyTitle, valTitle, valFmt = fn, keyFmt = esc, opts = {}) {
  const rows = entries(obj).map(([k, v]) => ({ k, v: typeof v === "object" && v ? (v.bytes ?? v.conns ?? 0) : v }));
  return table(null, [{ k: "k", t: keyTitle, fmt: (v) => keyFmt(v) }, { k: "v", t: valTitle, num: true, bar: true, fmt: valFmt }], rows, { sort: "v", search: rows.length > 12, short: true, ...opts });
}

/* ---------- layout helpers ---------- */
// A string body becomes one wrapper <div> (not loose top-level nodes): .cc-body (cards.js) is a flex column, so any
// stray top-level text/button sitting directly in a card - e.g. an inline note icon 📝 next to an IP in prose - would
// become its own flex item and get stretched to the full card width (align-items:stretch) instead of flowing inline.
// Cards on pages that follow the header time picker get a clock in the title; cards that show everything open / current
// (and the cross-snapshot history charts) do not.
const TIME_VIEWS = new Set(["overview", "devices", "device", "endpoints", "endpoint", "security", "traffic", "dns", "tls", "netnotes", "attack", "lateral", "netmap", "threatintel"]);
const NOT_TIMED = /snapshots?\b|Per-host trend|over time|^Open issues|^Scoring model|^Add user|^Accounts/i;
const CLOCK = `<span class="clk ic ic-clock" title="Filtered by the time range chosen in the header" aria-label="Time filtered"></span>`;
function timedCard(title) { return !!title && TIME_VIEWS.has(document.getElementById("main")?.dataset.view) && !NOT_TIMED.test(String(title).replace(/<[^>]*>/g, "")); }
function card(title, body, cls = "") { const c = document.createElement("div"); c.className = "card " + cls; c.innerHTML = title ? `<h2>${title}${timedCard(title) ? CLOCK : ""}</h2>` : "";
  if (typeof body === "string") { const w = document.createElement("div"); w.innerHTML = body; c.appendChild(w); } else if (body) c.appendChild(body);
  return markWaiting(c); }
// Time ranges load section by section (sections.js): the sections a card's data read while it was being built that have not
// arrived yet (recorded by the S.snap proxies) put a "loading" overlay on that card until they do.
function takeWaiting() { if (!S._t || !S._t.size) return null; const w = [...S._t]; S._t.clear(); return w; }
function markWaiting(c) { const w = takeWaiting(); if (w) { c.classList.add("sec-loading"); c.dataset.wait = w.join(","); } return c; }
function grid(cls, ...cards) { const g = document.createElement("div"); g.className = "grid " + cls; cards.filter(Boolean).forEach((c) => g.appendChild(c)); return g; }
function kpis(list) { const w = takeWaiting(); return `<div class="kpis${w ? " sec-loading-kpis" : ""}"${w ? ` data-wait="${w.join(",")}"` : ""}>${list.map(([l, v, c]) => `<div class="kpi ${c || ""}"><div class="v">${v}</div><div class="l">${esc(l)}</div></div>`).join("")}</div>`; }
function chartCard(title, cfg, cls = "", h = "") { const c = card(title, `<div class="chart ${h}"><canvas></canvas></div>`, cls); if (!c.classList.contains("sec-loading")) queueChart(c.querySelector("canvas"), cfg); return c; }
const _pending = [];
// cv._sig: the chart's data, for morphSig() (a re-render keeps a chart whose data did not change). Charts built during a
// re-render do not animate in: an animation there looks like the whole page reloading.
function queueChart(canvas, cfg) { try { canvas._sig = JSON.stringify([cfg.type, cfg.data]); } catch (_) { canvas._sig = String(Math.random()); } _pending.push([canvas, cfg]); }
// Charts are built on demand: a chart whose box is collapsed, or far below the screen, is only built when the box is
// opened or scrolled near (IntersectionObserver; a collapsed box's body is display:none, so it never intersects).
// A page with many boxes no longer pays for charts nobody looks at.
const _lazyCharts = new Set();
const _chartIO = typeof IntersectionObserver === "function" ? new IntersectionObserver((es) => {
  for (const e of es) {
    if (!e.isIntersecting) continue;
    const cv = e.target, cfg = cv._lazyCfg; _chartIO.unobserve(cv); _lazyCharts.delete(cv); cv._lazyCfg = null;
    if (cfg && cv.isConnected && !Chart.getChart(cv)) makeChart(cv, cfg);
  }
}, { rootMargin: "400px 0px" }) : null;
// A line chart over thousands of points (one per review run) is thinned to <= 600 points, each the highest value of
// its bucket (so spikes stay visible) and drawn without animation: 8,000 x 6 animated points took ~2.5 s to build.
const CHART_MAX_PTS = 600;
function thinChart(cfg) {
  const d = cfg.data, n = d?.labels?.length || 0;
  if (cfg.type !== "line" || n <= CHART_MAX_PTS || cfg.options?.onClick
    || !(d.datasets || []).every((ds) => Array.isArray(ds.data) && ds.data.length === n && ds.data.every((v) => v == null || typeof v === "number"))) return cfg;
  const k = Math.ceil(n / CHART_MAX_PTS), starts = [];
  for (let i = 0; i < n; i += k) starts.push(i);
  const labels = starts.map((i) => d.labels[Math.min(n - 1, i + k - 1)]);
  const datasets = d.datasets.map((ds) => ({ ...ds, pointRadius: ds.pointRadius ?? 0, data: starts.map((i) => {
    let m = null; for (let j = i; j < Math.min(n, i + k); j++) { const v = ds.data[j]; if (v != null && (m == null || v > m)) m = v; } return m; }) }));
  return { ...cfg, data: { ...d, labels, datasets }, options: { ...(cfg.options || {}), animation: false } };
}
function makeChart(cv, cfg) {
  cfg = thinChart(cfg);
  if (S._morphing) cfg = { ...cfg, options: { ...(cfg.options || {}), animation: false } };
  S.charts.push(new Chart(cv, cfg));
}
function flushCharts() {
  for (const cv of _lazyCharts) if (!cv.isConnected) { _chartIO.unobserve(cv); _lazyCharts.delete(cv); cv._lazyCfg = null; }  // page left before it was shown
  while (_pending.length) { const [cv, cfg] = _pending.shift(); if (!cv.isConnected) continue;
    if (_chartIO) { cv._lazyCfg = cfg; _lazyCharts.add(cv); _chartIO.observe(cv); } else makeChart(cv, cfg); } }

Chart.defaults.color = "#a3a3a6"; Chart.defaults.borderColor = "#26262b"; Chart.defaults.font.family = "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Inter, Roboto, sans-serif";
Chart.defaults.maintainAspectRatio = false; Chart.defaults.resizeDelay = 150; Chart.defaults.plugins.legend.labels.boxWidth = 12;
const bytesAxis = { ticks: { callback: (v) => fb(v) } };
const bytesTip = { callbacks: { label: (c) => `${c.dataset.label || c.label}: ${fb(c.parsed.y ?? c.parsed.x ?? c.parsed)}` } };
function barCfg(labels, data, { label = "", bytes = false, horizontal = true, color = PALETTE[0], onClick } = {}) {
  return { type: "bar", data: { labels, datasets: [{ label, data, backgroundColor: color, borderRadius: 3 }] },
    options: { indexAxis: horizontal ? "y" : "x", plugins: { legend: { display: false }, tooltip: bytes ? { callbacks: { label: (c) => fb(horizontal ? c.parsed.x : c.parsed.y) } } : {} },
      scales: { [horizontal ? "x" : "y"]: bytes ? bytesAxis : {}, [horizontal ? "y" : "x"]: { ticks: { autoSkip: false, font: { size: 11 }, ...(horizontal ? { callback(v) { const l = String(this.getLabelForValue(v)), n = innerWidth < 700 ? 26 : 48; return l.length > n ? l.slice(0, n - 1) + "…" : l; } } : {}) } } },
      onClick: onClick ? (e, els) => els.length && onClick(els[0].index) : undefined, onHover: onClick ? (e, els) => (e.native.target.style.cursor = els.length ? "pointer" : "default") : undefined } };
}
function doughnutCfg(obj, { bytes = false, top = 8, onClick } = {}) {
  const e = sortDesc(obj).map(([k, v]) => [k, typeof v === "object" ? v.bytes ?? v.conns : v]);
  const head = e.slice(0, top), rest = e.slice(top).reduce((s, [, v]) => s + v, 0);
  if (rest > 0) head.push(["other", rest]);
  return { type: "doughnut", data: { labels: head.map((x) => x[0]), datasets: [{ data: head.map((x) => x[1]), backgroundColor: PALETTE, borderColor: "#16161a" }] },
    options: { cutout: "58%", plugins: { legend: { position: "right" }, tooltip: { callbacks: { label: (c) => `${c.label}: ${bytes ? fb(c.parsed) : fn(c.parsed)}`, ...(onClick ? { footer: (it) => (it[0]?.label !== "other" ? "click to list" : "") } : {}) } } },
      ...(onClick ? { onClick: (e, els) => { const l = els.length && head[els[0].index][0]; if (l && l !== "other") onClick(l); }, onHover: (e, els) => (e.native.target.style.cursor = els.length && head[els[0].index][0] !== "other" ? "pointer" : "default") } : {}) } };
}
function hourLabels() {
  const ks = Object.keys(S.snap.raw?.totals?.hourly || {}).sort();
  const hrs = []; for (const k of ks) { const h = k.slice(11, 13); if (!hrs.includes(h)) hrs.push(h); }
  return hrs.length ? hrs : Array.from({ length: 24 }, (_, i) => String(i).padStart(2, "0"));
}

/* ---------- check-off (acknowledge) ---------- */
function fnv(str) { let h = 0x811c9dc5; for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h.toString(36); }
const alarmEvId = (a) => `alarm|${fnv(`${a.title}|${a.who || ""}`)}`;  // must match correlate.py build()'s alarm eid
const ACK = {
  alarm: (a) => fnv(`${a.title}|${a.who || ""}`),
  finding: (f) => fnv(`${f.device}|${f.kind}|${f.detail}`),
  issue: (i) => i.key,
  host: (f) => f.key,
  admin: (s) => `${s.src}|${s.dst}|${s.protocol}`,  // lateral admin sessions
  beacon: (b) => `${b.src}|${b.dst}|${b.port}`,
  gw: (g) => gwId(g),  // UniFi gateway event (same id as the correlation event gw|...)
  dnstunnel: (t) => String(t.domain || "").toLowerCase(),  // by DNS name, so it stays checked across snapshots and sources
  violation: (v) => `${v.src}|${v.dst}|${v.port}`,  // fallback only; normally mapped to the shared "seg" flow key
  ids: (x) => `ids|${x.name}`,  // stored as type "event" (see ackRef), same as Open events
};
// Baseline findings exclude segmentation: those have their own section (Segmentation violations on Posture).
// host_ip: the finding's device as an IP (device may be a MAC; "" when unknown, e.g. network-wide findings)
const findHostIp = (f) => {
  const d = String(f.device || "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(d)) return d;
  const m = d.toLowerCase(), dev = S.snap?.raw?.devices || {};
  return Object.keys(dev).find((ip) => String(dev[ip]?.mac || "").toLowerCase() === m) || "";
};
// Device column of a finding: its name (device registry by MAC, the finding's own name, inventory / DHCP / endpoint name
// by IP); the MAC (or IP) is shown only when no name is known, otherwise it is in the tooltip. Links to the device page.
const isMac = (s) => { const p = String(s || "").split(":"); return p.length === 6 && p.every((x) => /^[0-9a-f]{2}$/i.test(x)); };
function devNameFor(key, ip, fname) {
  const k = String(key || "").toLowerCase(), reg = S.reg?.devices_seen || {};
  const ok = (n) => (n && String(n).toLowerCase() !== k && !isMac(n) ? String(n) : "");
  return ok(reg[k]?.name) || ok(fname) || ok(ip && S.idx?.nameOf(ip)) || ok(!isMac(k) && S.idx?.nameOf(k)) || ok(reg[k]?.hostname) || "";
}
function devCell(key, ip, fname) {
  if (!key || key === "-") return "—";
  const nm = devNameFor(key, ip, fname), ipx = ip || (isMac(key) ? "" : key);
  const label = nm ? `<span title="${esc(key)}${ipx && ipx !== key ? " · " + esc(ipx) : ""}">${esc(nm)}</span>` : `<span class="mono">${esc(key)}</span>`;
  return ipx && S.snap?.raw?.devices?.[ipx] ? `<a href="#/device/${encodeURIComponent(ipx)}">${label}</a>` : label;
}
// Posture "Occurred": when each event of the loaded range happened (Elasticsearch record times, /api/events/times).
// Missing times are looked up on the host in the background; the cells fill in as they arrive (no re-render).
const evtFt = (t) => ft(new Date(t * 1000).toISOString());
function occHtml(id) {
  const T = S.evTimes?.sid === S.snap?.id ? S.evTimes.times : null, v = T?.[id];
  if (v && v[0]) { const a = evtFt(v[0]), b = v[1] ? evtFt(v[1]) : a; return `<span title="When it happened (Elasticsearch record times in this range)">${a === b ? a : `${a} – ${b}`}</span>`; }
  if (v) return `<span class="muted small" title="No Elasticsearch record behind this event in this range (status / inventory finding)">—</span>`;
  if (T && !S.evTimes.pending) return `<span class="muted small" title="No Elasticsearch record time for this row">—</span>`;
  return `<span class="muted small" title="Looking up the Elasticsearch record time…">…</span>`;
}
const occCol = (idOf) => ({ k: "_occ", t: "Occurred", sortT: "Occurred (newest first)", fmt: (v, x) => { const id = idOf(x) || ""; return `<span class="evt-occ" data-ev="${esc(id)}">${occHtml(id)}</span>`; },
  sort: (x) => { const v = S.evTimes?.times?.[idOf(x)]; return v && v[1] ? -v[1] : 0; } });  // no time yet: last
// the loaded time range in ms (Posture lists only what happened inside it)
const rangeMs = () => [Date.parse(S.range?.start) || 0, Date.parse(S.range?.end) || Date.now()];
const inRangeT = (t) => { const v = Date.parse(t); if (!v) return false; const [a, b] = rangeMs(); return v >= a - 6e4 && v <= b + 6e4; };
// Posture lists only what happened in the time range: a row whose own first..last times are known and miss the range is dropped
// (rows without times come from a query bounded to the range; `need` drops them too, for data that once was wider than the range)
// an event with a final "no Elasticsearch record in this range" answer from /api/events/times did not happen in the range (hidden on Posture)
const evIn = (id) => { if (!id || S.evTimes?.sid !== S.snap?.id || S.evTimes.pending) return true; const v = S.evTimes.times?.[id]; return !(v && !v[0]); };
const happenedInRange = (first, last, need) => { const f = Date.parse(first) || Date.parse(last), l = Date.parse(last) || f; if (!f) return !need; const [a, b] = rangeMs(); return l >= a - 6e4 && f <= b + 6e4; };
// IDS events "Verdict": the stored verdict of the signature's event (ids|<name> ids are stable, so the last label
// carries over windows and ranges, unlike the Related-column flair that only covers the loaded snapshot): the event
// reviewer's label (a person's applied verdict marked 👤), Pending review / Not reviewed, and the research note verdict.
// Loaded in the background from GET /api/verdicts; the cells fill in as they arrive (no re-render). Tap = verdict pop-up.
const VD = { c: {}, n: {}, t: {} }, VD_TTL = 60000, VD_RANK = { suspicious: 0, malicious: 0, pending: 1, expected: 2, benign: 3, unreviewed: 4 };
const vdCls = (v) => String(v || "").replace(/[^a-z-]/g, "");
// the cell is built with DOM nodes and text only (no HTML strings): verdict, reason and summary text come from the AI
function vdEl(tag, cls, text, title) { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; if (title) e.title = title; return e; }
function vdNodes(id) {
  if (!(id in VD.t)) return [vdEl("span", "muted small", "…", "Loading the verdict…")];
  const c = VD.c[id], n = VD.n[id], o = c?.owner, out = [], pct = (p) => (p == null ? "" : ` (${Math.round(p * 100)}%)`);
  if (c) {
    let lab;
    if (c.label === "pending") lab = vdEl("span", "pend-flair", "⏳ Pending review", pendTitle(c.pending));
    else if (c.label === "unreviewed") lab = vdEl("span", "unrev-flair small muted", `⊘ Not reviewed: ${c.unreviewed || "no reason recorded"}`, c.reason || "");
    else {
      lab = vdEl("span", `note-v v-${vdCls(c.label)}`, `${o?.applied ? "👤 " : ""}${c.label}`,
        `${o?.applied ? `A person's ${o.verdict} verdict (the event reviewer said ${o.model_label || "?"})` : `Event reviewer${pct(c.confidence)}`}${c.at ? " · " + ft(new Date(c.at * 1000).toISOString()) : ""}: ${c.reason || ""}`);
      if (c.pending) { const w = document.createElement("span"); w.append(lab, " ", vdEl("span", "pend-flair", "⏳ Pending review", pendTitle(c.pending))); lab = w; }
      if (c.reuse) { const w = document.createElement("span"); w.append(lab, recycleEl(c.reuse)); lab = w; }
    }
    if (S.me?.role !== "user") { const t = vdEl("span", "vd-tap"); t.setAttribute("role", "button"); t.tabIndex = 0; t.dataset.vd = id; t.append(lab); lab = t; }  // tap: verdict pop-up
    out.push(lab);
  }
  if (n?.verdict) out.push(" ", vdEl("span", `note-v v-${vdCls(n.verdict)}`, `📝 ${n.verdict}`, `Research note verdict${n.same_event === false ? " (from a note on a similar signature)" : ""}: ${n.summary || ""}`));
  return out.length ? out : [vdEl("span", "muted small", "—", "No verdict: the event reviewer labels a signature while it is an open event; it was checked off before a review, or it is a chatty severity-3 rule (over 5,000 alerts in a window), which is not an event")];
}
const vdLabel = (id) => VD.c[id]?.label || VD.n[id]?.verdict || "";
// sort (and the table filter, which reads the sort value) by verdict: suspicious first, rules without a verdict last
const vdCol = (idOf) => ({ k: "_vd", t: "Verdict", fmt: (v, x) => { vdQueue(); return `<span class="ev-vd" data-ev="${esc(idOf(x) || "")}"></span>`; },
  sort: (x) => { const l = vdLabel(idOf(x) || ""); return l ? `${VD_RANK[l] ?? 5} ${l}` : "9"; } });
let vdBusy = false, vdTimer = 0;
function vdQueue() { if (!vdTimer) vdTimer = setTimeout(() => { vdTimer = 0; loadVerdicts(); }, 50); }
function vdFill(only) { document.querySelectorAll(".ev-vd[data-ev]").forEach((el) => { if (el.dataset.ev && (!only || only.has(el.dataset.ev))) el.replaceChildren(...vdNodes(el.dataset.ev)); }); }
async function loadVerdicts() {
  vdFill();  // cells drawn from what is already loaded
  if (vdBusy) return vdQueue();
  const now = Date.now(), want = [...new Set([...document.querySelectorAll(".ev-vd[data-ev]")].map((e) => e.dataset.ev))].filter((id) => id && !(now - (VD.t[id] || 0) < VD_TTL));
  if (!want.length) return;
  vdBusy = true;
  try {
    for (let i = 0; i < want.length; i += 100) {
      const ch = want.slice(i, i + 100);
      let r = { classes: {}, notes: {} };
      try { r = await api("/api/verdicts?" + ch.map((x) => "e=" + encodeURIComponent(x)).join("&")); } catch (e) { /* User role / server error: cells show no verdict */ }
      ch.forEach((id) => { VD.t[id] = Date.now(); if (r.classes?.[id]) VD.c[id] = r.classes[id]; else delete VD.c[id]; if (r.notes?.[id]) VD.n[id] = r.notes[id]; else delete VD.n[id]; });
      vdFill(new Set(ch));
    }
  } finally { vdBusy = false; }
}
let evTimesBusy = null;  // the snapshot id a poll loop is running for (a new range starts its own loop)
function loadEvTimes(tries = 0) {
  const sid = S.snap?.id; if (!sid || (evTimesBusy === sid && tries === 0)) return;
  const occMissing = () => [...document.querySelectorAll(".evt-occ[data-ev]")].some((el) => el.dataset.ev && !(el.dataset.ev in (S.evTimes?.times || {})));
  if (S.evTimes?.sid === sid && !S.evTimes.pending && tries === 0) {  // rows drawn after the last answer (sections still arriving): ask again
    setTimeout(() => { if (evTimesBusy !== sid && S.snap?.id === sid && occMissing()) loadEvTimes(1); }, 0);
    return;
  }
  evTimesBusy = sid;
  const done = () => { if (evTimesBusy === sid) evTimesBusy = null; };
  api("/api/events/times?id=" + encodeURIComponent(sid)).then((d) => {
    if (S.snap?.id !== sid) return done();  // the range changed: its own loop takes over
    // rows the server did not list yet (a range whose sections were still arriving): ask again too
    const missing = [...document.querySelectorAll(".evt-occ[data-ev]")].some((el) => el.dataset.ev && !(el.dataset.ev in (d.times || {})));  // (before S.evTimes is replaced)
    const again = (d.pending || missing) && tries < 75 && /^#\/security\b/.test(location.hash);
    const was = S.evTimes?.sid === sid && S.evTimes.pending;
    S.evTimes = { sid, times: d.times || {}, pending: again ? d.pending || 1 : 0 };
    document.querySelectorAll(".evt-occ[data-ev]").forEach((el) => { const h = occHtml(el.dataset.ev); if (el.innerHTML !== h) el.innerHTML = h; });
    if (again) { setTimeout(() => loadEvTimes(tries + 1), 4000); return; }
    done();
    const gone = [...document.querySelectorAll(".evt-occ[data-ev]")].some((el) => !evIn(el.dataset.ev));  // rows with no record in the range: drop them
    if (/^#\/security\b/.test(location.hash) && (gone || (was && [...S._tstate?.values?.() || []].some((s) => s.key === "_occ")))) rerender();  // Occurred sort: now with every time
  }).catch(done);
}
const baseFind = (an) => ((an && an.findings) || []).filter((f) => f.kind !== "segmentation").map((f) => (f.host_ip === undefined ? Object.assign(f, { host_ip: findHostIp(f) }) : f));
// Segmentation findings / Fix-list "seg|" issues / lateral violations share ONE stable flow key ("<src MAC or IP>|<dst>|<port>",
// ack type "seg"), so clearing it anywhere clears it everywhere and it stays cleared on later snapshots.
const SEG_RE = /\s*(.*?)\s*\((\d+\.\d+\.\d+\.\d+)\)\s*(\d+)\/(\w+)/;
// flow key for a src IP: reuse a key that is already cleared (IP or MAC form), else the one the baseline finding
// uses, else the MAC form (follows the device through DHCP changes); matches lateral.js and risk.seg_is_cleared
function segFlowKey(src, dst, port) {
  const ks = [src, S.snap?.raw?.devices?.[src]?.mac].filter(Boolean).map((v) => `${String(v).toLowerCase()}|${dst}|${port}`);
  const seen = (S.snap?.analysis?.findings || []).map((f) => segKey("finding", f)).find((v) => ks.includes(v));
  return ks.find((v) => S.acks?.seg?.[v]) || seen || ks[ks.length - 1];
}
function segKey(type, x) {
  if (type === "finding" && x.kind === "segmentation") { const m = String(x.detail || "").split("->").pop().match(SEG_RE); return m ? `${String(x.device || "").toLowerCase()}|${m[2]}|${m[3]}` : null; }
  if (type === "violation") return segFlowKey(x.src, x.dst, x.port);
  if (type === "issue" && String(x.key || "").startsWith("seg|")) { const p = x.key.split("|"); return p.length >= 4 ? `${p[1].toLowerCase()}|${p[2]}|${p[3]}` : null; }
  return null;
}
// Same as eventstore._norm: volatile counts become #, IPs / ports / MACs are kept (the Open events group identity).
const EV_KEEP = /\b\d{1,3}(?:\.\d{1,3}){3}\b|\bport \d+|\b\d+\/(?:tcp|udp)\b|\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b/gi;
function evNorm(t) { let out = "", last = 0; t = String(t); for (const m of t.matchAll(EV_KEEP)) { out += t.slice(last, m.index).replace(/\d[\d,.]*/g, "#") + m[0]; last = m.index + m[0].length; } return out + t.slice(last).replace(/\d[\d,.]*/g, "#"); }
// A check-off on Open events covers every repeat of the condition (ack "event", "grp|f|kind|device|normalized detail").
// A finding row whose own ack is missing but whose group is checked off counts as checked, so Posture and Open events agree.
// List findings ("<what>: a, b, c") sort their list (same as eventstore._canon_list): a Posture range can list the same names
// in another order than the 5-minute run that was checked off / auto-closed.
const EV_LIST_KINDS = new Set(["new-tls-server", "iot-new-domain", "iot-new-network", "iot-raw-ip", "new-software", "new-internal-peer"]);
function evCanon(kind, d) { const i = d.indexOf(": "); if (!EV_LIST_KINDS.has(kind) || i < 0) return d;
  return d.slice(0, i + 2) + [...new Set(d.slice(i + 2).split(", "))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)).join(", "); }
const grpRef = (type, x) => (type === "finding" && x?.kind && x?.device && x.kind !== "segmentation" ? ["event", `grp|f|${x.kind}|${x.device}|${evCanon(x.kind, evNorm(x.detail || ""))}`] : null);
// IDS events (Posture) share the generic "event" ack with Open events: key ids|<signature name>
const ackRef = (type, x) => { if (type === "ids") return ["event", `ids|${x?.name || ""}`];
  if (type === "gwg") return gwgRef(x);
  const sk = segKey(type, x); if (sk) return ["seg", sk];
  const own = [type, ACK[type](x)]; if (S.acks?.[own[0]]?.[own[1]]) return own;
  const g = grpRef(type, x); return g && S.acks?.event?.[g[1]] ? g : own; };
const acked = (type, x) => { const [t, k] = ackRef(type, x); return !!S.acks?.[t]?.[k]; };
const ackInfo = (type, x) => { const [t, k] = ackRef(type, x); return S.acks?.[t]?.[k]; };
// Why an item is checked off, as a small flair (Posture): from the ack's note (auto-close / suppress) and who did it.
function ackWhy(t, k, a) {
  if (!a) return "";
  const n = String(a.note || ""), by = a.by ? ` by ${a.by}` : "", when = a.at ? ` · ${ft(a.at)}` : "";
  let cls = "why-person", txt = t === "seg" ? `✔ Cleared${by}` : `✔ Checked off${by}`, m;
  if ((m = n.match(/^auto-closed: AI verdict (\w+) \((\w+)/))) { cls = "why-ai"; txt = `🤖 AI ${m[2]}: ${m[1]}`; }
  else if ((m = n.match(/^auto-closed: analyst verdict (\w+)(?: \(by ([^)]+)\))?/))) { cls = "why-person"; txt = `👤 Verdict: ${m[1]}${m[2] ? " (" + m[2] + ")" : ""}`; }
  else if ((m = n.match(/^suppressed: rule (\d+)?/))) { cls = "why-sup"; txt = `🚫 Suppress rule${m[1] ? " " + m[1] : ""}`; }
  else if (n.startsWith("auto-closed")) { cls = "why-ai"; txt = "🤖 Auto-closed"; }
  if (t === "event" && k.startsWith("grp|")) txt += " · all repeats";
  if (cls === "why-ai" || n.startsWith("auto-closed: analyst")) return ` <span class="why-flair ${cls} vd-tap" role="button" tabindex="0" data-vd="" data-vdt="${esc(t)}" data-vdk="${esc(k)}" title="${esc(n + when)} · tap for the verdict details">${esc(txt)}</span>`;
  return ` <span class="why-flair ${cls}" title="${esc((n || (t === "event" && k.startsWith("grp|") ? "Checked off on Open events: covers every repeat of this condition" : "Checked off by hand")) + when)}">${esc(txt)}</span>`;
}
const onPosture = () => /^#\/security\b/.test(location.hash);
function ackBox(type, x, label) {
  const [t, k] = ackRef(type, x), a = S.acks?.[t]?.[k]; type = t;
  const why = a && onPosture() ? ackWhy(t, k, a) : "";
  if (t === "seg") { const [src, dst, port] = k.split("|"), macIp = (m) => entries(S.snap?.raw?.devices || {}).find(([, d]) => String(d.mac || "").toLowerCase() === m)?.[0];
    const sip = src.includes(":") ? macIp(src) || src : src; label = `Segmentation: ${S.idx?.nameOf?.(sip) || sip} → ${S.idx?.nameOf?.(dst) || dst}:${port}`; }
  if (t === "seg") return `<input type="checkbox" class="ack-cb" data-t="seg" data-k="${esc(k)}" data-l="${esc(label || "")}" ${a ? "checked" : ""} title="${a ? "Cleared " + esc(ft(a.at)) + " — uncheck to bring it back" : "Clear: this flow is expected (hides it everywhere and stops it counting toward risk)"}">` + why;
  const sup = !a && type !== "seg" && ["admin", "defender"].includes(S.me?.role) && label !== undefined && window.suppressDialog
    ? `<button type="button" class="sup-btn" data-t="${type}" data-k="${esc(k)}" data-l="${esc(label || "")}" title="Suppress: hide it like a check-off, but as a rule by signature name (and optionally an artifact). Rules are listed under Settings → Configuration; still correlated." aria-label="Suppress"><i class="ic ic-ban" aria-hidden="true"></i></button>` : "";
  return `<input type="checkbox" class="ack-cb" data-t="${type}" data-k="${esc(k)}" data-l="${esc(label || "")}" ${a ? "checked" : ""} title="${a ? "Checked off " + esc(ft(a.at)) + " — uncheck to restore" : "Check off (hide)"}">${sup}${why}`;
}
document.addEventListener("click", (e) => {
  const b = e.target.closest(".sup-btn:not(.seg-sup)"); if (!b) return;
  e.preventDefault(); e.stopPropagation(); window.suppressDialog(b.dataset.t, b.dataset.k, b.dataset.l, b);
}, true);
// split rows into open / checked and decide what to show for a section
// all: Posture (a time-range history) always lists checked-off rows too, with no show/hide toggle
function ackSplit(type, rows, sec, all = false) {
  const open = rows.filter((x) => !acked(type, x)), done = rows.filter((x) => acked(type, x));
  if (all) return { open, done, show: [...open, ...done], toggle: "" };
  const show = S.showAcked[sec] || hq().has("ev") || (sec === "ep-find" && hq().has("hstate")) ? [...open, ...done] : open;
  const toggle = done.length ? ` <a href="#" class="ack-toggle small" data-s="${sec}">${S.showAcked[sec] ? "hide" : "show"} ${done.length} checked</a>` : "";
  return { open, done, show, toggle };
}
const ackCol = (type, labelFn) => ({ k: "_ack", t: "✓", fmt: (v, x) => ackBox(type, x, labelFn(x)), sort: (x) => (acked(type, x) ? 1 : 0) });
const ackRowCls = (type) => (x) => (acked(type, x) ? "acked" : "");

/* ----- "Ask AI" about one specific vulnerability / attack / finding ----- */
const ASK = new Map(); let askSeq = 0;
const ASK_Q = {
  vuln: ["What is this and how serious is it for my network?", "How do I fix this, step by step?", "Is this being exploited in the wild right now?"],
  attack: ["Is this a real attack or a false positive?", "What should I do right now?", "What else did the devices involved do around that time?"],
  technique: ["Explain this technique and how it applies to my network", "How do I detect or prevent it here?", "Which of my devices are most exposed to it?"],
};
const ASK_KIND = { vulnerability: "vuln", misconfiguration: "vuln", "security suggestion": "vuln", "risky host": "vuln", "ATT&CK technique": "technique", "ATT&CK mapping": "technique" };
function askClean(o, depth = 0) {  // compact copy of the item for the prompt: drop UI-only keys, cap sizes
  if (o == null || typeof o !== "object") return typeof o === "string" ? o.slice(0, 600) : o;
  if (depth > 3) return "…";
  if (Array.isArray(o)) return o.slice(0, 15).map((x) => askClean(x, depth + 1));
  const r = {}; for (const [k, v] of Object.entries(o)) if (!k.startsWith("_") && v !== "" && v != null && k !== "investigated") r[k] = askClean(v, depth + 1);
  return r;
}
// Button registries (ask / pivot): the same item gets the same id on every render, so an unchanged box is
// recognised as unchanged by the in-place re-render (morphSig) and the registries stop growing with every refresh.
function regId(map, keys, prefix, rec) {
  let k = null; try { k = JSON.stringify(rec); } catch (_) { /* cyclic: no reuse */ }
  let id = k != null ? keys.get(k) : null;
  if (!id || !map.has(id)) { id = prefix + (map._seq = (map._seq || 0) + 1); if (k != null) keys.set(k, id); }
  map.set(id, rec);
  if (map.size > 20000) { const old = map.keys().next().value; map.delete(old); }
  return id;
}
const ASK_K = new Map();
function askBtn(kind, title, item) {
  const id = regId(ASK, ASK_K, "a", { kind, title: String(title || "").slice(0, 300), item });
  return `<button type="button" class="askh" data-ask="${id}" title="Ask AI about this" aria-label="Ask AI about this"><i class="ic ic-chat" aria-hidden="true"></i></button>`;
}
const pivBtn = (kind, x) => (typeof pivotBtn === "function" ? pivotBtn(kind, x) : "");
const pivCol = (kind) => ({ k: "_piv", t: "", cls: "askcell", fmt: (v, x) => pivBtn(kind, x) });  // pivot.js may load after the first render
const askPivCol = (kind, titleFn, piv) => ({ k: "_ask", t: "", cls: "askcell", fmt: (v, x) => askBtn(kind, titleFn(x), x) + pivBtn(piv, x) });
const askCol = (kind, titleFn) => ({ k: "_ask", t: "", cls: "askcell", fmt: (v, x) => askBtn(typeof kind === "function" ? kind(x) : kind, titleFn(x), x) });
// model picker for Ask AI (chat page + "Ask about this" dialog); choice kept per browser in localStorage
const CHAT_MODEL_KEY = "netmonChatModel";
let _llmModels = null;
const chatModel = () => { try { return JSON.parse(localStorage.getItem(CHAT_MODEL_KEY) || "null"); } catch (_) { return null; } };
async function chatModelPicker() {
  const wrap = document.createElement("span"); wrap.className = "chatm";
  try { _llmModels = _llmModels || await api("/api/llm/models"); } catch (_) { return wrap; }
  const M = _llmModels; if (!M.admin) return wrap;
  const sel = document.createElement("select"); sel.className = "chatm-sel"; sel.setAttribute("aria-label", "Model for Ask AI");
  sel.add(new Option("Default (set on AI pipeline configuration > Models)", ""));
  for (const [label, prov, list] of [...(M.custom || []).map((g) => [g.name, g.provider, g.models]), ["Local server", "lmstudio", M.local || []]]) {
    if (!list.length) continue;
    const g = document.createElement("optgroup"); g.label = label;
    list.forEach((m) => g.appendChild(new Option(m.id + (m.loaded ? " (loaded)" : prov === "lmstudio" ? " (not loaded)" : ""), `${prov}|${m.id}`)));
    sel.appendChild(g);
  }
  const cur = chatModel(); sel.value = cur ? `${cur.provider}|${cur.model}` : "";
  if (sel.selectedIndex < 0) sel.value = "";
  sel.onchange = () => { if (!sel.value) localStorage.removeItem(CHAT_MODEL_KEY); else { const [provider, ...m] = sel.value.split("|"); localStorage.setItem(CHAT_MODEL_KEY, JSON.stringify({ provider, model: m.join("|") })); }
    document.querySelectorAll(".chatm-sel").forEach((o) => { if (o !== sel) o.value = sel.value; }); };
  wrap.append(Object.assign(document.createElement("span"), { className: "muted small", textContent: "Model " }), sel);
  return wrap;
}
// Ask AI tool options (admin / network defender): Elasticsearch (default on) and web research (default off); remembered per browser
window.chatCanOpt = () => ["admin", "defender"].includes(S.me?.role);
window.chatOptGet = (k, d) => { const v = localStorage.getItem("chatopt." + k); return v === null ? d : v === "1"; };
window.chatOptBar = () => {
  const w = document.createElement("div"); w.className = "chat-opts small";
  w.innerHTML = `<label title="Let the AI query the network's Elasticsearch logs (Security Onion). On by default."><input type="checkbox" data-o="es"> <img class="opt-ico" src="/es-search.svg" alt=""> Elasticsearch</label><label title="Let the AI search the web and read pages. Off by default; page text is untrusted."><input type="checkbox" data-o="web"> <img class="opt-ico" src="/web-globe.svg" alt=""> Web research</label><label title="Let the AI ask Velociraptor what is running on a host right now (read-only look-ups on hosts that run the agent). On by default."><input type="checkbox" data-o="vr"> <img class="vr-ico" src="/vr-raptor.svg" alt=""> Ask Velociraptor</label>`;
  for (const i of w.querySelectorAll("input")) { i.checked = window.chatOptGet(i.dataset.o, i.dataset.o !== "web"); i.onchange = () => { localStorage.setItem("chatopt." + i.dataset.o, i.checked ? "1" : "0"); document.querySelectorAll(`.chat-opts input[data-o="${i.dataset.o}"]`).forEach((o) => { o.checked = i.checked; }); }; }
  return w;
};
function askOpen(a) {
  document.getElementById("askDlg")?.remove();
  let details = ""; try { details = JSON.stringify(askClean(a.item), null, 1).slice(0, 3000); } catch (_) { /* ignore */ }
  const qs = ASK_Q[ASK_KIND[a.kind] || "attack"];
  const d = document.createElement("div"); d.id = "askDlg"; d.className = "askdlg-scrim";
  d.innerHTML = `<div class="askdlg card" role="dialog" aria-modal="true" aria-labelledby="askT">
    <div class="askdlg-h"><span class="avatar">⚕︎</span><div><b id="askT">Ask AI about this ${esc(a.kind)}</b><div class="muted small askdlg-item">${esc(a.title)}</div></div><button type="button" class="askdlg-x" aria-label="Close">✕</button></div>
    <details class="small"><summary class="muted">What the AI will be given</summary><pre class="mono">${esc(details)}</pre></details>
    <div class="askdlg-q">${qs.map((q) => `<button type="button" data-q="${esc(q)}">${esc(q)}</button>`).join("")}</div>
    <form><textarea rows="3" maxlength="2000" placeholder="Or type your own question about this ${esc(a.kind)}…"></textarea>
    <div class="askdlg-f"><span class="muted small">Opens in Ask AI as a new chat.</span><button type="submit">Ask AI ➤</button></div></form></div>`;
  document.body.appendChild(d);
  chatModelPicker().then((p) => d.querySelector(".askdlg-f").prepend(p));
  if (window.chatCanOpt()) d.querySelector("form").insertBefore(window.chatOptBar(), d.querySelector(".askdlg-f"));
  const ta = d.querySelector("textarea");
  const onKey = (e) => { if (e.key === "Escape") close(); };
  const close = () => { d.remove(); removeEventListener("keydown", onKey); };
  addEventListener("keydown", onKey);
  const ask = (q) => { q = q.trim(); if (!q) return ta.focus();
    sessionStorage.setItem("askPending", JSON.stringify({ q, ctx: { kind: a.kind, title: a.title, details } })); close();
    if (location.hash.startsWith("#/chat")) rerender(); else location.hash = "#/chat"; };
  d.onclick = (e) => { if (e.target === d || e.target.closest(".askdlg-x")) close(); const b = e.target.closest("[data-q]"); if (b) ask(b.dataset.q); };
  d.querySelector("form").onsubmit = (e) => { e.preventDefault(); ask(ta.value); };
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) ask(ta.value); });
  if (!matchMedia("(pointer: coarse)").matches) ta.focus();
}
document.addEventListener("click", (e) => {  // capture phase: beats table-row navigation handlers
  const b = e.target.closest("[data-ask]"); if (!b) return;
  e.preventDefault(); e.stopPropagation(); const a = ASK.get(b.dataset.ask); if (a) askOpen(a);
}, true);
async function setAck(type, key, checked, label) {
  S.acks = await apiPost("/api/acks", { type, key, checked, label });
}
document.addEventListener("change", async (e) => {
  const cb = e.target.closest(".ack-cb"); if (!cb) return;
  cb.disabled = true;
  try { await setAck(cb.dataset.t, cb.dataset.k, cb.checked, cb.dataset.l); for (const m of JSON.parse(cb.dataset.more || "[]")) await setAck(m.type, m.key, cb.checked, cb.dataset.l); } catch (err) { alert(err); cb.checked = !cb.checked; }
  if (cb.dataset.t === "seg") {  // cleared flows change server-side risk, lateral and correlation results
    S.lateral = null; S.corr = null;
    try { S.risk = await api("/api/risk?id=" + encodeURIComponent(S.snap.id)); } catch (_) {}
  }
  // Keep the reader's place: slide the checked-off row away (the rows below move up) and, after the re-render,
  // put window + inner scrollers back exactly where they were instead of letting the rebuilt list jump to the top.
  const rowEl = cb.closest("tr, li, .oe-row, .finding");
  const skey = (e) => { const c = e.closest(".card"); return (c?.querySelector("h2,h3")?.textContent || "").replace(/\(\d+ open[^)]*\)/, "").trim() + "|" + e.className + "|" + e.tagName; };
  const keepY = window.scrollY, keepS = new Map([...document.querySelectorAll(SCROLLERS)].map((e) => [skey(e), [e.scrollTop, e.scrollLeft]]));
  // Anchor: the row that slides up into the closed one's place. After the re-render it is put back at the same
  // spot on screen, whatever rebuilt or re-laid-out in between (page, card, table or list-mode scroller).
  const sib = rowEl && ((rowEl.nextElementSibling?.querySelector?.(".ack-cb") && rowEl.nextElementSibling) || (rowEl.previousElementSibling?.querySelector?.(".ack-cb") && rowEl.previousElementSibling));
  const acb = sib?.querySelector(".ack-cb"), anchor = acb ? { t: acb.dataset.t, k: acb.dataset.k, top: sib.getBoundingClientRect().top - (sib === rowEl.nextElementSibling ? rowEl.getBoundingClientRect().height : 0) } : null;
  if (rowEl && cb.checked && !S.showAcked?.[cb.dataset.t]) await slideAway(rowEl);
  await rerender();
  if (anchor) holdAnchor(anchor);
  document.querySelectorAll(SCROLLERS).forEach((e) => { const s = keepS.get(skey(e)); if (s) { e.scrollTop = s[0]; e.scrollLeft = s[1]; } });
  window.scrollTo(window.scrollX, keepY);
});
function holdAnchor(a) {  // for ~0.8 s (or until the user scrolls) keep the anchor row at its on-screen position
  let stop = false, n = 0; const off = () => { stop = true; };
  ["wheel", "touchstart", "keydown", "mousedown"].forEach((ev) => addEventListener(ev, off, { once: true, capture: true, passive: true }));
  const scrollable = (el) => { for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) { const o = getComputedStyle(p).overflowY; if ((o === "auto" || o === "scroll") && p.scrollHeight > p.clientHeight + 1) return p; } return null; };
  const step = () => {
    if (stop || ++n > 50) return;
    const cb = [...document.querySelectorAll(".ack-cb")].find((c) => c.dataset.t === a.t && c.dataset.k === a.k), row = cb?.closest("tr, li, .oe-row, .finding");
    if (row) { const d = row.getBoundingClientRect().top - a.top; if (Math.abs(d) > 1) { const sc = scrollable(row); if (sc) { const b = sc.scrollTop; sc.scrollTop += d; if (sc.scrollTop === b) window.scrollBy(0, d); } else window.scrollBy(0, d); } }
    requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
function slideAway(row) {  // collapse a row's height so the one below slides up into its place
  return new Promise((res) => {
    const h = row.getBoundingClientRect().height, cells = row.tagName === "TR" ? [...row.children] : [row];
    row.style.transition = "opacity .18s"; row.style.opacity = "0";
    setTimeout(() => {
      cells.forEach((c) => { c.style.transition = "all .2s ease"; c.style.paddingTop = c.style.paddingBottom = "0"; c.style.lineHeight = "0"; c.style.fontSize = "0"; c.style.height = "0"; c.style.overflow = "hidden"; c.style.border = "0"; });
      if (row.tagName !== "TR") { row.style.height = h + "px"; void row.offsetHeight; row.style.transition = "height .2s ease, opacity .18s"; row.style.height = "0"; }
      setTimeout(res, 220);
    }, 180);
  });
}
document.addEventListener("click", (e) => {
  const t = e.target.closest(".ack-toggle"); if (!t) return;
  e.preventDefault(); S.showAcked[t.dataset.s] = !S.showAcked[t.dataset.s]; rerender();
});

/* ---------- views ---------- */
const V = {};

V.overview = (el) => {
  const raw = S.snap.raw, an = S.snap.analysis || {}, tr = S.snap.triage || {}, T = raw.totals || {};
  const fsev = {}; baseFind(an).forEach((f) => (fsev[f.severity] = (fsev[f.severity] || 0) + 1));
  const fleet = raw.hosts?.fleet || [];
  const unhealthy = fleet.filter((f) => !/online|healthy/i.test(f.status)).length;
  el.innerHTML = `<h1>Network overview</h1><div class="sub">Window: ${ft(S.range.start)} – ${ft(S.range.end)} (${esc(+(+raw.hours).toFixed(1))} h${S.snap.range ? ", collected for this range; volumes compared with the 24 h baseline scaled to the range" : ""}) · baseline ${esc(an.baseline_days ?? "?")} days${an.baseline_ready ? " (ready)" : " (warming up)"}</div>` +
    kpis([["Devices seen", fn(Object.keys(raw.devices || {}).length)], ["Total traffic", fb(T.ip_bytes)], ["Internet traffic", fb(T.internet_ip_bytes)], ["Connections", fn(T.conns)],
      ["IDS alerts", fn(raw.alerts?.total), raw.alerts?.total ? "warn" : ""], ["High findings", `<a href="#/security?severity=high">${fn(fsev.high || 0)}</a>`, fsev.high ? "bad" : "good"],
      ["Endpoints unhealthy", `${unhealthy}/${fleet.length}`, unhealthy ? "warn" : "good"],
      ["TI hits (in/out)", `${(raw.threat_intel?.ip_hits_in || []).length}/${(raw.threat_intel?.ip_hits_out || []).length + (raw.threat_intel?.domain_hits || []).length}`], ["Capture loss", fb(T.missed_bytes), T.missed_bytes > 1e9 ? "warn" : ""],
      ["Recurring issues to fix", `<a href="#/issues">${(S.issues?.open || []).filter((x) => x.recurring).length}</a>`, (S.issues?.open || []).some((x) => x.recurring && x.severity === "high") ? "bad" : "warn"],
      ["Highest-risk host", S.risk?.hosts?.[0] ? `<a href="#/risk" style="font-size:16px">${esc(S.risk.hosts[0].name)} · ${S.risk.hosts[0].score}</a>` : "—", S.risk?.hosts?.[0]?.score >= 40 ? "bad" : "warn"],
      ["Issues fixed", `<a href="#/issues">${(S.issues?.fixed || []).length}</a>`, "good"]]);
  const hl = Object.keys(T.hourly || {}).sort();
  el.appendChild(grid("g2",
    chartCard("Traffic per hour", { type: "line", data: { labels: hl.map((k) => k.slice(11, 16)), datasets: [
      { label: "bytes", data: hl.map((k) => T.hourly[k]), borderColor: PALETTE[0], backgroundColor: "#d9b65d33", fill: true, tension: 0.3 },
      { label: "missed (capture loss)", data: hl.map((k) => T.hourly_missed?.[k] || 0), borderColor: PALETTE[3], backgroundColor: "#e06a5f22", fill: true, tension: 0.3 }] },
      options: { scales: { y: bytesAxis }, plugins: { tooltip: bytesTip } } }),
    topTalkersChart(12)));
  el.appendChild(grid("g3",
    chartCard("Findings by severity", doughnutCfg(fsev, { onClick: (l) => drill("security", { severity: l }) })),
    chartCard("Finding kinds", doughnutCfg(baseFind(an).reduce((o, f) => ((o[f.kind] = (o[f.kind] || 0) + 1), o), {}), { top: 10, onClick: (l) => drill("security", { kind: l }) })),
    chartCard("Devices by zone", doughnutCfg(S.idx.rows.reduce((o, r) => ((o[r.zone || "?"] = (o[r.zone || "?"] || 0) + 1), o), {}), { onClick: (l) => drill("devices", { zone: l }) }))));
  el.appendChild(grid("g2", card("Endpoint fleet", fleetTable()), card("Gateway health", unifiHealthHtml())));
};

function topTalkersChart(n) {
  const top = [...S.idx.rows].sort((a, b) => b.total - a.total).slice(0, n);
  return chartCard("Top talkers (click to drill down)", { type: "bar", data: { labels: top.map((r) => r.name || r.ip), datasets: [
    { label: "sent", data: top.map((r) => r.sent), backgroundColor: PALETTE[1] }, { label: "received", data: top.map((r) => r.recv), backgroundColor: PALETTE[0] }] },
    options: { indexAxis: "y", scales: { x: { stacked: true, ...bytesAxis }, y: { stacked: true, ticks: { autoSkip: false, font: { size: 11 } } } }, plugins: { tooltip: { callbacks: { label: (c) => `${c.dataset.label}: ${fb(c.parsed.x)}` } } },
      onClick: (e, els) => els.length && go("device/" + top[els[0].index].ip), onHover: (e, els) => (e.native.target.style.cursor = els.length ? "pointer" : "default") } }, "", "tall");
}

function alarmsHtml(list) {
  return list.map((a) => `<div class="alarm ${esc(String(a.priority).toLowerCase())} ${acked("alarm", a) ? "acked" : ""}"><div class="t">${ackBox("alarm", a, a.title)} ${badge(a.priority)} <a href="#/security" class="alarm-go" data-alarm-ev="${esc(alarmEvId(a))}" title="Open the matching event (host finding, IDS, new device, …)">${esc(a.title)}</a> ${askBtn("alarm", a.title, a)}${pivBtn("alarm", a)}<button type="button" class="rel-btn" data-rel="${esc(alarmEvId(a))}" title="Related events">…</button>${acked("alarm", a) ? ` <span class="muted small">checked ${esc(ft(ackInfo("alarm", a).at))}</span>` : ""}</div>
    ${a.who ? `<p><span class="k">Who:</span> ${linkifyIps(a.who)}</p>` : ""}${a.evidence ? `<p><span class="k">Evidence:</span> ${linkifyIps(a.evidence)}</p>` : ""}
    ${a.why ? `<p><span class="k">Why:</span> ${linkifyIps(a.why)}</p>` : ""}${a.context ? `<p><span class="k">Context:</span> ${linkifyIps(a.context)}</p>` : ""}
    ${a.next ? `<p><span class="k">Next:</span> ${linkifyIps(a.next)} ${trFlare()}</p>` : ""}
    ${(a.links || []).length ? `<p class="small">${a.links.map((l) => `<a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.title)}</a>`).join(" · ")}</p>` : ""}</div>`).join("");
}
function fleetTable(filterHost) {
  const f = (S.snap.raw.hosts?.fleet || []).filter((x) => !filterHost || x.host === filterHost);
  return table(null, [{ k: "host", t: "Host", fmt: (v) => hostLink(v) }, { k: "status", t: "Status", fmt: badge }, { k: "minutes_since_checkin", t: "Check-in (min ago)", num: true, fmt: (v) => (v ?? "").toString() },
    { k: "unhealthy_reason", t: "Reason", fmt: (v, r) => esc([v, ...(r.bad_components || []).map((b) => (typeof b === "string" ? b : b.id || b.name || JSON.stringify(b)))].filter(Boolean).join(", ")) },
    { k: "version", t: "Agent" }, { k: "policy", t: "Policy", cls: "small" }], f, { search: false, onclick: (r) => go("endpoint/" + r.host) });
}
function vrEndpointsCard() {
  // Endpoints > Velociraptor: which hosts run the Velociraptor client now and whether the AI's host look-ups on them work.
  // Look-ups only ever go to hosts listed here as running (velociraptor.running()); Elastic Agent hosts without it are listed as not installed.
  const c = card("Velociraptor", `<div class="empty">Loading Velociraptor clients…</div>`);
  c.id = "ep-vr";
  const body = c.querySelector(".empty").parentElement;
  const ago = (t) => { if (!t) return "never"; const m = Math.max(0, Math.round((Date.now() / 1000 - t) / 60)); return m < 1 ? "just now" : m < 120 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`; };
  const ST = { working: ["sev-good", "working"], failing: ["sev-bad", "failing"], offline: ["sev-medium", "not running"], none: ["sev-unknown", "not installed"] };
  api("/api/endpoints/velociraptor").then((d) => {
    if (!d.integration) { body.innerHTML = `<div class="empty">Velociraptor is not set up (Configuration &gt; Integrations &gt; Velociraptor).</div>`; return; }
    const cl = d.clients || [];
    const have = (h) => cl.some((x) => hostMatch(x.host, h));
    const missing = endpointHosts().filter((h) => !have(h)).sort().map((h) => ({ host: h, status: "none", lookups: 0, errors: 0 }));
    const rows = [...cl, ...missing];
    const n = (s) => rows.filter((r) => r.status === s).length;
    const lu = (r) => r.last ? `${r.last.ok ? "ok" : "failed"} · ${ago(r.last.ts)}` : (r.status === "none" ? "" : "none in 24 h");
    body.innerHTML = `<div class="small muted">A host is <b>working</b> when its Velociraptor client checked in within ${fn(Math.round((d.online_s || 600) / 60))} min and its newest AI look-up (24 h) succeeded or there was none;
      <b>failing</b> when it checked in but its newest look-up failed; <b>not running</b> when it is enrolled but has not checked in (stopped or uninstalled);
      <b>not installed</b> for Elastic Agent hosts with no Velociraptor client. Look-ups (event reviewer ${d.reviewer ? "on" : "off"}, Ask AI ${d.chat ? "on" : "off"}) only ever run on working or failing hosts.</div>
      ${d.error ? `<div class="small bad" style="margin-top:4px">${esc(d.error)}</div>` : ""}`;
    body.insertAdjacentHTML("beforeend", kpis([["Working", n("working"), n("working") ? "good" : ""], ["Failing", n("failing"), n("failing") ? "bad" : "good"],
      ["Not running", n("offline"), n("offline") ? "warn" : "good"], ["Not installed", n("none")]]));
    body.appendChild(table(null, [{ k: "host", t: "Host", fmt: (v) => hostLink(v) },
      { k: "status", t: "Status", fmt: (v) => `<span class="badge ${ST[v][0]}">${ST[v][1]}</span>` },
      { k: "last_seen", t: "Checked in", fmt: (v, r) => r.status === "none" ? "" : ago(v) },
      { k: "os", t: "OS" }, { k: "addresses", t: "Addresses", cls: "small mono", fmt: (v) => esc((v || []).join(", ")) },
      { k: "lookups", t: "Look-ups 24 h", num: true }, { k: "errors", t: "Failed", num: true },
      { k: "avg_seconds", t: "Avg s", num: true, fmt: (v) => v == null ? "" : String(v) },
      { k: "last", t: "Newest look-up", fmt: (v, r) => `<span title="${esc(v?.error || "")}">${esc(lu(r))}</span>${v && !v.ok ? `<div class="small muted">${esc((v.error || "").slice(0, 120))}</div>` : ""}` }],
      rows, { search: false, onclick: (r) => go("endpoint/" + r.host) }));
  }).catch((e) => { body.innerHTML = `<div class="empty">Velociraptor status unavailable: ${esc(e.message || e)}</div>`; });
  return c;
}
function unifiHealthHtml() {
  const h = S.snap.raw.unifi?.health; if (!h) return `<div class="empty">No UniFi data</div>`;
  return `<div class="chips" style="margin-bottom:10px">${entries(h.status).map(([k, v]) => `<span class="chip">${esc(k)} ${badge(v)}</span>`).join("")}</div>
  <div class="idgrid"><span class="k">ISP</span><span>${esc(h.isp)}</span><span class="k">WAN IP</span><span class="mono">${esc(h.wan_ip)}</span><span class="k">Latency</span><span>${esc(h.latency_ms)} ms</span>
  <span class="k">Drops</span><span>${fn(h.drops)}</span><span class="k">Uptime</span><span>${(h.uptime_s / 86400).toFixed(1)} days</span>
  <span class="k">Clients online</span><span>${fn(S.snap.raw.unifi?.clients?.online)} (${entries(S.snap.raw.unifi?.clients?.by_network).map(([k, v]) => esc(k) + ": " + v).join(", ")})</span></div>`;
}

/* ----- Devices list ----- */
const devRaw = (r) => S.snap.raw.devices?.[r.ip] || {};
const DEV_FILTERS = {
  zone: ["Zone", (r, v) => eqi(r.zone || "?", v)], cls: ["Class", (r, v) => eqi(r.cls, v)], vendor: ["Vendor", (r, v) => eqi(r.oui, v)],
  known: ["Known", (r, v) => String(!!r.known) === v], severity: ["Worst finding", (r, v) => eqi(r.worst, v)],
  country: ["Internet traffic to country", (r, v) => !!devRaw(r).countries?.[v]], asn: ["Traffic to ASN", (r, v) => !!devRaw(r).asns?.[v]],
  proto: ["Uses protocol / service", (r, v) => !!devRaw(r).protocols?.[v]], qtype: ["DNS query type", (r, v) => !!devRaw(r).dns?.qtypes?.[v]],
  tls: ["TLS version", (r, v) => !!S.snap.raw.tls?.devices?.[r.ip]?.versions?.[v]],
};
/* every host ever seen: the snapshot's rows plus registry devices with no traffic in this range */
function allHostRows() {
  const snapEnd = S.snap.raw?.generated || "", seen = S.reg.devices_seen || {};
  const later = (a, b) => (!a ? b || "" : !b ? a : (new Date(a) > new Date(b) ? a : b));
  const regFor = (r) => (r.mac && seen[r.mac.toLowerCase()]) || S.idx.seenByIp[r.ip] || null;
  const rows = S.idx.rows.map((r) => ({ ...r, active: true, last: later(regFor(r)?.last_seen, snapEnd) }));
  const macs = new Set(rows.map((r) => (r.mac || "").toLowerCase()).filter(Boolean)), ips = new Set(rows.map((r) => r.ip));
  for (const [k, v] of entries(seen)) {
    const mac = (v.mac || "").toLowerCase(), vips = v.ips || [];
    if ((mac && macs.has(mac)) || vips.some((ip) => ips.has(ip))) continue;
    const ip = vips[vips.length - 1] || (/^\d+\.\d+\.\d+\.\d+$/.test(k) ? k : "");
    if (!ip) continue;
    ips.add(ip); if (mac) macs.add(mac);
    rows.push({ ip, name: v.name || v.hostname || S.snap.raw?.inventory_ips?.[ip] || HOST_NAME_BY_IP()[ip] || "", mac: v.mac || "", oui: v.oui || "", hostname: v.hostname || "",
      known: !!v.known, zone: zoneOf(ip), cls: deviceClass(ip, v.mac), total: 0, sent: 0, recv: 0, conns: 0, ext_peers: 0, ext_out: 0, peers: 0, rejected: 0, dnsq: 0, nx: 0,
      findings: 0, worst: "", note: "", hosts: S.idx.ipHosts[ip] || [], first: v.first_seen || "", last: v.last_seen || "", active: false });
  }
  return rows;
}
V.devices = (el) => {
  const rows = allHostRows(), act = rows.filter((r) => r.active).length;
  el.innerHTML = `<h1>Hosts</h1><div class="sub">${rows.length} internal hosts ever seen, ${act} with traffic in this time range. Click a row for full detail.</div>` +
    kpis([["Known", `<a href="#/devices?known=true">${rows.filter((r) => r.known).length}</a>`, "good"], ["Unknown", `<a href="#/devices?known=false">${rows.filter((r) => !r.known).length}</a>`, rows.some((r) => !r.known) ? "warn" : ""],
      ["New in this range", (S.snap.analysis?.new_devices || []).length], ["With high findings", `<a href="#/devices?severity=high">${rows.filter((r) => r.worst === "high").length}</a>`, "bad"]]);
  el.appendChild(card(`All hosts (${rows.length})`, table("devs", [
    { k: "name", t: "Name", fmt: (v, r) => `<a href="#/device/${r.ip}">${esc(v || "(unnamed)")}</a>${r.known ? "" : ' <span class="badge sev-medium">unknown</span>'}${r.hosts.length ? ' <span class="badge sev-info">agent</span>' : ""}${r.active ? "" : ' <span class="badge muted" title="No traffic in this time range">not in range</span>'}` },
    { k: "ip", t: "IP", cls: "mono", sort: (r) => ip2n(r.ip) }, { k: "mac", t: "MAC", cls: "mono" }, { k: "oui", t: "Vendor", cls: "small" },
    { k: "zone", t: "Zone" }, { k: "cls", t: "Class" },
    { k: "total", t: "Total", num: true, bar: true, fmt: fb }, { k: "sent", t: "Sent", num: true, fmt: fb }, { k: "recv", t: "Recv", num: true, fmt: fb },
    { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "ext_peers", t: "Ext peers", num: true, fmt: fn }, { k: "dnsq", t: "DNS q", num: true, fmt: fn },
    { k: "findings", t: "Findings", num: true, fmt: (v, r) => (v ? `${v} ${badge(r.worst)}` : "") , sort: (r) => r.findings * 10 + (5 - sevRank(r.worst)) },
    { k: "last", t: "Last seen", fmt: (v) => ft(v), sort: (r) => (r.last ? new Date(r.last).getTime() : 0) },
  ], rows, { sort: "total", onclick: (r) => go("device/" + r.ip), urlFilter: DEV_FILTERS })));
  const nd = S.snap.analysis?.new_devices || [], ud = S.snap.analysis?.unknown_devices || [];
  el.appendChild(grid("g2",
    card("New devices (first ever seen in this time range)", table(null, [{ k: "ip", t: "Device", fmt: (v) => ipLink(v) }, { k: "mac", t: "MAC", cls: "mono" }, { k: "hostname", t: "Hostname" }, { k: "first_seen", t: "First seen", fmt: ft }, { k: "total", t: "Bytes", num: true, fmt: fb }], nd, { search: false })),
    card("Unknown devices (not in inventory)", table(null, [{ k: "ip", t: "Device", fmt: (v) => ipLink(v) }, { k: "total", t: "Bytes", num: true, fmt: fb }, { k: "ext_peers", t: "Ext peers", num: true, fmt: fn }], ud, { search: false }))));
};

/* ----- Device detail ----- */
V.device = (el, ip) => {
  const raw = S.snap.raw, d = raw.devices?.[ip];
  if (!d) { el.innerHTML = `<h1>${esc(ip)}</h1><div class="empty">Not present in this time range.</div>`; return; }
  const r = S.idx.byIp[ip], an = S.snap.analysis || {}, tr = S.snap.triage || {}, seen = S.idx.seenByIp[ip] || {};
  const findings = baseFind(an).filter((f) => f.device === ip);
  el.innerHTML = `<div class="crumbs"><a href="#/devices">Devices</a> › ${esc(ip)}</div><h1>${esc(r.name || ip)} ${r.known ? badge("known") : '<span class="badge sev-medium">unknown</span>'} ${r.worst ? badge(r.worst) : ""}</h1>`;
  const id = card("Identity", `<div class="idgrid">
    <span class="k">IP</span><span class="mono">${esc(ip)}</span><span class="k">MAC</span><span class="mono">${esc(r.mac || "—")}</span>
    <span class="k">Vendor (OUI)</span><span>${esc(r.oui || "—")}</span><span class="k">Hostname</span><span>${esc(r.hostname || "—")}</span>
    <span class="k">Zone / class</span><span>${esc(r.zone)} / ${esc(r.cls || "—")}</span><span class="k">Inventory name</span><span>${esc(raw.inventory_ips?.[ip] || "—")}</span>
    <span class="k">First seen</span><span>${ft(seen.first_seen || d.zeek_first_seen)}</span><span class="k">Last seen</span><span>${ft(seen.last_seen)}</span>
    <span class="k">Days seen</span><span>${esc(seen.days_seen ?? "—")}</span><span class="k">Other IPs</span><span>${esc((seen.ips || []).filter((x) => x !== ip).join(", ") || "—")}</span>
    <span class="k">Elastic agent</span><span>${r.hosts.length ? r.hosts.map(hostLink).join(", ") : "—"}</span></div>
    ${r.note ? `<div class="note">${trFlare()} ${linkifyIps(r.note)}</div>` : ""}`);
  el.appendChild(id);
  el.appendChild(kbCard([r.mac && "mac:" + String(r.mac).toLowerCase(), "ip:" + ip, ...r.hosts.map((h) => "host:" + String(h).toLowerCase().split(".")[0])], r.mac ? "mac:" + String(r.mac).toLowerCase() : "ip:" + ip));
  el.insertAdjacentHTML("beforeend", kpis([["Total", fb(d.total_bytes)], ["Sent", fb(d.total_sent)], ["Received", fb(d.total_recv)], ["Out conns", fn(d.orig_conns)], ["In conns", fn(d.resp_conns)],
    ["Peers", fn(d.peers)], ["Internet peers", fn(d.ext_peers)], ["Internet up", fb(d.ext_out_bytes)], ["Internet down", fb(d.ext_in_bytes)], ["Rejected", fn(d.rejected_conns), d.rejected_conns > 1000 ? "warn" : ""],
    ["Inbound ext sources", fn(d.inbound_ext_sources), d.inbound_ext_sources ? "warn" : ""], ["DNS queries", fn(d.dns?.queries)], ["NXDOMAIN", fn(d.dns?.nxdomain)], ["Capture loss", fb(d.missed_bytes)]]));
  const rk = (S.risk?.hosts || []).find((h) => h.ip === ip);
  if (rk) el.appendChild(riskCard(rk));
  const devIss = (S.issues?.open || []).filter((x) => x.ip === ip || (r.mac && x.dev === r.mac));
  const DI = ackSplit("issue", devIss, "dev-iss");
  if (devIss.length) el.appendChild(card(`Open issues to fix (${DI.open.length}) · <a href="#/issues">all</a>${DI.toggle}`, issueTable(DI.show, { short: true })));
  if (findings.length) {
    const DF = ackSplit("finding", findings, "dev-find");
    const c = card(`Findings (${DF.open.length})${DF.toggle}`, DF.show.length ? table(null, [ackCol("finding", (x) => `${x.kind}: ${x.detail}`), askPivCol("baseline finding", (x) => `${x.kind}: ${x.detail}`, "baseline finding"), { k: "severity", t: "Severity", fmt: badge, sort: (x) => sevRank(x.severity) }, { k: "kind", t: "Kind" }, { k: "detail", t: "Detail", fmt: linkifyIps }, { k: "last_seen", t: "Last seen", fmt: ft }], DF.show, { sort: "severity", dir: 1, search: false, rowClass: ackRowCls("finding") }) : "");
    el.appendChild(c);
  }
  const hrs = hourLabels();
  el.appendChild(grid("g2",
    chartCard("Activity by hour", { type: "bar", data: { labels: hrs.map((h) => h + ":00"), datasets: [
      { label: "bytes", data: hrs.map((h) => d.hourly_bytes?.[h] || 0), backgroundColor: PALETTE[0], yAxisID: "y" },
      { type: "line", label: "conns", data: hrs.map((h) => d.hourly_conns?.[h] || 0), borderColor: PALETTE[2], yAxisID: "y1", tension: 0.3 }] },
      options: { scales: { y: bytesAxis, y1: { position: "right", grid: { display: false } } }, plugins: { tooltip: { callbacks: { label: (c) => c.dataset.label === "bytes" ? "bytes: " + fb(c.parsed.y) : "conns: " + fn(c.parsed.y) } } } } }),
    historyChartForDevice(ip, r.mac)));
  el.appendChild(grid("g3",
    chartCard("Internet traffic by country <span class=\"muted small\">· click: all devices to it</span>", doughnutCfg(d.countries, { bytes: true, onClick: (l) => drill("devices", { country: l }) })),
    chartCard("By ASN", (() => { const a = sortDesc(d.asns); return barCfg(a.map((x) => x[0]), a.map((x) => x[1]), { bytes: true, color: PALETTE[4], onClick: (i) => drill("devices", { asn: a[i][0] }) }); })()),
    chartCard("By protocol / service", doughnutCfg(d.protocols, { bytes: true, onClick: (l) => drill("devices", { proto: l }) }))));
  el.appendChild(grid("g3",
    card("Top destinations", kvTable(d.top_dst, "Destination", "Bytes", fb, (k) => ipLink(k))),
    card("Remote ports (bytes)", kvTable(d.ports, "Port", "Bytes", fb)),
    card("Internet dest ports (conns)", kvTable(d.ext_dports, "Port", "Conns"))));
  el.appendChild(grid("g2",
    card("Outbound by destination port", table(null, [{ k: "p", t: "Port/proto" }, { k: "service", t: "Service" }, { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "ext_conns", t: "Internet", num: true, fmt: fn }, { k: "bytes", t: "Bytes", num: true, bar: true, fmt: fb }],
      entries(d.dports_out).map(([p, v]) => ({ p, ...v })), { sort: "conns", short: true })),
    card("Outbound by service", table(null, [{ k: "s", t: "Service" }, { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "bytes", t: "Bytes", num: true, bar: true, fmt: fb }],
      entries(d.services_out).map(([s, v]) => ({ s, ...v })), { sort: "bytes", short: true, search: false }))));
  if (d.resp_conns != null) el.appendChild(card("Served / listening ports (inbound)", `<div class="small muted" style="margin-bottom:6px">Inbound conns ${fn(d.resp_conns)} from ${fn(d.resp_sources)} sources · ${fb(d.resp_in_bytes)} in / ${fb(d.resp_out_bytes)} out · internet-exposed ports: ${esc((d.inbound_ext_ports || []).join(", ") || "none")}</div>`))
    .appendChild(table(null, [{ k: "p", t: "Port/proto" }, { k: "service", t: "Service" }, { k: "conns", t: "Conns", num: true, bar: true, fmt: fn }, { k: "sources", t: "Sources", num: true, fmt: fn }, { k: "ext_conns", t: "From internet", num: true, fmt: (v) => (v ? `<b style="color:var(--warn)">${fn(v)}</b>` : "0") }],
      entries(d.served_ports).map(([p, v]) => ({ p, ...v })), { sort: "conns", short: true, search: false }));
  // DNS
  const dns = d.dns || {};
  if (dns.queries) {
    const c = card("DNS", kpis([["Queries", fn(dns.queries)], ["Unique names", fn(dns.unique_names)], ["Unique domains", fn(dns.unique_domains)], ["NXDOMAIN", fn(dns.nxdomain)], ["SERVFAIL", fn(dns.servfail)], ["Avg name len", (+dns.avg_len || 0).toFixed(1)]]), "span");
    el.appendChild(c);
    el.appendChild(grid("g3", card("Top domains", kvTable(dns.top_domains, "Domain", "Queries", fn, domFmt)), card("NXDOMAIN domains", kvTable(dns.nx_domains, "Domain", "Queries", fn, domFmt)),
      chartCard("Query types", doughnutCfg(dns.qtypes, { onClick: (l) => drill("devices", { qtype: l }) }))));
    el.appendChild(grid("g3", card("Resolvers used", kvTable(dns.resolvers, "Resolver", "Queries", fn, (k) => ipLink(k))), card("TLDs", kvTable(dns.tlds, "TLD", "Queries")),
      card("Other DNS signals", `<div class="idgrid"><span class="k">External resolvers</span><span>${esc(Object.keys(dns.external_resolvers || {}).join(", ") || "none")}</span>
        <span class="k">DoH</span><span>${esc(JSON.stringify(dns.doh ?? "none"))}</span><span class="k">mDNS</span><span>${esc(JSON.stringify(dns.mdns ?? "none"))}</span>
        <span class="k">Max name len</span><span>${esc(dns.max_len)}</span><span class="k">Long names</span><span class="mono small">${esc(JSON.stringify(dns.long_names || []).slice(0, 600))}</span>
        <span class="k">Subdomain-heavy</span><span class="mono small">${esc(JSON.stringify(dns.subdomain_heavy || {}).slice(0, 600))}</span></div>`)));
  }
  // TLS / IoT
  const tls = raw.tls?.devices?.[ip], iot = raw.iot_dest?.[ip];
  if (tls || iot) el.appendChild(grid("g3",
    tls?.ja3 && card("TLS client fingerprints (JA3) · <a href=\"#/tls\">all</a>", kvTable(tls.ja3, "JA3", "Conns", fn, (k) => { const m = (S.snap.raw.tls?.malicious_ja3 || []).find((x) => x.ja3 === k); const j = (S.snap.raw.tls?.ja3 || []).find((x) => x.ja3 === k); return `<a href="#/threatintel?q=${k}" class="mono small">${esc(k)}</a>${m ? ' <span class="badge sev-high">SSLBL</span>' : ""}${j ? `<br><span class="muted small">${j.clients} device(s) · ${esc((j.servers || []).slice(0, 2).join(", "))}</span>` : ""}`; })),
    tls && card("TLS client fingerprints (JA4)", kvTable(tls.ja4, "JA4", "Conns", fn, (k) => `<span class="mono">${esc(k)}</span>`)),
    tls && chartCard("TLS versions", doughnutCfg(tls.versions, { onClick: (l) => drill("devices", { tls: l }) })),
    tls && (tls.bad_certs || []).length && card("Bad certificates", `<pre>${esc(JSON.stringify(tls.bad_certs, null, 1))}</pre>`),
    iot && card("IoT: domains contacted", kvTable(iot.domains, "Domain", "Conns", fn, domFmt)),
    iot && card("IoT: SNI", kvTable(iot.sni, "SNI", "Conns")),
    iot && card("IoT: ASNs", kvTable(iot.asns, "ASN", "Bytes", fb))));
  const dcerts = (S.snap.raw.tls?.certs || []).filter((c) => c.clients?.[ip]);
  if (dcerts.length) el.appendChild(card(`Certificates this device received (${dcerts.length}) · <a href="#/tls">all</a>`, table(null, [{ k: "flags", t: "Flags", fmt: (v, c) => certFlags(c), sort: (c) => -c.flags.length }, { k: "subject", t: "Subject", fmt: (v) => esc(certCN(v)) }, { k: "issuer", t: "Issuer", cls: "small", fmt: (v) => esc(certCN(v)) }, { k: "days_left", t: "Days left", num: true }, { k: "_n", t: "Times", num: true, fmt: (v, c) => fn(c.clients[ip]), sort: (c) => c.clients[ip] }], dcerts, { sort: "flags", dir: 1, short: true, search: dcerts.length > 8 })));
  // internal flows
  const flows = raw.internal?.flows || [];
  const fout = flows.filter((f) => f.src === ip), fin = flows.filter((f) => f.dst === ip);
  const fcols = (k) => [{ k, t: k === "dst" ? "To" : "From", fmt: (v) => ipLink(v) }, { k: "port", t: "Port", num: true }, { k: "proto", t: "Proto" }, { k: "service", t: "Svc" },
    { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "answered", t: "Answered", num: true, fmt: fn }, { k: "bytes", t: "Bytes", num: true, bar: true, fmt: fb }];
  el.insertAdjacentHTML("beforeend", `<div style="margin:4px 0 10px"><a href="#/lateral/${encodeURIComponent(ip)}">View this host on the lateral-movement graph →</a></div>`);
  el.appendChild(grid("g2", card(`Internal flows out (${fout.length})`, table(null, fcols("dst"), fout, { sort: "conns", short: true })), card(`Internal flows in (${fin.length})`, table(null, fcols("src"), fin, { sort: "conns", short: true }))));
  // security context
  const sigs = (raw.alerts?.signatures || []).filter((s) => s.src?.[ip] || s.dst?.[ip]).map((s) => ({ ...s, role: s.src?.[ip] ? "src" : "dst", here: s.src?.[ip] || s.dst?.[ip] }));
  const beacons = (raw.beacons?.candidates || []).filter((b) => b.src === ip);
  const viol = (an.violations || []).filter((v) => v.src === ip || v.dst === ip);
  const ti = (raw.threat_intel?.ip_hits_in || []).filter((t) => t.targets?.[ip]).concat((raw.threat_intel?.ip_hits_out || []).filter((t) => JSON.stringify(t).includes('"' + ip + '"')));
  const files = (raw.files?.files || []).filter((f) => f.receiver === ip || f.sender === ip);
  const sw = (raw.files?.software || []).filter((s) => s.ip === ip);
  const weird = (raw.weird || []).filter((w) => w.src?.[ip]).map((w) => ({ name: w.name, count: w.src[ip] }));
  const tunAllD = (raw.dns_tunnel || []).filter((t) => t.sources?.[ip]), DTD = ackSplit("dnstunnel", tunAllD, "dev-dnstun"), tun = DTD.show;
  const sec = [];
  if (sigs.length) sec.push(card(`IDS alerts (${sigs.length})`, table(null, [{ k: "name", t: "Signature" }, { k: "severity", t: "Sev", num: true }, vdCol((x) => x.name && `ids|${x.name}`), { k: "role", t: "Role" }, { k: "here", t: "Hits", num: true, fmt: fn }, { k: "last", t: "Last", fmt: ft }], sigs, { sort: "here", short: true })));
  if (viol.length) sec.push(card(`Segmentation violations (${viol.length})`, table(null, [{ k: "severity", t: "Sev", fmt: badge }, { k: "src", t: "Src", fmt: (v) => ipLink(v) }, { k: "dst", t: "Dst", fmt: (v) => ipLink(v) }, { k: "port", t: "Port" }, { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "reason", t: "Reason", cls: "small" }], viol, { search: false })));
  if (beacons.length) { const BD = ackSplit("beacon", beacons, "dev-beacon"); sec.push(card(`Beacon candidates (${BD.open.length} open of ${beacons.length})${BD.toggle}`, table(null, [ackCol("beacon", (b) => `${b.src} → ${b.dst}:${b.port} every ${b.interval_s}s`), { k: "_piv", t: "", cls: "askcell", fmt: (v, b) => pivBtn("beacon", b) }, { k: "dst", t: "Dst", fmt: (v, b) => `${esc(v)} <span class="muted small">${esc(b.name || "")}</span>` }, { k: "port", t: "Port" }, { k: "interval_s", t: "Interval s", num: true }, { k: "jitter_s", t: "Jitter s", num: true }, { k: "conns", t: "Conns", num: true }, { k: "score", t: "Score", num: true }], BD.show, { sort: "score", search: false, rowClass: ackRowCls("beacon") }))); }
  if (ti.length) sec.push(card("Threat-intel matches", `<pre>${esc(JSON.stringify(ti, null, 1))}</pre>`));
  if (tunAllD.length) sec.push(card(`DNS-tunnel scoring${DTD.toggle}`, table(null, [ackCol("dnstunnel", (x) => `DNS tunnel score: ${x.domain}`), { k: "domain", t: "Domain" }, { k: "score", t: "Score", num: true }, { k: "queries", t: "Queries", num: true }, { k: "unique_subdomains", t: "Uniq subs", num: true }, { k: "entropy", t: "Entropy", num: true }, pivCol("DNS-tunnel domain")], tun, { sort: "score", search: false, rowClass: ackRowCls("dnstunnel") })));
  if (files.length) sec.push(card(`Files transferred (${files.length})`, table(null, [{ k: "time", t: "Time", fmt: ft }, { k: "mime", t: "MIME" }, { k: "size", t: "Size", num: true, fmt: fb }, { k: "host", t: "Host" }, { k: "exec", t: "Exec", fmt: (v) => (v ? badge("high") : "") }, { k: "mhr_detect_pct", t: "MHR %", num: true }], files, { short: true })));
  if (sw.length) sec.push(card(`Software observed (${sw.length})`, table(null, [{ k: "name", t: "Name" }, { k: "version", t: "Version" }, { k: "type", t: "Type", cls: "small" }, { k: "unparsed", t: "Raw", cls: "small mono" }], sw, { short: true })));
  if (weird.length) sec.push(card("Zeek weird", kvTable(Object.fromEntries(weird.map((w) => [w.name, w.count])), "Name", "Count")));
  if (sec.length) { el.insertAdjacentHTML("beforeend", "<h3>Security context</h3>"); el.appendChild(grid("g2", ...sec)); }
  // endpoint telemetry
  for (const h of r.hosts) { el.insertAdjacentHTML("beforeend", `<h3>Endpoint telemetry · ${hostLink(h)}</h3>`); endpointSections(el, h); }
  const det = document.createElement("details"); det.innerHTML = `<summary>Raw JSON for this device</summary><pre>${esc(JSON.stringify({ device: d, tls, iot, registry: seen }, null, 1))}</pre>`; el.appendChild(det);
};

function historyChartForDevice(ip, mac) {
  const pts = S.hist.map((h) => ({ t: h.generated, d: h.devices?.[mac] || h.devices?.[ip] || Object.values(h.devices || {}).find((x) => x.ip === ip) })).filter((p) => p.d);
  if (!pts.length) return card("Across snapshots", `<div class="empty">No baseline history for this device yet.</div>`);
  return chartCard("Across snapshots (24h windows)", { type: "line", data: { labels: pts.map((p) => ft(p.t)), datasets: [
    { label: "sent", data: pts.map((p) => p.d.sent), borderColor: PALETTE[1], tension: 0.3 }, { label: "received", data: pts.map((p) => p.d.recv), borderColor: PALETTE[0], tension: 0.3 },
    { label: "internet up", data: pts.map((p) => p.d.ext_out), borderColor: PALETTE[3], borderDash: [4, 3], tension: 0.3 }] },
    options: { scales: { y: bytesAxis }, plugins: { tooltip: bytesTip } } });
}

/* ----- Endpoints ----- */
function endpointHosts() {
  const H = S.snap.raw.hosts || {}; const s = new Set();
  (H.fleet || []).forEach((f) => s.add(f.host)); Object.keys(H.telemetry || {}).forEach((h) => s.add(h)); Object.keys(H.syslog || {}).forEach((h) => s.add(h));
  return [...s];
}
function hostMatch(h, name) { const a = String(h || "").toLowerCase(), b = String(name || "").toLowerCase(); return a === b || a.split(".")[0] === b.split(".")[0]; }
V.endpoints = (el, arg) => {
  const H = S.snap.raw.hosts || {};
  const hq = new URLSearchParams(location.hash.split("?")[1] || "").get("host"); if (hq !== null) EP.host = hq; else if (!arg) EP.host = "";
  const kpiLink = (kind, v) => `<a href="#/endpoints/${kind}?host=" title="Click for details">${v} <span style="font-size:13px">›</span></a>`;
  el.innerHTML = `<h1>Endpoints</h1><div class="sub">Elastic Agent / Security Onion host telemetry (window ${ft(S.range.start)} – ${ft(S.range.end)}). Click a host for detail.</div>`;
  const hf = H.findings || [];
  const HF = ackSplit("host", hf, "ep-find"), hfo = HF.open;
  el.insertAdjacentHTML("beforeend", kpis([["Agents", (H.fleet || []).length], ["Open host findings", `<a href="#/security?to=sec-hostfind" title="Listed on Posture">${hfo.length} <span style="font-size:13px">›</span></a>`, hfo.length ? "warn" : "good"], ["Investigate (open)", `<a href="#/security?hpri=Investigate&hstate=open&to=sec-hostfind" title="Open Investigate-priority host findings on Posture">${hfo.filter((f) => /investigate/i.test(f.priority)).length} <span style="font-size:13px">›</span></a>`, "bad"], ["Checked off", `<a href="#/security?hstate=checked&to=sec-hostfind" title="Checked-off host findings on Posture">${HF.done.length} <span style="font-size:13px">›</span></a>`],
    ["Auth failures", kpiLink("authfail", (H.auth?.failures || []).reduce((s, f) => s + (f.count || 0), 0))], ["sudo events", kpiLink("sudo", (H.auth?.sudo || []).reduce((s, f) => s + (f.count || 0), 0))],
    ["Defend failures", kpiLink("defend", (H.defend || []).filter((d) => d.status !== "success").length), (H.defend || []).some((d) => d.status !== "success") ? "bad" : "good"]]));
  if (EP_KINDS[arg]) epDrill(arg, el);
  el.appendChild(card("Fleet", fleetTable()));
  el.appendChild(vrEndpointsCard());
  const hosts = endpointHosts();
  const rows = hosts.map((h) => ({ host: h, ip: S.idx.hostIp[h] || "", findings: hfo.filter((f) => f.text?.toLowerCase().includes(h.toLowerCase()) || f.key?.toLowerCase().includes(h.toLowerCase())).length,
    syslog: entries(H.syslog?.[h]).reduce((s, [, v]) => s + (v.count || 0), 0), events: entries(H.telemetry?.[h]).reduce((s, [, v]) => s + (v.count || 0), 0), exec: H.exec_counts?.[h] ?? "" }));
  el.appendChild(grid("g2",
    card("Hosts", table(null, [{ k: "host", t: "Host", fmt: hostLink }, { k: "ip", t: "Network device", fmt: (v) => ipLink(v) }, { k: "findings", t: "Findings", num: true }, { k: "events", t: "Telemetry docs", num: true, bar: true, fmt: fn }, { k: "syslog", t: "Notable syslog", num: true, fmt: fn }, { k: "exec", t: "Execs", num: true }], rows, { sort: "findings", search: false, onclick: (r) => go("endpoint/" + r.host) })),
    chartCard("Telemetry volume by host", barCfg(rows.map((r) => r.host), rows.map((r) => r.events), { onClick: (i) => go("endpoint/" + rows[i].host) }))));
};
V.endpoint = (el, h) => {
  const ip = S.idx.hostIp[h];
  el.innerHTML = `<div class="crumbs"><a href="#/endpoints">Endpoints</a> › ${esc(h)}</div><h1>${esc(h)}</h1>${ip ? `<div class="sub">Network device: ${ipLink(ip)}</div>` : ""}`;
  const rk = (S.risk?.hosts || []).find((x) => (ip && x.ip === ip) || (!x.ip && hostMatch(x.id, h)));
  if (rk) el.appendChild(riskCard(rk));
  const emac = ip && S.idx.byIp[ip]?.mac ? "mac:" + String(S.idx.byIp[ip].mac).toLowerCase() : "";
  el.appendChild(kbCard(["host:" + String(h).toLowerCase().split(".")[0], emac, ip && "ip:" + ip], "host:" + String(h).toLowerCase().split(".")[0]));
  endpointSections(el, h);
};
function endpointSections(el, h) {
  const H = S.snap.raw.hosts || {};
  const f = (H.fleet || []).find((x) => hostMatch(x.host, h));
  const hf = (H.findings || []).filter((x) => (x.text + x.key).toLowerCase().includes(h.toLowerCase()));
  const cards = [];
  if (f) cards.push(card("Agent", `<div class="idgrid"><span class="k">Status</span><span>${badge(f.status)}</span><span class="k">Last check-in</span><span>${ft(f.last_checkin)} (${esc(f.minutes_since_checkin)} min)</span>
    <span class="k">Version</span><span>${esc(f.version)}</span><span class="k">Policy</span><span>${esc(f.policy)}</span><span class="k">Unhealthy reason</span><span>${esc(f.unhealthy_reason || "—")}</span>
    <span class="k">Bad components</span><span class="mono small">${esc(JSON.stringify(f.bad_components || []))}</span></div>`));
  const tel = H.telemetry?.[h];
  if (tel) cards.push(card("Telemetry streams", table(null, [{ k: "s", t: "Dataset" }, { k: "count", t: "Docs", num: true, bar: true, fmt: fn }, { k: "prev_window", t: "Prev window", num: true, fmt: fn }, { k: "last", t: "Last", fmt: ft }], entries(tel).map(([s, v]) => ({ s, ...v })), { sort: "count", search: false })));
  const dfd = (H.defend || []).filter((x) => hostMatch(x.host, h));
  for (const x of dfd) cards.push(card("Elastic Defend" + ` <a class="small" href="#/endpoints/defend?host=${encodeURIComponent(h)}">details ›</a>`, `<div>${badge(x.status)} at ${ft(x.at)}</div><div class="chips" style="margin:8px 0">${(x.failed_protections || []).map((p) => `<span class="chip">${esc(p)}</span>`).join("")}</div>` +
    (x.problems || []).map((p) => `<div class="small">${badge(p.status)} <b>${esc(p.action)}</b> — ${esc(p.message)}</div>`).join("")));
  if (hf.length) { const EF = ackSplit("host", hf, "epd-find-" + h);
    cards.push(card(`Findings (${EF.open.length} open)${EF.toggle}`, EF.show.length ? table(null, [ackCol("host", (x) => x.text), askPivCol("host finding", (x) => x.text, "host finding"), { k: "priority", t: "Priority", fmt: badge, sort: (x) => sevRank(x.priority) }, { k: "text", t: "Finding", fmt: linkifyIps }, { k: "last_seen", t: "Last seen", fmt: ft }], EF.show, { sort: "priority", dir: 1, short: true, rowClass: ackRowCls("host") }) : `<div class="empty">All findings for this host checked off.</div>`)); }
  const sl = H.syslog?.[h];
  if (sl) cards.push(card("Notable syslog", table(null, [{ k: "cat", t: "Category" }, { k: "sev", t: "Sev", fmt: badge }, { k: "count", t: "Count", num: true, fmt: fn }, { k: "last", t: "Last", fmt: ft }, { k: "sample", t: "Sample", cls: "mono small" }], entries(sl).map(([cat, v]) => ({ cat, ...v })), { sort: "count", search: false })));
  const au = H.auth || {};
  const logins = (au.logins || []).filter((x) => hostMatch(x.host, h)), fails = (au.failures || []).filter((x) => hostMatch(x.host, h)), sudo = (au.sudo || []).filter((x) => hostMatch(x.host, h));
  if (logins.length) cards.push(card("Logins", table(null, [{ k: "user", t: "User" }, { k: "src", t: "From", fmt: (v, r) => (zoneOf(v) && zoneOf(v) !== "internet" ? ipLink(v) : esc(v)) }, { k: "via", t: "Via" }, { k: "outcome", t: "Outcome", fmt: badge }, { k: "count", t: "Count", num: true }, { k: "last", t: "Last", fmt: ft }], logins, { search: false })));
  const more = (k) => ` <a class="small" href="#/endpoints/${k}?host=${encodeURIComponent(h)}">details ›</a>`;
  if (fails.length) cards.push(card("Auth failures" + more("authfail"), fails.map((x) => `<div class="idgrid"><span class="k">Count</span><span>${fn(x.count)}</span><span class="k">Sources</span><span>${entries(x.sources).map(([k, v]) => (k === "local" ? "local" : ipLink(k)) + " ×" + v).join(", ")}</span><span class="k">Users</span><span>${esc(entries(x.users).map(([k, v]) => k + " ×" + v).join(", "))}</span><span class="k">Processes</span><span>${esc(entries(x.processes).map(([k, v]) => k + " ×" + v).join(", "))}</span></div>`).join("<hr>")));
  if (sudo.length) cards.push(card("sudo" + more("sudo"), table(null, [{ k: "user", t: "User" }, { k: "as", t: "As" }, { k: "command", t: "Command", cls: "mono small" }, { k: "count", t: "Count", num: true }, { k: "error", t: "Error", cls: "small" }, { k: "last", t: "Last", fmt: ft }], sudo, { sort: "count", short: true })));
  const net = H.network?.hosts?.[h];
  if (net) cards.push(card("Network connections by process", table(null, [{ k: "proc", t: "Process", cls: "mono small" }, { k: "events", t: "Events", num: true, bar: true, fmt: fn }, { k: "ndst", t: "Destinations", num: true }, { k: "dsts", t: "Sample destinations", cls: "small", fmt: (v) => v.slice(0, 8).map((x) => ipLink(x, false)).join(", ") + (v.length > 8 ? " …" : "") }],
    entries(net).map(([proc, v]) => ({ proc, events: v.events, dsts: v.dst || [], ndst: (v.dst || []).length })), { sort: "events" }), "span"));
  const hs = S.reg.hosts_seen?.[h];
  if (hs) for (const [k, v] of entries(hs)) if (v && typeof v === "object") cards.push(card(`Baseline: ${esc(k)} (${Object.keys(v).length})`, table(null, [{ k: "x", t: k, cls: "mono small" }, { k: "d", t: "First seen" }], entries(v).map(([x, d]) => ({ x, d: typeof d === "object" ? JSON.stringify(d) : d })), { sort: "d", short: true })));
  if (!cards.length) cards.push(card("", `<div class="empty">No endpoint telemetry for ${esc(h)} in this time range.</div>`));
  el.appendChild(grid("g2", ...cards));
}

/* ----- Risk ranking ----- */
const RISK_COMP = [["exposure", "Exposure", 25, PALETTE[3]], ["weaknesses", "Weaknesses", 30, PALETTE[2]], ["threat", "Threat activity", 25, PALETTE[4]], ["reach", "Lateral reach", 10, PALETTE[5]], ["visibility", "Visibility gaps", 10, PALETTE[14]]];
const riskCls = (s) => (s >= 40 ? "sev-high" : s >= 20 ? "sev-medium" : s >= 8 ? "sev-low" : "sev-unknown");
const riskBadge = (s) => `<span class="badge ${riskCls(s)}">${(+s).toFixed(0)}</span>`;
function riskHostLink(h) {
  if (h.k8s) return `<a href="#/k8spod/${encodeURIComponent(h.k8s.ns)}/${encodeURIComponent(h.k8s.name)}?cluster=${encodeURIComponent(h.k8s.cluster)}${/^(deployment|statefulset|daemonset|cronjob|job)$/i.test(h.k8s.kind || "") ? "&owner=" + String(h.k8s.kind).toLowerCase() : ""}" title="${esc(h.k8s.kind)} · ${h.k8s.pods} pod(s) · ${esc(h.k8s.images.join(", "))}">${esc(h.name)}</a>`;
  if (h.ip && S.snap?.raw?.devices?.[h.ip]) return `<a href="#/device/${encodeURIComponent(h.ip)}">${esc(h.name)}</a>`;
  const eh = endpointHosts().find((x) => hostMatch(x, h.id));
  return eh ? hostLink(eh) : esc(h.name);
}
// 👑 Crown jewel on a host's risk card (admin): a pinned note flagged crown_jewel on the device (impact 5 in risk scoring).
const isJewel = (ip) => (S.reg?.flags?.crown_jewel || []).includes(ip);
function jewelCtl(rk) {
  if (!rk.ip) return "";
  const on = isJewel(rk.ip);
  if (!isAdmin() && S.me.role !== "defender") return on ? `<span class="badge sev-info" title="Crown jewel: maximum impact in risk scoring">👑 Crown jewel</span>` : "";
  return on ? `<span class="badge sev-info" title="Crown jewel: maximum impact in risk scoring (a pinned note)">👑 Crown jewel</span> <button type="button" class="jewel-btn" data-ip="${esc(rk.ip)}" data-act="off" title="Remove the crown-jewel note">Remove</button>`
    : `<button type="button" class="jewel-btn" data-ip="${esc(rk.ip)}" data-act="on" title="Mark as a crown jewel: impact 5 in risk scoring (saved as a pinned note)">👑 Make crown jewel</button>`;
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest(".jewel-btn"); if (!b) return;
  e.preventDefault(); const ip = b.dataset.ip, mac = S.snap?.raw?.devices?.[ip]?.mac || S.idx?.byIp?.[ip]?.mac;
  try {
    if (b.dataset.act === "on") {
      const why = prompt(`Why is ${ip} a crown jewel? (e.g. stores all network data, holds admin credentials)`); if (!why || !why.trim()) return;
      b.disabled = true; b.textContent = "Saving… (rescoring risk)";
      await apiPost("/api/kb/host", { action: "add", subject: "ip:" + ip, category: "risk", text: "Crown jewel: " + why.trim(), flag: "crown_jewel" });
    } else {
      if (!confirm(`Remove ${ip} as a crown jewel? Its impact goes back to what its zone / device class gives.`)) return;
      b.disabled = true; b.textContent = "Removing… (rescoring risk)";
      const subs = ["ip:" + ip, mac && "mac:" + String(mac).toLowerCase()].filter(Boolean).join(",");
      const ns = ((await api("/api/kb/host?s=" + encodeURIComponent(subs))).notes || []).filter((n) => n.flag === "crown_jewel");
      for (const n of ns) await apiPost("/api/kb/host", { action: "delete", id: n.id });
    }
    const [reg, rsk] = await Promise.all([api("/api/registry"), api("/api/risk?id=" + encodeURIComponent(S.snap.id))]);
    S.reg = reg; S.risk = rsk; rerender();
  } catch (er) { b.disabled = false; alert(er.message); }
}, true);
function riskCard(rk) {
  const n = S.risk.hosts.length;
  return card(`Risk to the network: ${riskBadge(rk.score)} <span class="muted small">rank ${rk.rank} of ${n} · <a href="#/risk">all</a></span>`,
    `<div class="idgrid" style="margin-bottom:8px"><span class="k">Likelihood</span><span>${rk.likelihood} / 100</span><span class="k">Impact</span><span>${rk.impact} / 5 — ${esc(rk.impact_why)} ${jewelCtl(rk)}</span></div>` +
    RISK_COMP.map(([k, l, mx, c]) => `<div style="display:grid;grid-template-columns:120px 1fr 50px;gap:8px;align-items:center;font-size:12px"><span class="k">${l}</span><div class="bar"><span style="width:${(100 * (rk.components[k] || 0)) / mx}%;background:${c}"></span></div><span class="num">${rk.components[k] || 0}/${mx}</span></div>`).join("") +
    (rk.drivers.length ? `<h3>Why</h3><ul class="small" style="margin:0;padding-left:18px">${rk.drivers.map((d) => `<li><span class="chip">${esc(d.type)}</span> ${linkifyIps(d.text)}</li>`).join("")}</ul>` : ""));
}
V.risk = (el) => {
  const R = S.risk;
  el.innerHTML = `<h1>Risk ranking</h1><div class="sub">Hosts and vulnerabilities ranked by the risk they pose to the whole network. <b>Host risk</b> = likelihood (exposure, weaknesses from the fix list, threat activity, lateral reach, visibility gaps) × impact (how much a compromise would hurt the network). <b>Vulnerability risk</b> = severity × kind × exposure of the affected host × recurrence. Recomputed for whichever snapshot is selected.</div>`;
  if (!R) { el.insertAdjacentHTML("beforeend", `<div class="empty">Risk data unavailable.</div>`); return; }
  const HA = R.hosts, Vn = R.vulns, KV = R.k8s_vulns || [], nC = HA.filter((h) => h.k8s).length;
  const RT = [["all", "Hosts and containers"], ["hosts", "Hosts only"], ["containers", "Containers only"]];
  let rt = localStorage.getItem("risk.type") || "all";
  if (!nC) rt = "all";
  const H = HA.filter((h) => rt === "all" || (rt === "containers") === !!h.k8s);
  if (nC) {
    el.insertAdjacentHTML("beforeend", `<div style="margin:-4px 0 10px"><label class="small">Show <select id="risk-type">${RT.map(([v, t]) => `<option value="${v}" ${v === rt ? "selected" : ""}>${t}</option>`).join("")}</select></label>
      <span class="muted small">Containers are Kubernetes workloads (Deployment, StatefulSet, DaemonSet…), scored with the same model and ranked together with hosts.</span></div>`);
    el.querySelector("#risk-type").onchange = (e) => { localStorage.setItem("risk.type", e.target.value); V.risk(el); };
  }
  const top5 = H.slice(0, 5).reduce((s, h) => s + h.score, 0) / Math.max(1, Math.min(5, H.length));
  el.insertAdjacentHTML("beforeend", kpis([["Network risk index (top-5 avg)", top5.toFixed(0), top5 >= 40 ? "bad" : top5 >= 20 ? "warn" : "good"],
    ["High-risk hosts (≥40)", H.filter((h) => h.score >= 40).length, H.some((h) => h.score >= 40) ? "bad" : "good"], ["Medium-risk hosts (20–40)", H.filter((h) => h.score >= 20 && h.score < 40).length, "warn"],
    ["Hosts scored", HA.length - nC], ...(nC ? [["Containers scored", `<a href="#/k8s">${nC}</a>`], ["Container vulns (≥60)", KV.filter((v) => v.score >= 60).length, KV.some((v) => v.score >= 60) ? "bad" : "good"]] : []), ["Critical vulns (≥60)", Vn.filter((v) => v.score >= 60).length, Vn.some((v) => v.score >= 60) ? "bad" : "good"], ["Open vulns", Vn.length]]));
  const th = H.slice(0, 15);
  el.appendChild(grid("g2",
    chartCard((rt === "containers" ? "Top 15 containers" : rt === "hosts" ? "Top 15 hosts" : "Top 15 hosts and containers") + " — risk by component (impact-weighted, click to drill down)", { type: "bar", data: { labels: th.map((h) => h.name),
      datasets: RISK_COMP.map(([k, l, , c]) => ({ label: l, data: th.map((h) => +(((h.components[k] || 0) * h.impact) / 5).toFixed(1)), backgroundColor: c })) },
      options: { indexAxis: "y", scales: { x: { stacked: true, max: 100 }, y: { stacked: true, ticks: { autoSkip: false, font: { size: 11 } } } },
        onClick: (e, els) => { if (!els.length) return; const h = th[els[0].index]; location.hash = riskHostLink(h).match(/href="([^"]+)"/)?.[1] || "#/risk"; },
        onHover: (e, els) => (e.native.target.style.cursor = els.length ? "pointer" : "default") } }, "", "tall"),
    chartCard("Likelihood × impact (bubble size = open vulns)", { type: "bubble", data: { datasets: [{ label: "hosts", data: H.map((h) => ({ x: h.likelihood, y: h.impact + (Math.random() - 0.5) * 0.3, r: 4 + Math.min(14, 2 * h.vulns), h })),
      pointStyle: H.map((h) => (h.k8s ? "rectRot" : "circle")),
      backgroundColor: H.map((h) => (h.score >= 40 ? "#e06a5faa" : h.score >= 20 ? "#e1a948aa" : "#7fa8d988")) }] },
      options: { plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `${c.raw.h.k8s ? "container " : ""}${c.raw.h.name}: risk ${c.raw.h.score} (L ${c.raw.h.likelihood}, I ${c.raw.h.impact})` } } },
        scales: { x: { title: { display: true, text: "likelihood" }, min: 0, max: 100 }, y: { title: { display: true, text: "impact" }, min: 0.5, max: 5.5, ticks: { stepSize: 1 } } },
        onClick: (e, els) => { if (!els.length) return; const h = H[els[0].index]; location.hash = riskHostLink(h).match(/href="([^"]+)"/)?.[1] || "#/risk"; } } }, "", "tall")));
  el.appendChild(card(`${rt === "containers" ? "Containers" : rt === "hosts" || !nC ? "Hosts" : "Hosts and containers"} ranked by risk (${H.length})`, table(null, [
    askCol("risky host", (h) => h.k8s ? `Kubernetes ${h.k8s.kind} ${h.name} in cluster ${h.k8s.cluster}, risk ${h.score}` : `${h.name}${h.ip ? " (" + h.ip + ")" : ""}, risk ${h.score}`), { k: "rank", t: "#", num: true },
    { k: "name", t: "Host / container", fmt: (v, h) => riskHostLink(h) + (h.ip ? ` <span class="muted small">${esc(h.ip)}</span>` : "") + (h.k8s ? ` <span class="badge">container</span> <span class="muted small">${esc(h.k8s.kind)} · ${h.k8s.pods} pod(s)</span>` : "") },
    { k: "score", t: "Risk", num: true, bar: true, fmt: riskBadge }, { k: "likelihood", t: "Likelihood", num: true }, { k: "impact", t: "Impact", num: true, fmt: (v, h) => `<span title="${esc(h.impact_why)}">${v}</span>` },
    { k: "zone", t: "Zone / cluster" }, { k: "class", t: "Class" }, { k: "vulns", t: "Vulns", num: true },
    { k: "drivers", t: "Top drivers", cls: "small", fmt: (v) => v.slice(0, 3).map((d) => `<span class="chip">${esc(d.type)}</span> ${esc(d.text)}`).join("<br>"), sort: (h) => h.drivers.length },
  ], H, { sort: "score", limit: 30 })));
  const tv = Vn.slice(0, 15);
  el.appendChild(chartCard("Top 15 vulnerabilities by risk (click to drill down)", barCfg(tv.map((v) => `${v.title.slice(0, 50)} — ${String(v.target).slice(0, 22)}`), tv.map((v) => v.score), { color: tv.map((v) => (v.score >= 60 ? "#e06a5f" : v.score >= 30 ? "#e1a948" : "#7fa8d9")), onClick: (i) => drill("risk", { vuln: tv[i].title, where: tv[i].target }) }), "", "tall"));
  const VA = ackSplit("issue", Vn, "risk-vulns");
  el.appendChild(card(`Vulnerabilities ranked by risk (${VA.open.length})${VA.toggle}`, table(null, [
    ackCol("issue", (x) => `${x.title} — ${x.target || ""}`), askCol("vulnerability", (x) => `${x.title} — ${x.target || ""}`), { k: "rank", t: "#", num: true }, { k: "score", t: "Risk", num: true, bar: true, fmt: riskBadge }, { k: "severity", t: "Sev", fmt: badge, sort: (v) => sevRank(v.severity) },
    { k: "title", t: "Vulnerability", fmt: (v, x) => `<b>${esc(v)}</b><br><span class="muted small">${esc(x.category)} · seen ${x.occurrences}×${x.recurring ? " · recurring" : ""}</span>` },
    { k: "target", t: "Where", fmt: (v, x) => issueTarget(x) },
    { k: "drivers", t: "Score drivers", cls: "small", fmt: (v) => esc(v.join(" · ")), sort: (x) => x.score },
    { k: "fix", t: "How to fix", cls: "small", fmt: (v, x) => `${esc(v)}<details><summary>evidence</summary><span class="mono">${linkifyIps(x.evidence)}</span></details>` },
  ], VA.show, { sort: "score", limit: 40, rowClass: ackRowCls("issue"), urlFilter: ISSUE_FILTERS, evId: (x) => x.key && `iss|${x.key}` })));
  if (KV.length && rt !== "hosts") {
    el.appendChild(card(`Container vulnerabilities ranked by risk (${KV.length})`, table(null, [
      { k: "rank", t: "#", num: true }, { k: "score", t: "Risk", num: true, bar: true, fmt: riskBadge }, { k: "severity", t: "Sev", fmt: badge, sort: (v) => sevRank(v.severity) },
      { k: "title", t: "Vulnerability", fmt: (v, x) => `<b>${esc(v)}</b><br><span class="muted small">${esc(x.category)}</span>` },
      { k: "target", t: "Container", fmt: (v, x) => `<a href="#/k8spod/${encodeURIComponent(x.ns)}/${encodeURIComponent(x.target.split("/").pop())}?cluster=${encodeURIComponent(x.cluster)}">${esc(x.target)}</a> <span class="muted small">${esc(x.kind)}</span>` },
      { k: "fix", t: "How to fix", cls: "small", fmt: (v, x) => esc(v) + (x.category === "Image CVEs" ? ` · <a href="#/k8s">images</a>` : "") },
    ], KV, { sort: "score", limit: 40 })));
  }
  el.appendChild(card("Scoring model", `<div class="small"><p><b>Host likelihood</b> (0–100) = exposure (≤25: internet-facing services, threat-listed probes, DMZ) + weaknesses (≤30: combined fix-list items on the host) + threat activity (≤25: behaviour anomalies, non-benign IDS alerts, beacons, threat-intel contacts) + lateral reach (≤10: other zones reached, policy violations) + visibility gaps (≤10: unknown device, missing/degraded EDR, DNS bypass).</p>
    <p><b>Impact</b> (1–5): the sensor, the gateway and the crown-jewel hosts (👑 on a host's risk card, admins and network defenders; pinned notes) = 5; servers/AI = 5; k8s and work machines = 4; personal devices, DMZ = 3; IoT, cameras, media, consoles = 2. Score = likelihood × impact / 5.</p>
    <p><b>Vulnerability</b> = severity base (high ${R.model.sev_base.high}, medium ${R.model.sev_base.medium}, low ${R.model.sev_base.low}) × kind factor × host exposure (internet-facing 1.4, DMZ 1.3, server 1.15) × recurrence (+8% per repeat, max +40%). Weights live in <span class="mono">dashboard/app/risk.py</span>.</p>
    <p><b>Containers</b> (Kubernetes workloads) use the same scale. Exposure: published by an ingress (more for several hosts, +4 without TLS), NodePort / LoadBalancer services, hostNetwork. Weaknesses: critical/high CVEs in the running image (Trivy), privileged, host namespaces / hostPath, secrets in environment variables, root, failed CIS pod checks. Threat: Security Onion container-log signals (exempt ones ignored), Kubernetes security events, IDS alerts on the pod IPs. Reach: node access (privileged / host), no NetworkPolicy in the namespace, mounted API token. Visibility: cluster without container logs in Security Onion, images not scanned. Impact: 5 when it can take over its node or is cluster infrastructure (kube-*, CNI, storage, cert-manager…), 4 when it holds secrets or serves users, otherwise 3; override per namespace or workload in host_policy <span class="mono">k8s.impact</span>.</p></div>`));
};

/* ----- Recurring issues / fix list ----- */
const ISSUE_FILTERS = { severity: ["Severity", (x, v) => eqi(x.severity, v)], category: ["Category", (x, v) => eqi(x.category, v)],
  vuln: ["Vulnerability", (x, v) => eqi(x.title, v)], where: ["Where", (x, v) => eqi(x.target, v)] };
function issueTarget(x) {
  if (x.ip && S.snap?.raw?.devices?.[x.ip]) return `<a href="#/device/${encodeURIComponent(x.ip)}">${esc(x.target)}</a>`;
  if (x.host && endpointHosts().some((h) => hostMatch(h, x.host))) return hostLink(endpointHosts().find((h) => hostMatch(h, x.host)));
  return esc(x.target || x.host || x.ip);
}
function issueTable(rows, opts = {}) {
  const fixedMode = opts.fixed;
  const cols = [
    ...(fixedMode ? [] : [ackCol("issue", (x) => `${x.title} — ${x.target || ""}`)]),
    askCol((x) => (/vulnerab/i.test(x.category || "") ? "vulnerability" : (x.category || "vulnerability").toLowerCase()), (x) => `${x.title} — ${x.target || ""}`),
    { k: "severity", t: "Sev", fmt: badge, sort: (x) => sevRank(x.severity) },
    { k: "title", t: "Issue", fmt: (v, x) => `<b>${esc(v)}</b><br><span class="muted small">${esc(x.category)}</span>` },
    { k: "target", t: "Where", fmt: (v, x) => issueTarget(x) },
    { k: "occurrences", t: "Seen", num: true, fmt: (v, x) => `${v}/${x.checked}`, sort: (x) => x.occurrences },
    { k: "first_seen", t: "First seen", fmt: ft },
    fixedMode ? { k: "fixed_at", t: "Fixed (gone since)", fmt: ft } : { k: "last_seen", t: "Last seen", fmt: (v, x) => ft(v) + (x.status !== "open" ? `<br><span class="badge sev-unknown">${esc(x.status.replace(/^open /, ""))}</span>` : "") },
    { k: "fix", t: fixedMode ? "What it was" : "How to fix", cls: "small", fmt: (v, x) => (fixedMode ? esc(x.evidence) : `${esc(v)}<details><summary>evidence</summary><span class="mono">${linkifyIps(x.evidence)}</span></details>`) },
  ];
  return table(null, cols, rows, { sort: "severity", dir: 1, rowClass: ackRowCls("issue"), ...(fixedMode ? {} : { evId: (x) => x.key && `iss|${x.key}` }), ...opts });
}
V.issues = (el) => {
  const I = S.issues;
  el.innerHTML = `<h1>Fix list</h1><div class="sub">Misconfigurations and security suggestions recomputed from all ${I ? I.snapshots : "?"} snapshots. An item is <b>recurring</b> once it shows up in ${I?.min_occurrences ?? 2}+ snapshots. When a later snapshot that could check it no longer finds it, it moves to <b>Fixed</b> on its own. Items whose device or data source was missing from the latest snapshot stay open and are marked "not re-checked".</div>`;
  if (!I) { el.insertAdjacentHTML("beforeend", `<div class="empty">Issue tracker unavailable.</div>`); return; }
  const allRec = I.open.filter((x) => x.recurring), allWatch = I.open.filter((x) => !x.recurring);
  const RA = ackSplit("issue", allRec, "iss-rec"), WA = ackSplit("issue", allWatch, "iss-new");
  const rec = RA.open, watch = WA.open;
  const by = (arr, f) => arr.reduce((o, x) => ((o[f(x)] = (o[f(x)] || 0) + 1), o), {});
  el.insertAdjacentHTML("beforeend", kpis([["Recurring open", rec.length, rec.length ? "warn" : "good"], ["High severity", rec.filter((x) => x.severity === "high").length, rec.some((x) => x.severity === "high") ? "bad" : "good"],
    ["Misconfigurations", rec.filter((x) => x.category === "Misconfiguration").length], ["Security suggestions", rec.filter((x) => x.category === "Security suggestion").length],
    ["New / seen once", watch.length], ["Fixed", I.fixed.length, "good"], ["Checked off", RA.done.length + WA.done.length]]));
  el.appendChild(grid("g3", chartCard("Recurring by severity", doughnutCfg(by(rec, (x) => x.severity), { onClick: (l) => drill("issues", { severity: l }) })), chartCard("Recurring by category", doughnutCfg(by(rec, (x) => x.category), { onClick: (l) => drill("issues", { category: l }) })),
    chartCard("Open vs fixed", { type: "bar", data: { labels: ["recurring", "new", "fixed"], datasets: [{ data: [rec.length, watch.length, I.fixed.length], backgroundColor: [PALETTE[2], PALETTE[0], PALETTE[1]], borderRadius: 3 }] }, options: { plugins: { legend: { display: false } }, ...clickable((i) => drill("issues", { at: ["iss-rec", "iss-new", "iss-fixed"][i] })) } }, "", "short")));
  const trend = document.createElement("div"); el.appendChild(trend);  // filled when /api/vulnhist answers (the page does not wait)
  vulnTrendFixlistCard().then((c) => { if (trend.isConnected) { trend.replaceWith(c); flushCharts(); } });
  const uf = { urlFilter: ISSUE_FILTERS };
  el.appendChild(card(`Recurring: fix these (${rec.length})${RA.toggle}`, issueTable(RA.show, uf))).id = "iss-rec";
  el.appendChild(card(`New / seen once (${watch.length}) <span class="muted small">— these move to the list above if they show up again</span>${WA.toggle}`, issueTable(WA.show, { short: true, ...uf }))).id = "iss-new";
  el.appendChild(card(`Fixed (${I.fixed.length})`, issueTable(I.fixed, { fixed: true, short: true, sort: "fixed_at", dir: -1, ...uf }))).id = "iss-fixed";
};

/* ----- vulnerability counts over time (vulnhist.py, GET /api/vulnhist; recorded daily 06:00 UTC by the scheduler) ----- */
// lines: [[metric, label, color, {dash, hidden}]]; src[i] === "backfill" draws that day's segment dashed (rebuilt from stored runs)
function vulnTrendCfg(H, group, lines) {
  const G = (group ? H[group] : H.series) || {}, src = H.src || [];
  const back = (ctx) => (src[ctx.p1DataIndex] === "backfill" ? [5, 4] : undefined);
  return { type: "line", data: { labels: (H.days || []).map((d) => d.slice(5)), datasets: lines.filter(([m]) => G[m]).map(([m, label, color, o = {}]) => ({
    label, data: G[m], borderColor: color, backgroundColor: color, tension: 0.25, pointRadius: (H.days || []).length > 60 ? 0 : 2, spanGaps: false,
    borderWidth: m === "total" || m === "fail" ? 2.5 : 1.5, hidden: !!o.hidden, segment: { borderDash: (ctx) => back(ctx) || o.dash } })) },
    options: { interaction: { mode: "index", intersect: false }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
      plugins: { tooltip: { callbacks: { title: (it) => (H.days?.[it[0].dataIndex] || "") + (src[it[0]?.dataIndex] === "backfill" ? " (rebuilt from stored review runs)" : "") } } } } };
}
const VULN_SEV_LINES = [["total", "Total open", PALETTE[0]], ["critical", "Critical", "#ff4d4d"], ["high", "High", "#f0883e"], ["medium", "Medium", PALETTE[2]], ["low", "Low", PALETTE[5]], ["info", "Info", PALETTE[14], { hidden: true }]];
async function vulnTrendFixlistCard() {
  let H; try { H = await api("/api/vulnhist?kind=fixlist"); } catch (e) { return card("Open items over time", `<div class="muted">${esc(String(e.message || e))}</div>`); }
  if (!(H.days || []).length) return card("Open items over time", `<div class="muted">No daily counts yet: the scheduler records them every day at 06:00 UTC.</div>`);
  const c = chartCard("Open items over time", vulnTrendCfg(H, "", VULN_SEV_LINES));
  c.insertAdjacentHTML("beforeend", `<div class="muted small">Open Fix list items per day by severity (the same list as below, including Syn's own software scan findings). Recorded once a day at 06:00 UTC; dashed parts were rebuilt from the stored review runs, from before daily recording began. Click a legend entry to hide a line.</div>`);
  return c;
}

/* ----- Users ----- */
V.users = async (el) => {
  el.innerHTML = `<h1>Dashboard users</h1><div class="sub">Every account has a role. <b>Admin</b>: everything, including users, settings and AI models. <b>Network defender</b>: sees everything and can check off, annotate and ask about events, but can't change settings, users or models. <b>User</b>: sees only the alerts and events of the devices assigned to them. ${isAdmin() ? "" : "<b>Only admins can change accounts — this page is read-only for you.</b> "}Passwords are stored as salted scrypt hashes in <span class="mono">dashboard/state/users.json</span>; changing a password signs that user out everywhere. See <span class="mono">docs/ACCESS_CONTROL.md</span>.</div><div class="loading">Loading…</div>`;
  let U; try { U = await api("/api/users"); } catch (e) { el.querySelector(".loading").textContent = String(e); return; }
  el.querySelector(".loading").remove();
  const min = U.min_password || 10;
  const msg = (box, text, ok) => { box.innerHTML = `<div style="color:${ok ? "var(--good)" : "var(--bad)"};margin-top:8px">${esc(text)}</div>`; };
  const P = U.prefs || {}, CAT = U.devices || [], byId = Object.fromEntries(CAT.map((d) => [d.id, d]));
  const devCount = (n) => (P[n]?.mode === "some" ? P[n].devices.length : -1);
  const devSummary = (n) => { const p = P[n]; if (!p || p.mode !== "some") return '<span class="muted">All devices</span>';
    const names = p.devices.map((id) => byId[id]?.name || byId[id]?.ips?.[0] || id);
    return `<span title="${esc(names.join("\n"))}"><b>${names.length}</b> device${names.length === 1 ? "" : "s"}${names.length ? `: ${esc(names.slice(0, 3).join(", "))}${names.length > 3 ? "…" : ""}` : ""}</span>`; };
  const ROLE_OPTS = [["admin", "Admin"], ["defender", "Network defender"], ["user", "User"]], roleOf = Object.fromEntries(U.users.map((x) => [x.username, x.role]));
  const roleSel = (u) => isAdmin() && u.username !== U.me
    ? `<select data-role="${esc(u.username)}">${ROLE_OPTS.map(([v, t]) => `<option value="${v}" ${u.role === v ? "selected" : ""}>${t}</option>`).join("")}</select>`
    : `<b>${esc((ROLE_OPTS.find(([v]) => v === u.role) || [, u.role])[1])}</b>`;
  const list = card(`Accounts (${U.users.length})`, table(null, [
    { k: "username", t: "Username", fmt: (v) => `<b>${esc(v)}</b>${v === U.me ? ' <span class="badge sev-info">you</span>' : ""}` },
    { k: "role", t: "Role", fmt: (v, u) => roleSel(u) + (u.role === "user" && devCount(u.username) < 1 ? ' <span class="badge sev-medium" title="A User sees nothing until devices are assigned">no devices</span>' : "") },
    { k: "created", t: "Created", fmt: ft }, { k: "last_login", t: "Last sign-in", fmt: (v) => ft(v) || '<span class="muted">never</span>' }, { k: "pw_changed", t: "Password changed", fmt: ft },
    { k: "_d", t: "Assigned devices", sort: (u) => devCount(u.username), fmt: (v, u) => `${u.role === "user" && devCount(u.username) < 0 ? '<span class="muted">None</span>' : devSummary(u.username)}${isAdmin() ? ` <button data-dev="${esc(u.username)}" class="small">Assign…</button>` : ""}` },
    { k: "_a", t: "", fmt: (v, u) => !isAdmin() ? "" : `<button data-pw="${esc(u.username)}">${u.username === U.me ? "Change my password" : "Reset password"}</button> ${u.username === U.me ? "" : `<button data-del="${esc(u.username)}" style="border-color:#e06a5f55;color:var(--bad)">Delete</button>`}` },
  ], U.users, { search: false, sort: "username", dir: 1 }));
  const pwBox = document.createElement("div"); list.appendChild(pwBox);
  el.appendChild(list);
  list.addEventListener("change", async (e) => {
    const rs = e.target.closest("[data-role]"); if (!rs) return;
    const name = rs.dataset.role, role = rs.value;
    if (!confirm(`Change ${name}'s role to ${rs.selectedOptions[0].text}? It takes effect immediately.`)) { rs.value = roleOf[name]; return; }
    try { await apiPost("/api/users", { action: "role", username: name, role }); rerender(); } catch (x) { rs.value = roleOf[name]; msg(pwBox, x.message); }
  });
  list.addEventListener("click", async (e) => {
    const del = e.target.closest("[data-del]"), pw = e.target.closest("[data-pw]"), dv = e.target.closest("[data-dev]");
    if (dv) {
      const name = dv.dataset.dev, wrap = document.createElement("div"); wrap.style.marginTop = "12px";
      const close = () => (pwBox.innerHTML = "");
      const lim = roleOf[name] === "user";
      wrap.appendChild(devicePicker({ prefs: lim ? { mode: "some", devices: P[name]?.mode === "some" ? P[name].devices : [] } : (P[name] || { mode: "all", devices: [] }), devices: CAT, title: `Assign devices to ${name}`, someLabel: "Only the devices assigned below", cancel: close, noAll: lim,
        intro: lim ? `<b>${esc(name)}</b> is a <b>User</b>: these are the only devices whose alerts and events they can see, and the only ones they get push notifications for. They can't change this themselves.`
          : `The devices <b>${esc(name)}</b> is responsible for. They get push notifications and the 🔔 count only for these (applies on every browser/phone they enabled). Alerts not tied to a device go only to users on All devices. ${name === U.me ? "This is you; the same setting is on the Alerts page." : `${esc(name)} can still change it on their Alerts page.`} (They can still see everything — that's their role.)`,
        save: async (mode, devs) => { await apiPost("/api/users", { action: "devices", username: name, mode, devices: devs }); P[name] = { mode, devices: devs }; setTimeout(rerender, 900);
          return mode === "all" ? `Saved — ${name} gets every urgent alert.` : `Saved — ${devs.length} device${devs.length === 1 ? "" : "s"} assigned to ${name}.`; } }));
      pwBox.replaceChildren(wrap); wrap.scrollIntoView({ block: "nearest" }); return;
    }
    if (del) {
      const name = del.dataset.del; if (!confirm(`Delete user "${name}"? They will be signed out immediately.`)) return;
      try { await apiPost("/api/users", { action: "delete", username: name }); rerender(); } catch (x) { msg(pwBox, x.message); }
    }
    if (pw) {
      const name = pw.dataset.pw, self = name === U.me;
      if (self) { location.hash = "#/account"; return; }  // own password: self-service page (keeps this session)
      pwBox.innerHTML = `<form class="card" style="margin-top:12px;max-width:420px"><h2>${self ? "Change your password" : `Reset password for ${esc(name)}`}</h2>
        ${self ? `<input type="password" name="cur" placeholder="Current password" autocomplete="current-password" required style="width:100%;margin-bottom:8px">` : ""}
        <input type="password" name="p1" placeholder="New password (min ${min} chars)" autocomplete="new-password" minlength="${min}" required style="width:100%;margin-bottom:8px">
        <input type="password" name="p2" placeholder="Repeat new password" autocomplete="new-password" required style="width:100%;margin-bottom:8px">
        <button type="submit">Save password</button> <button type="button" data-cancel>Cancel</button><div class="out"></div></form>`;
      const f = pwBox.querySelector("form"); f.querySelector("input").focus();
      f.querySelector("[data-cancel]").onclick = () => (pwBox.innerHTML = "");
      f.onsubmit = async (ev) => {
        ev.preventDefault(); const out = f.querySelector(".out");
        if (f.p1.value !== f.p2.value) return msg(out, "Passwords don't match");
        try { await apiPost("/api/users", { action: "password", username: name, password: f.p1.value, current: self ? f.cur.value : "" });
          if (self) { msg(out, "Password changed. Signing you in again…", true); setTimeout(toLogin, 1200); } /* legacy path; self-service lives on #/account */ else { msg(out, `Password for ${name} reset. They've been signed out.`, true); setTimeout(rerender, 1500); }
        } catch (x) { msg(out, x.message); }
      };
    }
  });
  if (!isAdmin()) return;
  const add = card("Add user", `<form style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px;max-width:1000px;align-items:center">
    <input name="u" placeholder="Username" autocomplete="off" required pattern="[A-Za-z0-9._@\-]{2,40}" title="2-40 chars: letters, digits . _ @ -">
    <select name="role" title="Role">${ROLE_OPTS.map(([v, t]) => `<option value="${v}" ${v === "user" ? "selected" : ""}>${t}</option>`).join("")}</select>
    <input name="p1" type="password" placeholder="Password (min ${min} chars)" autocomplete="new-password" minlength="${min}" required>
    <input name="p2" type="password" placeholder="Repeat password" autocomplete="new-password" required>
    <button type="submit">Add user</button></form><div class="out"></div>`);
  el.appendChild(add);
  const af = add.querySelector("form");
  af.onsubmit = async (ev) => {
    ev.preventDefault(); const out = add.querySelector(".out");
    if (af.p1.value !== af.p2.value) return msg(out, "Passwords don't match");
    try { await apiPost("/api/users", { action: "add", username: af.u.value.trim(), password: af.p1.value, role: af.role.value });
      msg(out, `User ${af.u.value.trim()} added${af.role.value === "user" ? " — now assign their devices (Assign… in the list), they see nothing until you do" : ""}.`, true); setTimeout(rerender, af.role.value === "user" ? 2500 : 1000); } catch (x) { msg(out, x.message); }
  };
  el.appendChild(card("Locked out?", `<div class="small">On the dashboard host run <span class="mono">docker exec -it netmon-dashboard python /app/server.py set-password &lt;username&gt;</span> to set a password (or create the user) from the command line.</div>`));
};

/* ---------- cleared segmentation flows (a separate list, wherever segmentation is shown) ---------- */
function segClearedCard() {
  const C = entries(S.acks?.seg || {}); if (!C.length) return null;
  const raw = S.snap?.raw || {}, macIp = {}; entries(raw.devices || {}).forEach(([ip, d]) => d.mac && (macIp[String(d.mac).toLowerCase()] = ip));
  const viol = S.snap?.analysis?.violations || [];
  const rows = C.map(([k, a]) => { const [src, dst, port] = k.split("|"); const sip = src.includes(":") ? macIp[src] : src;
    const v = viol.find((x) => x.src === sip && x.dst === dst && String(x.port) === port);
    return { key: k, at: a.at, label: a.label || k, src: sip || src, dst, port, by: a.note || "", seen: v ? `${fn(v.conns)} conns in this time range` : "not seen in this time range", reason: v?.reason || "" }; });
  const c = card(`Cleared segmentation (${rows.length})`, `<div class="small muted" style="margin-bottom:6px">Flows you marked as expected. They are hidden from Posture and Risk, shown as allowed on Lateral movement, left out of correlation, and stay cleared on future snapshots. Uncheck to bring one back. To make it permanent for everyone (and the nightly analysis), add it to the <span class="mono">allow</span> list in the network policy (Settings → Endpoint policy).</div>`);
  c.appendChild(table(null, [
    { k: "_ack", t: "✓", fmt: (v, r) => `<input type="checkbox" class="ack-cb" data-t="seg" data-k="${esc(r.key)}" data-l="${esc(r.label)}" checked title="Uncheck to bring it back">` },
    { k: "label", t: "Flow", fmt: (v, r) => `${esc(v)}<div class="small muted mono">${S.idx?.nameOf?.(r.src) ? esc(S.idx.nameOf(r.src)) + " " : ""}${esc(r.src)} → ${esc(r.dst)}:${esc(r.port)}</div>` },
    { k: "reason", t: "Why it was flagged", cls: "small" }, { k: "seen", t: "Activity", cls: "small" }, { k: "at", t: "Cleared", fmt: ft }], rows, { sort: "at", search: rows.length > 8 }));
  c.id = "seg-cleared"; return c;
}

/* ---------- suppress rules (Settings -> Configuration): rules by signature name (+ artifact), IDS signature rules, segmentation flows ---------- */
function suppressRulesCard() {
  const c = card(`🚫 Suppress rules`, `<div class="small muted" style="margin-bottom:6px">Created with the 🚫 button next to a check-off box. A rule hides every finding or alert with that signature name (and artifact, if set) and stops alerts like it from appearing. They still go through correlation, research and the event reviewer. Remove a rule to bring everything it hid back.</div><div class="sup-rules small muted">loading rules…</div>`);
  const box = c.querySelector(".sup-rules");
  const redo = () => { const n = suppressRulesCard(); c.replaceWith(n); };
  api("/api/suppress").then((D) => {
    box.className = "sup-rules small";
    const rowH = (txt, by, cls, id) => `<div class="sup-rule-row" style="display:flex;flex-wrap:wrap;gap:4px 8px;align-items:center;margin:4px 0;padding:4px 0;border-top:1px solid var(--line,#333)"><span style="flex:1 1 220px;min-width:0;overflow-wrap:anywhere">${txt}</span><span class="muted">${by}</span>${D.can_edit ? `<button type="button" class="${cls}" data-id="${esc(id)}">remove rule</button>` : ""}</div>`;
    const NR = (D.rules || []).map((r) => rowH(`name: <b>${esc(r.name)}</b>${r.art_type ? ` · ${({ ip: "🌐", domain: "🔗", user: "👤", process: "⚙️", port: "🔌", file: "📄" })[r.art_type] || ""} ${esc(r.art_type)}: <b>${esc(r.art)}</b>` : ""}`, `${fn(r.events)} findings · ${fn(r.alerts)} alerts · ${esc(r.by || "")}`, "sup-rm", r.id)).join("");
    const IR = (D.ids_rules || []).map((r) => rowH(`IDS: <b>${esc(r.sig)}</b> · host: <b>${esc(r.host || "all hosts")}</b>`, esc(r.by || ""), "idssup-rm", r.id)).join("");
    const SR = (D.seg_rules || []).map((r) => rowH(`segmentation: <b>${esc(r.src || "any")}</b> → <b>${esc(r.dst || "any")}</b> : ports <b>${esc(r.ports || "any")}</b>`, esc(r.by || ""), "segsup-rm", r.id)).join("");
    box.innerHTML = `<div><b>📋 Signature rules (${(D.rules || []).length})</b>${NR || '<div class="muted">No suppress rules.</div>'}</div>`
      + (IR ? `<div class="idssup-rules" style="margin-top:10px"><b>📋 IDS signature rules (${D.ids_rules.length})</b> <span class="muted">hidden everywhere in Syn</span>${IR}</div>` : "")
      + (SR ? `<div class="segsup-rules" style="margin-top:10px"><b>📋 Segmentation rules (${D.seg_rules.length})</b> <span class="muted">matching flows are hidden and not correlated</span>${SR}</div>` : "");
    const wire = (sel, field, q) => { for (const b of box.querySelectorAll(sel)) b.onclick = async () => { if (!confirm(q)) return;
      try { await apiPost("/api/llm/review-limits", { [field]: +b.dataset.id }); S.acks = await api("/api/acks").catch(() => S.acks); S.corr = null; redo(); } catch (e) { alert(e.message || e); } }; };
    wire(".sup-rm", "unsuppress", "Remove this rule? What it suppressed comes back.");
    wire(".idssup-rm", "unids_suppress", "Remove this rule? The signature comes back.");
    wire(".segsup-rm", "unseg_suppress", "Remove this rule? The flows it hid come back.");
  }).catch(() => { box.textContent = "rules unavailable"; });
  c.id = "suppress-rules"; return c;
}
window.suppressRulesCard = suppressRulesCard;
/* ----- Security ----- */
// triage research_notes: list of strings (schema), but tolerate a single string (paragraphs) or other junk
const researchNotes = (v) => (Array.isArray(v) ? v : typeof v === "string" ? v.split(/\n\s*\n|\n(?=\s*[-*•] )/) : [])
  .map((n) => (typeof n === "string" ? n : JSON.stringify(n)).replace(/^\s*[-*•]\s+/, "").trim()).filter(Boolean);
// Baseline finding -> its stored event id. Threat-intel contact findings are not stored as findings: correlate folds them
// into the threat-intel event of the same feed match (ti|dom|<domain>, ti|out|<ip>), which carries the verdict and firings.
const fId = (x) => `f|${x.kind}|${x.device || ""}|${x.detail || ""}`;
function bfId(x) {
  const d = String(x.detail || "");
  if (x.kind === "ti-domain") { const m = d.match(/^looked up (\S+) - listed/); if (m) return `ti|dom|${m[1]}`; }
  if (x.kind === "ti-ip-out" || x.kind === "ti-ip-out-reputation") { const m = d.match(/^(?:connected to|talked to) (\d+\.\d+\.\d+\.\d+)/); if (m) return `ti|out|${m[1]}`; }
  return fId(x);
}
// Posture rows open the Open events window (openevents.js); Back closes it and stays on Posture (backclose.js)
const postOpen = (ids, fb) => ({ onclick: (x, tr) => { const f = fb(x), v = S.evTimes?.times?.[ids(x)[0]];
  if (v && v[0]) { f.et0 = v[0]; f.et1 = v[1] || v[0]; }
  window.oeOpenEvent?.(ids(x), { ...f, rangeOnly: true }); } });
V.security = (el) => {
  const raw = S.snap.raw, an = S.snap.analysis || {}, tr = S.snap.triage || {}, ti = raw.threat_intel || {};
  loadEvTimes();
  el.innerHTML = `<h1>Posture</h1><div class="small muted" style="margin:-4px 0 10px">The history of the selected time range, not the to-do list. Time based: the findings, IDS events, segmentation violations, beacons and threat-intel hits below show only what happened in the time range chosen in the header 🕒 (a nightly report window loads instantly; any other range is collected for exactly that time). The AI triage alarms and research notes always follow the nightly report that ends inside the range. Anything with no record of it happening inside the range (for example a status finding such as an agent that is not protected) is left out. Check-offs and suppress rules are not time based: they stay in force for every range, and anything unchecked and older than the range remains on <a href="#/events">Open events</a>. Each finding is listed as reported, so one condition can appear as several rows; Open events collapses repeats into one.</div>`;
  if (S.me && ["admin", "defender"].includes(S.me.role)) {  // report link built with DOM calls (no HTML sink)
    const a = document.createElement("a"); a.className = "rep-ic rep-h"; a.title = "Build an incident report for this time range";
    a.href = `#/reports?start=${encodeURIComponent(S.range.start)}&end=${encodeURIComponent(S.range.end)}`;
    const i = document.createElement("i"); i.className = "ic ic-report"; i.setAttribute("aria-hidden", "true");
    const sp = document.createElement("span"); sp.textContent = "Incident report"; a.append(i, sp); el.querySelector("h1")?.append(" ", a);
  }
  { const to = new URLSearchParams(location.hash.split("?")[1] || "").get("to"); if (to) setTimeout(() => { const c = document.getElementById(to); if (!c) return; c.classList.remove("collapsed"); c.scrollIntoView({ block: "start" }); }, 50); }
  const BF = ackSplit("finding", baseFind(an).filter((x) => !x.kind || evIn(bfId(x))), "sec-find");
  el.appendChild(card(`Baseline findings (${BF.open.length} open)${BF.toggle}`, table(null, [ackCol("finding", (x) => `${x.kind}: ${x.detail}`), askPivCol("baseline finding", (x) => `${x.kind}: ${x.detail}`, "baseline finding"), { k: "severity", t: "Severity", fmt: badge, sort: (x) => sevRank(x.severity) }, { k: "kind", t: "Kind" }, { k: "device", t: "Device", fmt: (v, x) => devCell(v, x.host_ip, x.name), sort: (x) => `${devNameFor(x.device, x.host_ip, x.name) || "~"} ${x.device || ""}` }, { k: "host_ip", t: "Host IP", fmt: (v) => v ? ipLink(v) : "—", sort: (x) => x.host_ip || "~" }, { k: "detail", t: "Detail", fmt: linkifyIps }, vdCol((x) => x.kind && bfId(x)), occCol((x) => x.kind && bfId(x))], BF.show, { filter: true, sort: "severity", dir: 1, rowClass: ackRowCls("finding"), ...postOpen((x) => [bfId(x), fId(x)], (x) => ({ eid: bfId(x), type: "finding", label: `${x.kind}: ${x.detail}`, sev: x.severity, item: x })), evId: (x) => x.kind && bfId(x),
    urlFilter: { severity: ["Severity", (x, v) => eqi(x.severity, v)], kind: ["Kind", (x, v) => eqi(x.kind, v)], device: ["Device", (x, v) => eqi(x.device, v)] } })));
  { // endpoint / host findings (Elastic Agent, osquery, syslog); moved here from Endpoints
    const hf = ((S.snap.raw.hosts || {}).findings || []).filter((x) => !x.key || evIn(`hf|${x.key}`));
    const HF = ackSplit("host", hf, "ep-find"), hfo = HF.open;
    const hc = card(`Host findings (${hfo.length} open)${HF.toggle}`, HF.show.length ? table(null, [ackCol("host", (x) => x.text), askPivCol("host finding", (x) => x.text, "host finding"), { k: "priority", t: "Priority", fmt: badge, sort: (x) => sevRank(x.priority) }, hfHostCol((x) => x.key), hfToCol((x) => x.key, (x) => x.text), { k: "text", t: "Finding", fmt: (v, x) => linkifyIps(v) + (acked("host", x) ? ` <span class="muted small">checked ${esc(ft(ackInfo("host", x).at))}</span>` : "") }, vdCol((x) => x.key && `hf|${x.key}`), occCol((x) => x.key && `hf|${x.key}`)], HF.show, { ...postOpen((x) => [`hf|${x.key}`], (x) => ({ eid: `hf|${x.key}`, type: "host", label: x.text, sev: /invest/i.test(x.priority) ? "high" : "medium", item: x })), filter: true, sort: "priority", dir: 1, rowClass: ackRowCls("host"), evId: (x) => x.key && `hf|${x.key}`,
      urlFilter: { hpri: ["Priority", (x, v) => eqi(x.priority, v)], hstate: ["State", (x, v) => (v === "checked") === !!acked("host", x)] } }) : `<div class="empty">All host findings checked off.</div>`);
    hc.id = "sec-hostfind"; el.appendChild(hc);
  }
  const sigs = (raw.alerts?.signatures || []).filter((x) => happenedInRange(x.first, x.last));
  el.appendChild(grid("g2",
    chartCard("IDS events (top 15 by count)", barCfg(sigs.slice(0, 15).map((s) => s.name.slice(0, 60)), sigs.slice(0, 15).map((s) => s.count), { color: PALETTE[2], onClick: (i) => drill("security", { sig: sigs[i].name }) }), "", "tall"),
    chartCard("IDS alerts by category", doughnutCfg(sigs.reduce((o, s) => ((o[s.category] = (o[s.category] || 0) + s.count), o), {}), { onClick: (l) => drill("security", { category: l }) }))));
  // IDS events: laid out like Baseline / Host findings (check-off + suppress, Ask/pivot, Severity badge = coloured row edge)
  const idsSev = (x) => (x.severity <= 1 ? "high" : x.severity === 2 ? "medium" : "low");
  const IE = ackSplit("ids", sigs, "sec-ids");
  el.appendChild(card(`IDS events (${IE.open.length} open, ${fn(raw.alerts?.total)} alerts)${IE.toggle}`, IE.show.length ? table(null, [ackCol("ids", (x) => `IDS: ${x.name}`), askPivCol("IDS signature", (x) => x.name, "IDS signature"),
    { k: "severity", t: "Severity", fmt: (v, x) => `<span title="Suricata severity ${esc(v ?? "?")}">${badge(idsSev(x))}</span>`, sort: (x) => `${sevRank(idsSev(x))} ${String(1e9 - (x.count || 0)).padStart(10, "0")}` },
    { k: "name", t: "Signature" }, { k: "category", t: "Category", cls: "small" }, vdCol((x) => x.name && `ids|${x.name}`), { k: "count", t: "Count", num: true, bar: true, fmt: fn },
    { k: "src", t: "Sources", fmt: (v) => sortDesc(v).slice(0, 4).map(([k, n]) => ipLink(k) + " ×" + fn(n)).join("<br>"), sort: (r) => Object.keys(r.src || {}).join() }, { k: "dst", t: "Destinations", fmt: (v) => sortDesc(v).slice(0, 4).map(([k, n]) => ipLink(k) + " ×" + fn(n)).join("<br>"), sort: (r) => Object.keys(r.dst || {}).join() },
    { k: "dport", t: "Ports", fmt: (v) => esc((v || []).join(", ")) }, { k: "last", t: "Occurred", sortT: "Occurred (newest first)", fmt: (v, x) => { const a = x.first ? ft(x.first) : "", b = v ? ft(v) : a; return a && a !== b ? `${a} – ${b}` : b || "—"; }, sort: (x) => -(Date.parse(x.last) || 0) }],
    IE.show, { ...postOpen((x) => [`ids|${x.name}`], (x) => ({ eid: `ids|${x.name}`, type: "ids", label: x.name, sev: idsSev(x), item: x })), filter: true, sort: "severity", dir: 1, rowClass: ackRowCls("ids"), evId: (x) => x.name && `ids|${x.name}`, urlFilter: { sig: ["Signature", (x, v) => x.name === v], category: ["Category", (x, v) => eqi(x.category, v)] } })
    : `<div class="empty">All IDS events checked off.</div>`));
  const SV = ackSplit("violation", (an.violations || []).filter((x) => happenedInRange(x.first, x.last)), "sec-viol");
  el.appendChild(grid("g2",
    card(`Segmentation violations (${SV.open.length} open)${SV.toggle}`, SV.show.length ? table(null, [{ k: "_ack", t: "Clear", sort: (x) => (acked("violation", x) ? 1 : 0),
      fmt: (v, x) => `<label class="seg-clr${acked("violation", x) ? " on" : ""}">${ackBox("violation", x, "")}<span>${acked("violation", x) ? "Cleared" : "Clear"}</span></label>${segSupBtn(x)}` },
      askCol("segmentation violation", (x) => `${x.src} → ${x.dst}:${x.port} ${x.reason || ""}`), { k: "severity", t: "Sev", fmt: badge, sort: (x) => sevRank(x.severity) }, { k: "src", t: "Src", fmt: (v) => ipLink(v) }, { k: "dst", t: "Dst", fmt: (v) => ipLink(v) }, { k: "port", t: "Port" }, { k: "proto", t: "Proto" }, { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "answered", t: "Ans", num: true, fmt: fn }, { k: "reason", t: "Reason", cls: "small" }, { k: "last", t: "Last seen", sortT: "Last seen (newest first)", fmt: (v) => (v ? ft(v) : "—"), sort: (x) => -(Date.parse(x.last) || 0) }], SV.show, { ...postOpen((x) => { const mac = String(S.snap.raw.devices?.[x.src]?.mac || "").toLowerCase(); return [mac && `seg|${mac}|${x.dst}|${x.port}`, `seg|${String(x.src).toLowerCase()}|${x.dst}|${x.port}`]; }, (x) => ({ eid: `seg|${x.src}|${x.dst}|${x.port}`, type: "finding", label: `segmentation: ${x.src} -> ${x.dst}:${x.port} ${x.reason || ""}`, sev: x.severity, item: x })), sort: "severity", dir: 1, rowClass: ackRowCls("violation") }) : `<div class="empty">All segmentation violations cleared. Use “show checked” in the card title to bring them back.</div>`),
    (() => { const BC = ackSplit("beacon", raw.beacons?.candidates || [], "sec-beacon"); return card(`Beacon candidates (${BC.open.length} open of ${fn(raw.beacons?.pairs_scored)} pairs)${BC.toggle}`, table(null, [ackCol("beacon", (b) => `${b.src} → ${b.dst}:${b.port} every ${b.interval_s}s`), askPivCol("beacon", (b) => `${b.src} → ${b.dst}:${b.port} every ${b.interval_s}s`, "beacon"), { k: "src", t: "Src", fmt: (v) => ipLink(v) }, { k: "dst", t: "Dst", fmt: (v, b) => `${esc(v)}:${esc(b.port)}<br><span class="muted small">${esc(b.name || "")} ${esc(b.asn || "")}</span>` }, { k: "interval_s", t: "Every (s)", num: true }, { k: "jitter_s", t: "Jitter", num: true }, { k: "conns", t: "Conns", num: true }, { k: "coverage_h", t: "Hours", num: true }, { k: "score", t: "Score", num: true }], BC.show, { filter: true, sort: "score", rowClass: ackRowCls("beacon") })); })()));
  const tiIn = (ti.ip_hits_in || []).filter((x) => evIn(`ti|in|${x.ip}`));
  el.appendChild(grid("g3",
    (() => { const c = card("Threat-intel feeds", table(null, [{ k: "f", t: "Feed" }, { k: "s", t: "Status", cls: "small" }], entries(ti.feed_status).map(([f, s]) => ({ f, s })), { search: false }));
      c.insertAdjacentHTML("beforeend", `<div class="small muted" style="margin-top:6px">Indicators: ${entries(ti.feed_sizes).map(([k, v]) => esc(k) + " " + fn(v)).join(" · ")}</div>`); return c; })(),
    card(`Inbound hits from listed IPs (${tiIn.length})`, table(null, [askCol("threat-intel hit", (x) => `inbound from listed IP ${x.ip}`), { k: "ip", t: "Source", cls: "mono" }, { k: "feeds", t: "Feeds", fmt: (v) => esc((v || []).join(", ")) }, { k: "conns", t: "Conns", num: true }, { k: "targets", t: "Targets", fmt: (v) => entries(v).map(([k, n]) => ipLink(k) + " ×" + n).join("<br>") }, { k: "ports", t: "Ports", fmt: (v) => esc((v || []).join(",")) }, vdCol((x) => `ti|in|${x.ip}`), occCol((x) => `ti|in|${x.ip}`)], tiIn, { ...postOpen((x) => [`ti|in|${x.ip}`], (x) => ({ eid: `ti|in|${x.ip}`, type: "ti", label: `inbound from listed IP ${x.ip}`, sev: "high", ips: [x.ip], item: x })), search: false })),
    card("Outbound TI hits / newly-registered domains", table(null, [askCol("threat-intel hit", (x) => `outbound to ${x.domain || x.ip}`), { k: "domain", t: "Domain/IP", fmt: (v, r) => (v || r.name ? domFmt(v || r.name) : esc(r.ip)) }, { k: "age_days", t: "Age (d)", num: true }, { k: "queries", t: "Queries", num: true }, { k: "sources", t: "Sources", fmt: (v) => entries(v).map(([k, n]) => ipLink(k) + " ×" + n).join("<br>") }, vdCol((x) => (x.domain || x.name ? `ti|dom|${x.domain || x.name}` : `ti|out|${x.ip}`)), occCol((x) => (x.domain || x.name ? `ti|dom|${x.domain || x.name}` : `ti|out|${x.ip}`))],
      [...(ti.ip_hits_out || []), ...(ti.domain_hits || []), ...(ti.new_domains || [])].filter((x) => evIn(x.domain || x.name ? `ti|dom|${x.domain || x.name}` : `ti|out|${x.ip}`)), { ...postOpen((x) => [x.domain || x.name ? `ti|dom|${x.domain || x.name}` : `ti|out|${x.ip}`], (x) => ({ eid: x.domain || x.name ? `ti|dom|${x.domain || x.name}` : `ti|out|${x.ip}`, type: "ti", label: `outbound to ${x.domain || x.name || x.ip}`, sev: "high", item: x })), search: false }))));
  el.appendChild(grid("g2",
    (() => { const DT = ackSplit("dnstunnel", raw.dns_tunnel || [], "sec-dnstun"); return card(`DNS-tunnel scoring (${DT.open.length} open of ${(raw.dns_tunnel || []).length})${DT.toggle}`, table(null, [ackCol("dnstunnel", (x) => `DNS tunnel score: ${x.domain}`), askCol("DNS-tunnel candidate", (x) => x.domain), pivCol("DNS-tunnel domain"), { k: "domain", t: "Domain", fmt: domFmt }, { k: "score", t: "Score", num: true, bar: true }, { k: "queries", t: "Queries", num: true }, { k: "unique_subdomains", t: "Uniq subs", num: true }, { k: "entropy", t: "Entropy", num: true }, { k: "nxdomain", t: "NX", num: true }, { k: "sources", t: "Sources", fmt: (v) => entries(v).map(([k, n]) => ipLink(k) + " ×" + n).join("<br>") }], DT.show, { sort: "score", rowClass: ackRowCls("dnstunnel") })); })(),
    card("Malicious JA3 / internal scans / detections", `<h3>Malicious JA3</h3>` + ((raw.tls?.malicious_ja3 || []).map((m) => `<div class="small"><span class="mono">${esc(m.ja3)}</span> — ${esc(m.malware)} ×${fn(m.count)} from ${entries(m.sources).map(([k]) => ipLink(k)).join(", ")} → ${esc((m.servers || []).join(", "))}</div>`).join("") || '<div class="empty">none</div>') +
      `<h3>Internal scans</h3>` + ((raw.internal?.scans || []).map((s) => `<div class="small">${ipLink(s.src)}: ${fn(s.failed_conns)} failed conns to ${s.hosts} hosts / ${s.ports} ports (top ${esc((s.top_ports || []).join(", "))})</div>`).join("") || '<div class="empty">none</div>') +
      `<h3>SO detections</h3>` + ((raw.detections || []).filter((d) => happenedInRange(d.time, d.time)).map((d) => `<div class="small">${ft(d.time)} ${esc(d.rule)} ${esc(d.host || "")} ${esc(d.message || "")}</div>`).join("") || '<div class="empty">none</div>'))));
  el.appendChild(grid("g3",
    card("Zeek notices", table(null, [{ k: "note", t: "Notice" }, { k: "count", t: "Count", num: true, fmt: fn }], raw.notices || [], { search: false })),
    card("Zeek weird", table(null, [{ k: "name", t: "Name" }, { k: "count", t: "Count", num: true, bar: true, fmt: fn }, { k: "src", t: "Top sources", fmt: (v) => sortDesc(v).slice(0, 3).map(([k, n]) => ipLink(k) + " ×" + fn(n)).join("<br>") }], raw.weird || [], { filter: true, sort: "count", short: true })),
    card(`Files (${(raw.files?.files || []).filter((f) => happenedInRange(f.time, f.time)).length}, PE: ${fn(raw.files?.pe_count)})`, table(null, [{ k: "time", t: "Time", fmt: ft }, { k: "mime", t: "MIME", cls: "small" }, { k: "receiver", t: "Receiver", fmt: (v) => ipLink(v) }, { k: "host", t: "Host", cls: "small" }, { k: "size", t: "Size", num: true, fmt: fb }, { k: "mhr_detect_pct", t: "MHR%", num: true }], (raw.files?.files || []).filter((f) => happenedInRange(f.time, f.time)), { short: true }))));
  const swIn = (raw.files?.software || []).filter((x) => happenedInRange(x.first, x.last, true));  // older ranges carried a 24 h list with no times
  el.appendChild(card(`Software inventory from traffic (${swIn.length})`, swIn.length ? table(null, [{ k: "ip", t: "Device", fmt: (v) => ipLink(v) }, { k: "name", t: "Name" }, { k: "version", t: "Version" }, { k: "type", t: "Type", cls: "small" }, { k: "unparsed", t: "Raw", cls: "mono small" }, { k: "last", t: "Seen", fmt: (v, x) => (x.first && x.first !== v ? `${ft(x.first)} – ${ft(v)}` : ft(v)), sort: (x) => -(Date.parse(x.last) || 0) }], swIn, { sort: "ip", dir: 1 }) : `<div class="empty">No software seen on the wire in this time range.</div>`));
};

/* ----- Traffic ----- */
V.traffic = (el) => {
  const raw = S.snap.raw, rows = S.idx.rows;
  el.innerHTML = `<h1>Traffic map</h1>`;
  const agg = (field) => { const o = {}; for (const d of Object.values(raw.devices || {})) for (const [k, v] of entries(d[field])) o[k] = (o[k] || 0) + (typeof v === "object" ? v.bytes || 0 : v); return o; };
  const ctry = agg("countries"), asn = agg("asns"), proto = agg("protocols");
  const topAsn = sortDesc(asn).slice(0, 15);
  el.appendChild(grid("g2", topTalkersChart(20), chartCard("Internet upload by device (top 15)", (() => { const t = [...rows].sort((a, b) => b.ext_out - a.ext_out).slice(0, 15); return barCfg(t.map((r) => r.name || r.ip), t.map((r) => r.ext_out), { bytes: true, color: PALETTE[3], onClick: (i) => go("device/" + t[i].ip) }); })(), "", "tall")));
  el.appendChild(grid("g3", chartCard("Internet bytes by country", doughnutCfg(ctry, { bytes: true, onClick: (l) => drill("devices", { country: l }) })), chartCard("Top ASNs", barCfg(topAsn.map((x) => x[0]), topAsn.map((x) => x[1]), { bytes: true, color: PALETTE[4], onClick: (i) => drill("devices", { asn: topAsn[i][0] }) })), chartCard("Protocols", doughnutCfg(proto, { bytes: true, onClick: (l) => drill("devices", { proto: l }) }))));
  // zone matrix heatmap
  const M = raw.internal?.matrix || {}; const zs = [...new Set(Object.keys(M).flatMap((k) => k.split(" -> ")))].sort();
  const mx = Math.max(1, ...Object.values(M).map((v) => v.conns));
  let h = `<div class="tblwrap"><table class="heat"><thead><tr><th>from \\ to</th>${zs.map((z) => `<th class="num">${esc(z)}</th>`).join("")}</tr></thead><tbody>`;
  for (const a of zs) { h += `<tr><th>${esc(a)}</th>`; for (const b of zs) { const c = M[`${a} -> ${b}`]; const a2 = c ? 0.12 + 0.75 * Math.sqrt(c.conns / mx) : 0;
    h += `<td class="num" style="background:rgba(88,166,255,${a2})" title="${c ? esc(entries(c.ports).map(([p, n]) => p + ": " + n).join("\n")) : ""}">${c ? `${fn(c.conns)}<br><span class="small">${fb(c.bytes)}</span>` : ""}</td>`; } h += "</tr>"; }
  el.appendChild(card("Zone-to-zone matrix (conns / bytes; hover for top ports)", h + "</tbody></table></div>"));
  el.appendChild(card(`Internal flows (${(raw.internal?.flows || []).length})`, table(null, [{ k: "src", t: "From", fmt: (v) => ipLink(v) }, { k: "src_zone", t: "Zone" }, { k: "dst", t: "To", fmt: (v) => ipLink(v) }, { k: "dst_zone", t: "Zone" }, { k: "port", t: "Port", num: true }, { k: "proto", t: "Proto" }, { k: "service", t: "Svc" }, { k: "conns", t: "Conns", num: true, fmt: fn }, { k: "answered", t: "Answered", num: true, fmt: fn }, { k: "bytes", t: "Bytes", num: true, bar: true, fmt: fb }], raw.internal?.flows || [], { sort: "conns", limit: 100 })));
  el.appendChild(grid("g2", card("All ASNs", kvTable(asn, "ASN", "Bytes", fb)), card("All countries", kvTable(ctry, "Country", "Bytes", fb))));
};

/* ----- DNS & TLS ----- */
V.dns = (el) => {
  const raw = S.snap.raw, devs = raw.devices || {};
  el.innerHTML = `<h1>Network artifacts</h1><div class="dti-jump"><a href="#" data-jump="dns-section">DNS</a><a href="#" data-jump="tls-section">TLS &amp; certificates</a><a href="#" data-jump="notes-section">Notes on IPs, domains &amp; certificates</a><a href="#" data-jump="ports-section">Ports</a></div><span id="dns-section"></span>`;
  el.querySelectorAll("[data-jump]").forEach((a) => a.onclick = (e) => { e.preventDefault(); document.getElementById(a.dataset.jump)?.scrollIntoView({ behavior: "smooth" }); });
  const agg = (f) => { const o = {}; for (const d of Object.values(devs)) for (const [k, v] of entries(d.dns?.[f])) o[k] = (o[k] || 0) + v; return o; };
  const dom = agg("top_domains"), nx = agg("nx_domains"), qt = agg("qtypes"), res = agg("resolvers"), tld = agg("tlds");
  const rows = S.idx.rows.filter((r) => r.dnsq);
  el.appendChild(grid("g2", chartCard("DNS queries by device (top 15)", (() => { const t = [...rows].sort((a, b) => b.dnsq - a.dnsq).slice(0, 15); return barCfg(t.map((r) => r.name || r.ip), t.map((r) => r.dnsq), { color: PALETTE[5], onClick: (i) => go("device/" + t[i].ip) }); })(), "", "tall"),
    chartCard("NXDOMAIN by device (top 15)", (() => { const t = [...rows].sort((a, b) => b.nx - a.nx).slice(0, 15); return barCfg(t.map((r) => r.name || r.ip), t.map((r) => r.nx), { color: PALETTE[3], onClick: (i) => go("device/" + t[i].ip) }); })(), "", "tall")));
  el.appendChild(grid("g3", card("Top domains (all devices)", kvTable(dom, "Domain", "Queries", fn, domFmt)), card("NXDOMAIN domains", kvTable(nx, "Domain", "Queries", fn, domFmt)), chartCard("Query types", doughnutCfg(qt, { onClick: (l) => drill("devices", { qtype: l }) }))));
  el.appendChild(grid("g2", card("Resolvers", kvTable(res, "Resolver", "Queries", fn, (k) => ipLink(k))), card("TLDs", kvTable(tld, "TLD", "Queries"))));
  const tls = raw.tls?.devices || {}; const ja4 = {}, ver = {};
  for (const t of Object.values(tls)) { for (const [k, v] of entries(t.ja4)) ja4[k] = (ja4[k] || 0) + v; for (const [k, v] of entries(t.versions)) ver[k] = (ver[k] || 0) + v; }
  const legacy = Object.entries(tls).map(([ip, t]) => ({ ip, legacy: entries(t.versions).filter(([k]) => !/TLSv13|TLSv12/.test(k)).reduce((s, [, v]) => s + v, 0), bad: (t.bad_certs || []).length, ja4n: Object.keys(t.ja4 || {}).length })).filter((x) => x.legacy || x.bad);
  tlsSection(el);
  el.appendChild(grid("g2", card(`JA4 client fingerprints (${fn(Object.keys(ja4).length)} distinct)`, kvTable(ja4, "JA4", "Conns", fn, (k) => `<span class="mono small">${esc(k)}</span>`)),
    card("Devices using legacy TLS or bad certs", table(null, [{ k: "ip", t: "Device", fmt: (v) => ipLink(v) }, { k: "legacy", t: "Legacy conns", num: true }, { k: "bad", t: "Bad certs", num: true }], legacy, { search: false }))));
  const nb = document.createElement("div"); el.appendChild(nb);  // notes on external IPs / ranges, domains / subdomains and TLS certificates (kbnotes.js)
  window.netNotesSections?.(nb)?.catch?.((e) => { nb.innerHTML = `<div class="empty">Notes unavailable: ${esc(e.message)}</div>`; });
};

/* ----- UniFi ----- */
// UniFi gateway data is shown inside other sections (no standalone page): flows/blocks on Traffic map,
// IPS/admin/events on Posture, client inventory gaps on Hosts. Health is on Overview and Network map.
const secHead = (id, title, sub = "") => { const h = document.createElement("div"); h.className = "sec-head"; h.id = id; h.innerHTML = `<h2>${title}</h2>${sub ? `<div class="sub">${sub}</div>` : ""}`; return h; };
function gatewayTraffic(el) {
  const U = S.snap.raw.unifi; if (!U) return; const fl = U.flows || {};
  el.appendChild(secHead("gateway", "Gateway (UniFi)", "Firewall flows and blocks seen by the UniFi gateway."));
  el.insertAdjacentHTML("beforeend", kpis([["Clients online", fn(U.clients?.online)], ["Known clients", fn(U.clients?.known_total)], ["Flows logged", fn(fl.total)], ["Blocked", fn(fl.actions?.blocked)]]));
  el.appendChild(grid("g3", card("Gateway health", unifiHealthHtml()), chartCard("Blocks by policy", doughnutCfg(fl.blocked_by_policy)), chartCard("Clients by network", doughnutCfg(U.clients?.by_network))));
  el.appendChild(grid("g2",
    card("Top blocked clients", table(null, [{ k: "client", t: "Client" }, { k: "count", t: "Blocks", num: true, bar: true, fmt: fn }, { k: "top_domains", t: "Top blocked domains", cls: "small", fmt: (v) => (v || []).map(([d, n]) => esc(d) + " ×" + n).join("<br>") }], fl.top_blocked_clients || [], { sort: "count", search: false })),
    card("Region blocks", table(null, [{ k: "client", t: "Client" }, { k: "dst", t: "Dst", cls: "mono" }, { k: "region", t: "Region" }, { k: "direction", t: "Dir" }, { k: "count", t: "Count", num: true, bar: true, fmt: fn }], fl.region_blocks || [], { sort: "count", short: true }))));
  if ((fl.risky || []).length) el.appendChild(card("Risky flows", `<pre>${esc(JSON.stringify(fl.risky, null, 1))}</pre>`));
}
// stable id of a UniFi gateway event (same format as correlate.gw_id)
const gwId = (g) => `gw|${g.time || ""}|${g.key || ""}|${g.src || ""}|${g.dst || ""}`;
// Gateway events are grouped like Open events (eventstore.gkey): one row per UniFi event type + source + destination.
// 30-day rows carry the UniFi key as ekey (older snapshots: taken from an existing check-off, else from the message).
function gwRealKey(g) {
  if (g.key && g.key !== "30d") return g.key;
  if (g.ekey) return g.ekey;
  const pre = `gw|${g.time || ""}|`, suf = `|${g.src || ""}|${g.dst || ""}`;
  const hit = Object.keys(S.acks?.gw || {}).find((k) => k.startsWith(pre) && k.endsWith(suf));
  if (hit) return hit.slice(pre.length, hit.length - suf.length);
  const m = String(g.message || "");
  return /intrusion attempt .* detected and blocked\.$/.test(m) ? "THREAT_BLOCKED_V3" : /intrusion attempt .* detected\.$/.test(m) ? "THREAT_DETECTED_V3" : "30d";
}
const gwGroupKey = (g) => `gw|${g.ekey || g.key}|${g.src || ""}|${g.dst || ""}`;
const gwMemberAcked = (m) => !!S.acks?.gw?.[gwId(m)] || !!S.acks?.event?.[gwId(m)];
// group ref: the group's own check-off ("event", "grp|gw|key|src|dst", what Open events writes); a group whose
// every occurrence was checked off one by one counts as checked (ref = the newest occurrence's own ack)
function gwgRef(x) {
  const g = ["event", "grp|" + gwGroupKey(x)];
  if (S.acks?.event?.[g[1]]) return g;
  const ms = x.members || [];
  if (ms.length && ms.every(gwMemberAcked)) { const id = gwId(ms[ms.length - 1]); return [S.acks?.gw?.[id] ? "gw" : "event", id]; }
  return g;
}
function gwGroups(rows) {
  const G = new Map();
  for (const r of rows) {
    if (!r.time) continue;
    const m = { ...r, key: gwRealKey(r) }, k = gwGroupKey(m);
    const g = G.get(k) || { members: [] }; g.members.push(m); G.set(k, g);
  }
  return [...G.values()].map(({ members }) => {
    members.sort((a, b) => String(a.time).localeCompare(String(b.time)));
    const gsev = (s) => ({ very_high: "high", critical: "high" })[s] || s;  // UniFi VERY_HIGH / CRITICAL: high (as correlate.py)
    const last = members[members.length - 1], sev = members.map((m) => gsev(String(m.severity || "low").toLowerCase())).sort((a, b) => sevRank(a) - sevRank(b))[0];
    return { ...last, ekey: last.key, severity: sev, count: members.length, first: members[0].time, last: last.time, members };
  });
}
const gwgAckCol = () => ({ k: "_ack", t: "✓", sort: (x) => (acked("gwg", x) ? 1 : 0), fmt: (v, x) => {
  const [t, k] = gwgRef(x), more = [...(t === "event" && k.startsWith("grp|") ? [] : [{ type: "event", key: "grp|" + gwGroupKey(x) }]),
    ...x.members.slice(-50).map((m) => ({ type: "gw", key: gwId(m) }))];
  return ackBox("gwg", x, `Gateway ${x.key || "event"}: ${x.message || ""}`).replace('class="ack-cb"', `class="ack-cb" data-more="${esc(JSON.stringify(more))}"`);
} });
function gatewaySecurity(el) {
  const U = S.snap.raw.unifi; if (!U) return; const ev = U.events || {}, st = U.settings || {};
  el.appendChild(secHead("gateway-security", "Gateway security (UniFi)", "IPS configuration, security events, admin sign-ins and config changes on the gateway."));
  el.insertAdjacentHTML("beforeend", kpis([["Security events", fn(ev.counts?.SECURITY)], ["Admin logins", (U.admin?.logins || []).length], ["Config changes", (U.admin?.changes || []).length], ["IPS mode", esc(st.ips_mode ?? "?")]]));
  const evrows = [...(ev.high_severity || []), ...(ev.threats || []), ...(ev.devices || []), ...(U.threats_30d || []).map((t) => ({ ...t, key: "30d" }))];
  const seen = new Set(); const uniq = evrows.filter((e) => { const k = e.time + e.message; if (!inRangeT(e.time) || seen.has(k)) return false; seen.add(k); return true; });  // only what happened in the time range
  const grps = gwGroups(uniq), GE = ackSplit("gwg", grps, "gw-events");
  el.appendChild(grid("g2",
    card("Gateway protection settings", `<div class="idgrid"><span class="k">IPS mode</span><span>${esc(st.ips_mode)}</span><span class="k">Categories</span><span>${esc(st.categories)}</span><span class="k">Protected nets</span><span>${esc((st.protected_networks || []).join(", "))}</span>
      <span class="k">Honeypot</span><span>${esc(st.honeypot_enabled)} ${esc(JSON.stringify(st.honeypots || []))}</span><span class="k">DNS filtering</span><span>${esc(st.dns_filtering)}</span><span class="k">Ad blocking nets</span><span>${esc(st.ad_blocking_networks)}</span>
      <span class="k">Endpoint scanning</span><span>${esc(st.endpoint_scanning)}</span><span class="k">DPI</span><span>${esc(st.dpi)}</span></div>`),
    card(`Gateway events (${GE.open.length} open of ${grps.length}, ${fn(uniq.length)} occurrences)${GE.toggle}`, GE.show.length ? table(null, [gwgAckCol(), { k: "_piv", t: "", cls: "askcell", fmt: (v, x) => pivBtn("gateway", x) },
      { k: "severity", t: "Severity", fmt: badge, sort: (x) => `${sevRank(x.severity)} ${String(1e9 - x.count).padStart(10, "0")}` }, { k: "key", t: "Type", cls: "small" }, { k: "message", t: "Message", fmt: linkifyIps },
      { k: "count", t: "Count", num: true, bar: true, fmt: fn }, { k: "last", t: "Occurred", sortT: "Occurred (newest first)", fmt: (v, x) => (x.first && x.first !== v ? `${ft(x.first)} – ${ft(v)}` : ft(v)), sort: (x) => -(Date.parse(x.last) || 0) }],
      GE.show, { ...postOpen((x) => x.members.slice(-12).map(gwId).reverse(), (x) => ({ eid: gwId(x), type: "gw", label: `${x.key || "event"}: ${x.message || ""}`, sev: x.severity, item: x })), filter: true, sort: "severity", dir: 1, rowClass: ackRowCls("gwg"), evId: (x) => gwId(x) })
      : `<div class="empty">All gateway events checked off.</div>`)));
  el.appendChild(grid("g2",
    card("Gateway admin logins", table(null, [{ k: "time", t: "Time", fmt: ft }, { k: "admin", t: "Admin" }, { k: "ip", t: "From", cls: "mono" }, { k: "platform", t: "Platform" }, { k: "unexpected_source", t: "Unexpected", fmt: (v) => (v ? badge("high") : "") }], (U.admin?.logins || []).filter((x) => inRangeT(x.time)), { sort: "time", short: true })),
    card("Gateway config changes", table(null, [{ k: "time", t: "Time", fmt: ft }, { k: "actor", t: "Actor" }, { k: "section", t: "Section", cls: "small" }, { k: "object", t: "Object" }, { k: "operation", t: "Op" }], (U.admin?.changes || []).filter((x) => inRangeT(x.time)), { sort: "time", short: true }))));
}
function gatewayClients(el) {
  const U = S.snap.raw.unifi; if (!U) return; const ni = U.clients?.not_in_inventory || [], fs = U.clients?.first_seen_in_window || [];
  if (!ni.length && !fs.length) return;
  el.appendChild(grid("g2",
    card(`Gateway clients not in inventory (${ni.length})`, table(null, [{ k: "ip", t: "IP", fmt: (v) => ipLink(v) }, { k: "name", t: "Name" }, { k: "mac", t: "MAC", cls: "mono" }, { k: "network", t: "Network" }], ni, { search: false, short: true })),
    card(`Gateway clients first seen in window (${fs.length})`, table(null, [{ k: "mac", t: "MAC", cls: "mono" }, { k: "ip", t: "IP", fmt: (v) => (v ? ipLink(v) : "") }, { k: "name", t: "Name" }, { k: "first_seen", t: "First seen", fmt: ft }], fs, { search: false, short: true }))));
}
V.unifi = () => location.replace("#/traffic?at=gateway");  // old bookmarks

/* ----- History ----- */

// ---------- MITRE ATT&CK matrix ----------
V.attack = async (el, arg) => {
  el.innerHTML = `<h1>MITRE ATT&amp;CK coverage</h1><div class="sub">Every alert, finding, vulnerability and misconfiguration in this time range mapped to ATT&amp;CK Enterprise.
    <b>Observed</b> = behaviour seen (possible technique in use). <b>Exposure</b> = a weakness that enables the technique (nothing seen happening). Checked-off items are greyed.</div><div class="loading">Mapping…</div>`;
  let M;
  try { M = await api("/api/mitre?id=" + encodeURIComponent(S.snap.id)); } catch (e) { el.querySelector(".loading").textContent = "Mapping failed: " + e; return; }
  el.querySelector(".loading").remove();
  const T = M.techniques, sm = M.summary;
  el.insertAdjacentHTML("beforeend", kpis([["Techniques", sm.techniques], ["Observed", sm.observed, sm.observed ? "warn" : "good"], ["Exposure only", sm.exposure_only], ["Mapped items", sm.items], ["Unmapped", sm.unmapped, sm.unmapped ? "warn" : "good"], ["ATT&CK version", "v" + (M.version || "?")]]));
  const sel = arg && T[arg] ? arg : null;
  const cell = (id) => { const t = T[id]; const cls = t.open === 0 ? "att-done" : t.observed ? "att-obs" : "att-exp";
    return `<a class="att-cell ${cls}${sel === id ? " att-sel" : ""}" href="#/attack/${id}" title="${esc(t.name)} — ${t.observed} observed, ${t.exposure} exposure, ${t.open} open"><span class="mono">${id}</span><br>${esc(t.name)}<span class="att-n">${t.items.length}</span></a>`; };
  const cols = M.tactic_order.map((k) => { const tc = M.tactics[k]; return `<div class="att-col"><div class="att-h" title="${esc(tc.id || "")}">${esc(tc.name)}<br><span class="muted small">${tc.techniques.length || "—"}</span></div>${tc.techniques.map(cell).join("")}</div>`; }).join("");
  el.appendChild(card(`Matrix <span class="muted small"><span class="att-key att-obs"></span> observed <span class="att-key att-exp"></span> exposure only <span class="att-key att-done"></span> all checked off · click a technique</span>`, `<div class="att-matrix">${cols}</div>`));
  const rows = (sel ? T[sel].items : Object.values(T).flatMap((t) => t.items)).filter((v, i, a) => a.indexOf(v) === i)
    .map((it) => ({ ...it, _t: it.techniques.map((x) => `<a href="#/attack/${x}" class="mono">${x}</a>${T[x] ? " " + esc(T[x].name) : ""}`).join("<br>") }));
  const srcName = { ids: "Suricata IDS", detection: "SO / Defend detection", analysis: "Network baseline", host: "Endpoint", issue: "Fix list", unifi: "UniFi gateway", alarm: "Triage alarm" };
  const title = sel ? `<a href="${esc(T[sel].url)}" target="_blank" rel="noopener">${sel} ${esc(T[sel].name)} ↗</a> · ${esc(T[sel].tactics.join(", "))} · <a href="#/attack">clear</a> ${askBtn("ATT&CK technique", `${sel} ${T[sel].name}`, { id: sel, name: T[sel].name, tactics: T[sel].tactics, observed: T[sel].observed, exposure: T[sel].exposure, items: T[sel].items.slice(0, 12).map((i) => ({ relation: i.relation, title: i.title, who: i.who, severity: i.severity })) })}` : "All mapped items";
  el.appendChild(card(`${title} (${rows.length})`, table(null, [
    askCol("ATT&CK mapping", (r) => `${r.techniques.map((x) => x + (T[x] ? " " + T[x].name : "")).join(", ")}: ${r.title}`),
    { k: "relation", t: "Type", fmt: (v) => `<span class="badge ${v === "observed" ? "sev-high" : "sev-info"}">${v}</span>` },
    { k: "_t", t: "Technique(s)", fmt: (v) => v, sort: (r) => r.techniques[0] },
    { k: "source", t: "Source", fmt: (v, r) => esc(srcName[v] || v) + (r.native ? ' <span class="muted small">(rule metadata)</span>' : "") },
    { k: "title", t: "Item", fmt: (v, r) => `<span class="${r.acked ? "muted" : ""}" style="${r.acked ? "text-decoration:line-through" : ""}">${linkifyIps(v)}</span>${r.ref && r.source !== "host" ? `<div class="muted small">${esc(String(r.ref).slice(0, 160))}</div>` : ""}` },
    { k: "who", t: "Host / source", fmt: (v) => linkifyIps(v || "") },
    { k: "severity", t: "Sev", fmt: (v) => (v ? badge(v) : "") },
    { k: "count", t: "Count", num: true },
    { k: "last", t: "Last seen", fmt: ft },
    { k: "why", t: "Why this technique", cls: "small" }], rows, { sort: "relation", dir: 1 })));
  if (M.unmapped.length) el.appendChild(card(`Not mapped (${M.unmapped.length}) <span class="muted small">— add a rule in netmon/mitre.py if these should map</span>`, table(null, [{ k: "source", t: "Source" }, { k: "ref", t: "Kind", cls: "mono small" }, { k: "title", t: "Item" }], M.unmapped, { short: true })));
};

function historyNetwork(el) {
  const H = S.hist; if (!H.length) return; const lab = H.map((h) => ft(h.generated));
  el.appendChild(secHead("trend", "Trend across snapshots", `${H.length} banked baseline snapshots (each a 24h window)${S.histInRange ? " inside the selected time range" : " — fewer than two inside the selected range, so all are shown"}.`));
  el.appendChild(grid("g2",
    chartCard("Total bytes per snapshot", { type: "line", data: { labels: lab, datasets: [{ label: "total", data: H.map((h) => Object.values(h.devices).reduce((s, d) => s + (d.total || 0), 0)), borderColor: PALETTE[0], tension: 0.3 }, { label: "internet up", data: H.map((h) => Object.values(h.devices).reduce((s, d) => s + (d.ext_out || 0), 0)), borderColor: PALETTE[3], tension: 0.3 }] }, options: { scales: { y: bytesAxis }, plugins: { tooltip: bytesTip } } }),
    chartCard("Hosts & connections per snapshot", { type: "bar", data: { labels: lab, datasets: [{ label: "hosts", data: H.map((h) => Object.keys(h.devices).length), backgroundColor: PALETTE[1], yAxisID: "y" }, { type: "line", label: "conns", data: H.map((h) => Object.values(h.devices).reduce((s, d) => s + (d.conns || 0), 0)), borderColor: PALETTE[2], yAxisID: "y1" }] }, options: { scales: { y1: { position: "right", grid: { display: false } } } } })));
}
function historyHosts(el) {
  const H = S.hist; if (!H.length) return; const lab = H.map((h) => ft(h.generated));
  el.appendChild(secHead("trend", "Host trends across snapshots", `${H.length} banked 24h baseline snapshots${S.histInRange ? " inside the selected time range" : " (all; fewer than two inside the selected range)"}.`));
  const keys = new Set(H.flatMap((h) => Object.keys(h.devices)));
  const series = [...keys].map((k) => { const pts = H.map((h) => h.devices[k]?.total || 0); const last = [...H].reverse().map((h) => h.devices[k]).find(Boolean) || {}; return { k, ip: last.ip, name: last.name || last.ip || k, pts, sum: pts.reduce((a, b) => a + b, 0), known: last.known }; }).sort((a, b) => b.sum - a.sum);
  const top = series.slice(0, 10);
  el.appendChild(chartCard("Top 10 hosts over time (total bytes, click a line to drill down)", { type: "line", data: { labels: lab, datasets: top.map((s, i) => ({ label: s.name, data: s.pts, borderColor: PALETTE[i % PALETTE.length], tension: 0.3 })) }, options: { scales: { y: bytesAxis }, plugins: { tooltip: bytesTip }, ...clickable((i, ds) => { const ip = top[ds]?.ip; if (ip && S.snap.raw.devices?.[ip]) go("device/" + ip); }) } }, "", "tall"));
  const spark = (pts) => { const m = Math.max(1, ...pts), w = 120, hh = 24; const p = pts.map((v, i) => `${(i * w) / Math.max(1, pts.length - 1)},${hh - (v / m) * (hh - 2) - 1}`).join(" "); return `<svg class="spark" width="${w}" height="${hh}"><polyline fill="none" stroke="#7fa8d9" stroke-width="1.5" points="${p}"/></svg>`; };
  el.appendChild(card("Per-host trend", table(null, [{ k: "name", t: "Host", fmt: (v, r) => (r.ip && S.snap.raw.devices?.[r.ip] ? `<a href="#/device/${r.ip}">${esc(v)}</a>` : esc(v)) }, { k: "k", t: "Key", cls: "mono small" }, { k: "pts", t: "Trend", fmt: spark, sort: (r) => r.pts[r.pts.length - 1] - r.pts[0] }, { k: "last", t: "Latest", num: true, fmt: fb }, { k: "sum", t: "Sum", num: true, bar: true, fmt: fb }],
    series.map((s) => ({ ...s, last: s.pts[s.pts.length - 1] })), { sort: "sum", limit: 25 })));
}
V.history = () => location.replace("#/traffic?at=trend");  // old bookmarks
// attach the consolidated sections to their new homes
{ const sec = V.security, tr = V.traffic, dv = V.devices;
  V.security = (el, a) => { sec(el, a); gatewaySecurity(el); };
  V.traffic = (el, a) => { tr(el, a); gatewayTraffic(el); historyNetwork(el); };
  V.devices = (el, a) => { dv(el, a); gatewayClients(el); historyHosts(el); }; }

/* ---------- router ---------- */
function go(r) { location.hash = "#/" + r; }
// audit log: report each page the user opens (fire and forget; the server records user, time and route)
let _lastView = "";
function auditView(h) { if (h === _lastView) return; _lastView = h;
  fetch("/api/audit/view", { method: "POST", headers: { "Content-Type": "application/json", "X-Netmon": "1" }, body: JSON.stringify({ route: String(h).slice(0, 200) }) }).catch(() => {}); }
/* ---------- in-place re-render (rerender) ----------
   A re-render (a setting saved, an item checked off, a section or a background refresh arriving) never blanks the page.
   The page being shown is moved into a stand-in <main id="main_ghost"> that stays on screen, the view renders into the
   real #main hidden underneath (async views can take their time), and then every box whose content did not change is
   moved back from the old page in place of its freshly built twin. Only boxes that really changed are swapped, so they
   update one at a time; unchanged boxes keep their charts, scroll position, sort order, filters and open/closed state.
   The scroll position is kept. A real page change (route() without keep) still renders straight into #main. */
const MORPH_DECOR = ".cc-grip,.cc-rs,.cc-more,.cc-above,.cc-fade,.ci-btn,.note-btn,.cls-btn,.unote-btn,.seen-flair,.pend-flair";
const MORPH_CLS = /^(cc-|sc-)|^(collapsed|has)$/;
// Content fingerprint of one box: its HTML without what cards.js / cardinfo_ui.js / related.js add afterwards, plus the
// data of its charts (a <canvas> has no data in its HTML).
function morphSig(n) {
  if (n.nodeType !== 1) return n.nodeType === 3 ? "t:" + n.textContent : "";
  const c = n.cloneNode(true);
  c.querySelectorAll(MORPH_DECOR).forEach((x) => x.remove());
  c.querySelectorAll(".cc-body").forEach((b) => b.replaceWith(...b.childNodes));
  c.querySelectorAll(".rel-btn").forEach((b) => { b.textContent = ""; b.removeAttribute("disabled"); });
  for (const e of [c, ...c.querySelectorAll("*")]) {
    if (e.classList.length) [...e.classList].forEach((k) => MORPH_CLS.test(k) && e.classList.remove(k));
    if (!e.classList.length) e.removeAttribute("class");
    for (const a of ["data-cc", "data-cc-uid", "data-cc-key", "aria-expanded"]) e.removeAttribute(a);
    if (e.tagName === "H2") { e.removeAttribute("role"); e.removeAttribute("tabindex"); e.normalize(); }
    if (e.tagName === "CANVAS") [...e.attributes].forEach((a) => e.removeAttribute(a.name));
  }
  c.removeAttribute("style");  // box sizes set by cards.js
  c.normalize();
  return c.outerHTML + [...n.querySelectorAll("canvas")].map((cv) => cv._sig || "").join("\u0001");
}
// containers are rebuilt; the boxes (leaves) inside them are what gets reused
const morphCont = (n) => n.nodeType === 1 && !n.classList.contains("card") && !n.classList.contains("kpis") &&
  (n.classList.contains("grid") || (n.tagName === "DIV" && !n.id && !n.className && !!n.querySelector(":scope > .card, :scope > .grid")));
function morphApply(main, oldNodes) {
  const pool = new Map();
  const leaves = (list, out) => { for (const n of list) { if (morphCont(n)) leaves([...n.children], out); else if (n.nodeType === 1) out.push(n); } return out; };
  for (const n of leaves(oldNodes, [])) { const k = morphSig(n); if (!pool.has(k)) pool.set(k, []); pool.get(k).push(n); }
  let kept = 0, fresh = 0;
  const walk = (parent) => { for (const n of [...parent.children]) {
    if (morphCont(n)) { walk(n); continue; }
    const o = pool.get(morphSig(n))?.shift();
    if (o) { n.replaceWith(o); kept++; } else { fresh++; n.classList.add("cc-in"); n.addEventListener("animationend", () => n.classList.remove("cc-in"), { once: true }); }
  } };
  walk(main);
  return { kept, fresh };
}
// Moving a box between #main and the stand-in loses the scroll position of its inner scrollers: remember and put back.
const SCROLLERS = ".cc-body, .tblwrap, pre, .scroll, .oe-tbl tbody";
function scrollSave(root) { const out = []; root.querySelectorAll(SCROLLERS).forEach((e) => { if (e.scrollTop || e.scrollLeft) out.push([e, e.scrollTop, e.scrollLeft]); }); return out; }
function scrollRestore(list) { for (const [e, t, l] of list || []) if (e.isConnected) { e.scrollTop = t; e.scrollLeft = l; } }
function ghostDrop() {  // a real page change while a re-render was pending: forget the stand-in
  const g = document.getElementById("main_ghost"); if (!g) return;
  (S._ghostCharts || []).forEach((c) => c.destroy()); S._ghostCharts = null; g.remove();
  const m = $("#main"); m.classList.remove("staging"); m.style.cssText = ""; S._morphing = false;
}
let _rrBusy = false, _rrAgain = false;
async function rerender() {
  if (_rrBusy) { _rrAgain = true; return; }
  _rrBusy = true;
  try { await route(true); } catch (e) { console.error("rerender", e); }
  finally { _rrBusy = false; if (_rrAgain) { _rrAgain = false; rerender(); } }
}

async function route(keep) {
  const gen = (S._gen = (S._gen || 0) + 1);
  S._scrolled = false; S._noScroll = !!keep;
  if (!keep) S._tstate = new Map();  // table sort/filter state survives re-renders, not navigation
  if (S.pending?.size) { S._t = new Set(); S._order = []; }  // sections.js: record which not-yet-loaded sections each card reads
  let [view, ...rest] = (location.hash.replace(/^#\/?/, "").split("?")[0] || (isUserRole() ? "my" : "overview")).split("/");
  if (isUserRole() && !USER_VIEWS.has(view)) { view = "my"; rest = []; }
  const arg = decodeURIComponent(rest.join("/"));
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.r === view || (view === "device" && a.dataset.r === "devices") || (view === "endpoint" && a.dataset.r === "endpoints") || (view === "k8spod" && a.dataset.r === "k8s") || ((view === "tls" || view === "netnotes") && a.dataset.r === "dns")));
  document.querySelectorAll("#nav .ngroup").forEach((g) => { g.classList.toggle("active", !!g.querySelector("a.active")); g.classList.remove("open"); });
  const el = $("#main");
  const morph = !!keep && el.childElementCount > 0 && el.dataset.view === view && view !== "chat";  // chat keeps live stream state: plain render
  if (morph) {
    let g = document.getElementById("main_ghost");
    if (!g) {  // the page on screen moves into the stand-in; #main is rebuilt hidden underneath
      g = document.createElement("main"); g.id = "main_ghost"; g.setAttribute("aria-hidden", "true");
      const sc = scrollSave(el);
      g.append(...el.childNodes); el.after(g);  // after #main: getElementById() keeps finding the new page's elements first
      scrollRestore(sc); S._ghostScroll = sc;
      S._ghostCharts = S.charts; S._ghostY = window.scrollY;
    } else { S.charts.forEach((c) => c.destroy()); el.innerHTML = ""; }  // a newer re-render replaces the half-built one
    S.charts = [];
    const r = g.getBoundingClientRect();
    el.classList.add("staging"); el.style.cssText = `top:${r.top + window.scrollY}px;left:${r.left + window.scrollX}px;width:${r.width}px`;
    S._morphing = true;
  } else {
    ghostDrop();
    S.charts.forEach((c) => c.destroy()); S.charts = [];
    el.innerHTML = "";
  }
  el.dataset.view = view;
  if (!keep) auditView(location.hash || "#/" + view);
  let p;
  try { p = (V[view] || V.overview)(el, arg); S._t = null; if (p && p.then) p.then(() => flushCharts(), () => {}); }  // async views queue charts after the first flush
  catch (e) { console.error(e); el.innerHTML = `<div class="card"><h2>Render error</h2><pre>${esc(e.stack || e)}</pre></div>`; }
  try {
    flushCharts(); if (!keep && !S._scrolled) window.scrollTo(0, 0);
    const at = !keep && hq().get("at"); if (at) setTimeout(() => document.getElementById(at)?.scrollIntoView({ block: "start" }), 0);
    if (p && p.then) await p.catch(() => {});  // let callers (rerender) know the view's own content is actually in the DOM
  } catch (e) { console.error("route", e); }
  if (morph && gen === S._gen) {  // newest render: swap unchanged boxes back in, show it (always - even after an error above)
    const g = document.getElementById("main_ghost"), oldCharts = S._ghostCharts || [];
    try { if (g) morphApply(el, [...g.childNodes]); } catch (e) { console.error("morph", e); }
    const live = (c) => c.canvas && el.contains(c.canvas);
    oldCharts.forEach((c) => { if (!live(c)) c.destroy(); });
    S.charts.forEach((c) => { if (!live(c)) c.destroy(); });
    S.charts = [...oldCharts.filter(live), ...S.charts.filter(live)];
    S._ghostCharts = null; g?.remove();
    el.classList.remove("staging"); el.style.cssText = ""; S._morphing = false;
    window.scrollTo(0, S._ghostY ?? window.scrollY); scrollRestore(S._ghostScroll); S._ghostScroll = null;
    window.dispatchEvent(new Event("resize"));  // charts kept from the old page re-measure if their box moved
  }
}

// Small "working" pill (bottom right) for loads that keep the current page on screen.
function busyPill(on, text) {
  let b = document.getElementById("busyPill");
  if (!on) { b?.remove(); return; }
  if (!b) { b = document.createElement("div"); b.id = "busyPill"; b.setAttribute("role", "status"); document.body.appendChild(b); }
  b.innerHTML = `<i class="spin"></i> ${esc(text || "Updating…")}`;
}
// Loading another time range (or the same one again, ⟳ or after a rule change) keeps the current page on screen
// while the data downloads, then updates it in place (rerender): no blank "Loading…" page.
// Pages that never read the time range data (S.snap / risk / issues / acks): on first load they render straight away, in parallel with
// the range download, instead of waiting for it. Their own data comes from their own endpoints.
const SNAP_FREE = new Set(["aireview", "aiconfig", "training"]);
const curView = () => (location.hash.replace(/^#\/?/, "").split("?")[0] || "").split("/")[0];
async function loadSnap(id) {
  const soft = !!S.snap && $("#main").childElementCount > 0 && !$("#main > .loading:only-child");
  const early = !S.snap && SNAP_FREE.has(curView()) && $("#main").dataset.view === curView();  // already rendered by init()
  if (soft) busyPill(true, "Loading time range…");
  else if (!early) $("#main").innerHTML = `<div class="loading">Loading time range…</div>`;
  let got;
  try { got = await Promise.all([api("/api/snapshot?id=" + encodeURIComponent(id)), api("/api/history"), api("/api/registry"), api("/api/issues").catch(() => null), api("/api/risk?id=" + encodeURIComponent(id)).catch(() => null), api("/api/acks").catch(() => ({}))]); }
  finally { if (soft) busyPill(false); }
  const [snap, hist, reg, iss, rsk, acks] = got;
  S.acks = acks || {}; S.corr = null; S.lateral = null;
  S.snap = snap; S.reg = reg; S.issues = iss; S.risk = rsk;
  window.sectionsSetup?.(snap);  // a time range still being collected: placeholders + proxies, sections arrive after the first render
  // the time range: a collected range carries its own
  const gen = Date.parse(snap.raw.generated);
  S.range = snap.range ? { start: snap.range.start, end: snap.range.end } : { start: new Date(gen - (+snap.raw.hours || 24) * 36e5).toISOString(), end: new Date(gen).toISOString() };
  // trend charts: the baseline records inside the range when there are at least two, else all of them
  const rs = Date.parse(S.range.start), re = Date.parse(S.range.end) + 6e5, inR = hist.filter((h) => { const t = Date.parse(h.generated); return t >= rs && t <= re; });
  S.hist = inR.length >= 2 ? inR : hist; S.histInRange = inR.length >= 2;
  window.rangeLabel?.(); window.oePaintCount?.();  // Open events badge: the new time range's count
  const ic = $("#issueCount"); const nrec = (iss?.open || []).filter((x) => x.recurring).length;
  if (ic) { ic.textContent = nrec; ic.style.display = nrec ? "" : "none"; } _hnbi = null; window.sectionsBuildIndex ? window.sectionsBuildIndex() : buildIndex();
  $("#foot").textContent = `time range ${new Date(S.range.start).toLocaleString()} – ${new Date(S.range.end).toLocaleString()} (collected for this range)`;
  if (soft) rerender(); else if (!(early && $("#main").dataset.view === curView())) route();
  window.sectionsStart?.();
}
// Server-side data changed (a suppression rule added / removed): fetch the open snapshot again and update the page in place.
const refreshData = () => (S.snap ? loadSnap(S.snap.id) : rerender());
async function init() {
  try {  // site-specific names/IPs come from the server after login
    Object.assign(SITE, await api("/api/site")); Object.assign(HOST_IP_HINTS, SITE.host_ips || {});
    if (SITE.site_name) { document.querySelectorAll(".brand small").forEach((e) => (e.textContent = SITE.site_name)); document.title = "Syn · " + SITE.site_name; }
  } catch (_) { /* not signed in yet */ }
  S.me = await api("/api/me"); document.body.dataset.role = S.me.role;
  if (S.me.welcome) setTimeout(() => window.welcomeShow?.(), 0);  // brand-new account: guided setup
  { const b = document.getElementById("userBox"); if (b && S.me.user) { b.innerHTML = `<a href="#/account" title="My account / change password"><i class="ic ic-user" aria-hidden="true"></i>${esc(S.me.user)}</a> <span class="badge sev-info" title="Your access level">${esc(S.me.role_name || S.me.role)}</span> <button id="logout">Sign out</button>`;
    document.getElementById("logout").onclick = async () => { await apiPost("/api/logout", {}).catch(() => {}); location.href = "/login"; }; } }
  if (isUserRole()) {  // assigned-devices view only: no snapshot data is loaded (the server would refuse it anyway)
    $("#nav").innerHTML = `<a href="#/my" data-r="my">My devices</a><a href="#/alerts" data-r="alerts">Alerts <span class="alert-count badge sev-high" style="display:none"></span></a>`;
    document.querySelectorAll("header .snap").forEach((e) => e.id !== "userBox" && (e.style.display = "none"));
    $("#foot").textContent = "";
    return route();
  }
  if (!isAdmin()) document.querySelectorAll('#nav a[data-r="config"]').forEach((a) => (a.textContent = "Configuration (view)"));
  if (!isAdmin()) document.querySelectorAll("#nav a.admin-only").forEach((a) => a.remove());
  // ⟳: on the default window (last 24 h) move to the newest pre-collected one; a picked range reloads as it is
  $("#reload").onclick = async () => { if (window.isDefaultRange?.() || !S.snap) return window.loadDefaultRange(); loadSnap(S.snap.id); };
  S.snaps = true;  // set once signed in: the page works on time ranges only (there is no review-run list)
  if (SNAP_FREE.has(curView())) {  // render now; start the (CPU-heavy, unused here) snapshot download once the page's own
    // first data is in (window.viewCoreDone, called by the page), else the server's work on both slows the page by ~10x. Max 20 s wait.
    const ready = new Promise((res) => { window.viewCoreDone = res; setTimeout(res, 20000); });
    route(); await ready; window.viewCoreDone = null;
  }
  await window.initRange();
}
window.addEventListener("hashchange", () => (S.snap || isUserRole() || location.hash.startsWith("#/users") || (S.snaps && SNAP_FREE.has(curView()))) && route());

/* ----- My devices (User role): the events of the devices an admin assigned to this account ----- */
V.my = async (el) => {
  el.innerHTML = `<h1>My devices</h1><div class="sub">You can see the alerts and security events for the devices assigned to your account. Ask an admin if a device is missing.</div><div class="loading">Loading…</div>`;
  let M; try { M = await api("/api/my"); } catch (e) { el.querySelector(".loading").textContent = String(e.message || e); return; }
  el.querySelector(".loading").remove();
  if (!M.devices.length) { el.appendChild(card("No devices assigned", `<div class="empty">No devices are assigned to your account yet, so there is nothing to show. Ask an admin to assign your devices on the Users page.</div>`)); return; }
  el.appendChild(card(`Assigned devices (${M.devices.length})`, table(null, [{ k: "name", t: "Device", fmt: (v, d) => `<b>${esc(v || d.ips[0] || d.mac || d.id)}</b>${d.endpoint ? ' <span class="badge sev-info">endpoint</span>' : ""}` },
    { k: "ips", t: "IP", cls: "mono", fmt: (v) => esc((v || []).join(", ")) }, { k: "mac", t: "MAC", cls: "mono" }, { k: "last_seen", t: "Last seen", fmt: ft }], M.devices, { sort: "name", dir: 1, search: false })));
  const TY = { finding: "Finding", ids: "IDS", admin: "Admin login", host: "Endpoint", ti: "Threat intel", vuln: "Vulnerability", gw: "Gateway" };
  el.appendChild(card(`Security events (${M.events.length}) <span class="muted small">— snapshot ${esc(M.snapshot || "–")}</span>`, M.events.length ? table(null, [
    { k: "sev", t: "Severity", fmt: badge, sort: (x) => sevRank(x.sev) }, { k: "type", t: "Type", fmt: (v) => esc(TY[v] || v) },
    { k: "t0", t: "When", fmt: (v) => (v ? esc(new Date(v * 1000).toLocaleString()) : '<span class="muted">ongoing</span>'), sort: (x) => x.t0 || 0 },
    { k: "label", t: "Event", fmt: (v) => esc(v) }, { k: "ips", t: "Device", cls: "mono small", fmt: (v) => esc((v || []).join(", ")) },
    { k: "id", t: "Notes", sort: false, fmt: (v) => { const ns = M.unotes?.[v] || [], p = ns.some((x) => x.status === "pending");
      return `<button type="button" class="unote-btn${ns.length ? " has" : ""}" data-unote="${esc(v)}" title="Add a note for the network defenders"><i class="ic ic-note" aria-hidden="true"></i>${ns.length ? ` ${ns.length}${p ? " ⏳" : ""}` : ""}</button>`; } }], M.events, { sort: "t0" })
    : `<div class="empty">No security events for your devices in the latest snapshot.</div>`));
  // kbnotes.js's 📝 popover reads S.corr: give it just this user's events and their own notes (a User never loads correlations)
  S.corr = { events: Object.fromEntries(M.events.map((e) => [e.id, e])), unotes: M.unotes || {} };
  if (M.events.length) el.appendChild(card("Notes on your events", `<div class="small">Click 📝 on an event to tell the network defenders what it was (for example "that was me setting up a new TV"). A defender or admin reviews each note (⏳ until then); the AI only reads notes they approve. You see only your own notes.</div>`));
  el.appendChild(card("Urgent alerts", `<div class="small">Urgent alerts for your devices are on the <a href="#/alerts">Alerts</a> page, where you can also turn on push notifications.</div>`));
};
// Loading splash (index.html #synSplash): fade out once the first page has content, init() settles, or after 15 s
window.synSplashDone = () => { const s = document.getElementById("synSplash"); if (!s || s.classList.contains("out")) return;
  s.classList.add("out"); setTimeout(() => s.remove(), 400); };
{ const m = document.getElementById("main"), t0 = Date.now(), done = () => setTimeout(window.synSplashDone, Math.max(0, 500 - (Date.now() - t0)));
  if (m) { const ob = new MutationObserver(() => { if (m.querySelector(".card, table, canvas, .empty")) { ob.disconnect(); done(); } }); ob.observe(m, { childList: true, subtree: true }); }
  setTimeout(window.synSplashDone, 15000); }
// Wait for every page script (aireview.js etc. load after app.js) before routing: on a slow server /api/me can answer
// before the later scripts have run, and a direct load of #/aireview then fell back to Overview ("Render error ... 'raw'").
const scriptsReady = document.readyState === "loading" ? new Promise((res) => document.addEventListener("DOMContentLoaded", res, { once: true })) : Promise.resolve();
scriptsReady.then(init).catch((e) => ($("#main").innerHTML = `<div class="card"><h2>Failed to load</h2><pre>${esc(e.stack || e)}</pre></div>`)).finally(() => setTimeout(window.synSplashDone, 300));

/* ---------- suppress segmentation violations by IP address and ports ---------- */
// close a modal by tapping its backdrop: only when the press both starts and ends on the backdrop, so a tap on a
// button that moves under the finger (iOS keyboard / toolbar resizing the viewport) never dismisses the dialog
function backdropClose(d, close) {
  let down = false;
  d.addEventListener("pointerdown", (ev) => { down = ev.target === d; });
  d.addEventListener("click", (ev) => { if (down && ev.target === d) close(); down = false; });
}
window.backdropClose = backdropClose;
const touchUI = () => matchMedia("(pointer: coarse)").matches;
window.touchUI = touchUI;
function idsSupBtn(x) { return S.me && ["admin", "defender"].includes(S.me.role) ? `<button type="button" class="sup-btn ids-sup" data-sig="${esc(x.name)}" title="Suppress this IDS signature: hidden everywhere in Syn (Security Onion and UniFi are not changed)" aria-label="Suppress"><i class="ic ic-ban" aria-hidden="true"></i></button>` : ""; }
document.addEventListener("click", (e) => {
  const b = e.target.closest(".ids-sup"); if (!b) return;
  const d = document.createElement("div"); d.className = "modal-back";
  d.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <h3>🚫 Suppress IDS signature</h3>
    <div class="small muted" style="margin-bottom:8px">The signature is hidden everywhere in Syn (Posture, correlation, AI pipeline). Security Onion and UniFi are not changed. Leave Host empty for <b>all hosts</b>, or enter one IP (<span class="mono">*</span> allowed) to hide it only for that host. Remove the rule under Settings → Configuration → Suppress rules.</div>
    <div class="form-grid"><label>Signature</label><input class="is-sig"><label>Host (optional)</label><input class="is-host" placeholder="all hosts"></div>
    <div class="actions"><button type="button" class="is-ok primary">Suppress</button><button type="button" class="is-cancel">Cancel</button><span class="small is-msg"></span></div></div>`;
  document.body.appendChild(d);
  const q = (c) => d.querySelector(c), close = () => d.remove();
  q(".is-sig").value = b.dataset.sig;
  q(".is-cancel").onclick = close; backdropClose(d, close);
  q(".is-ok").onclick = async () => {
    q(".is-ok").disabled = true; q(".is-msg").textContent = "saving…";
    try { await apiPost("/api/llm/review-limits", { ids_suppress: { sig: q(".is-sig").value.trim(), host: q(".is-host").value.trim() } }); close(); refreshData(); }
    catch (err) { q(".is-ok").disabled = false; q(".is-msg").textContent = "error: " + (err.message || err); }
  };
});
function segSupBtn(x) { return S.me && ["admin", "defender"].includes(S.me.role) ? `<button type="button" class="sup-btn seg-sup" data-src="${esc(x.src)}" data-dst="${esc(x.dst)}" data-port="${esc(x.port)}" title="Suppress segmentation violations by IP address and ports: hidden everywhere and never sent to the correlation" aria-label="Suppress"><i class="ic ic-ban" aria-hidden="true"></i></button>` : ""; }
document.addEventListener("click", (e) => {
  const b = e.target.closest(".seg-sup"); if (!b) return;
  const d = document.createElement("div"); d.className = "modal-back";
  d.innerHTML = `<div class="modal" role="dialog" aria-modal="true">
    <h3>🚫 Suppress segmentation violations</h3>
    <div class="small muted" style="margin-bottom:8px">Every flow matching ALL fields you fill in is hidden everywhere (Posture, Risk, Lateral movement, Fix list) and is <b>not sent to the correlation, research or AI pipeline</b>. Use <span class="mono">*</span> in an IP (e.g. <span class="mono">10.1.*</span>); several ports separated by commas; leave a field empty for any. Remove the rule under Settings → Configuration → Suppress rules.</div>
    <div class="form-grid"><label>Source IP</label><input class="ss-src"><label>Destination IP</label><input class="ss-dst"><label>Ports</label><input class="ss-ports"></div>
    <div class="actions"><button type="button" class="ss-ok primary">Suppress</button><button type="button" class="ss-cancel">Cancel</button><span class="small ss-msg"></span></div></div>`;
  document.body.appendChild(d);
  const q = (c) => d.querySelector(c), close = () => d.remove();
  q(".ss-src").value = b.dataset.src; q(".ss-dst").value = b.dataset.dst; q(".ss-ports").value = b.dataset.port;
  q(".ss-cancel").onclick = close; backdropClose(d, close);
  q(".ss-ok").onclick = async () => {
    q(".ss-ok").disabled = true; q(".ss-msg").textContent = "saving…";
    try { await apiPost("/api/llm/review-limits", { seg_suppress: { src: q(".ss-src").value.trim(), dst: q(".ss-dst").value.trim(), ports: q(".ss-ports").value.trim() } }); close(); refreshData(); }
    catch (err) { q(".ss-ok").disabled = false; q(".ss-msg").textContent = "error: " + (err.message || err); }
  };
});
