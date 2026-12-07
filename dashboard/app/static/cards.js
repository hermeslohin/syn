// Collapsible + rearrangeable boxes: every titled .card in #main can be shrunk/expanded by clicking its title and
// dragged to a new place by its ⠿ grip (mouse or touch). Default: the first 3 boxes on a page are open, the rest collapsed.
// Boxes are also resizable from their bottom-right corner: width + height on desktop, height only on phones (<= 900px).
// Collapse state, box order and sizes are remembered per page in this browser (localStorage), saved on every change.
(() => {
  const main = document.getElementById("main"); if (!main) return;
  const KEY = "netmon_cards", OPEN_N = 3;
  let saved = {}; try { saved = JSON.parse(localStorage.getItem(KEY) || "{}"); } catch (_) {}
  const view = () => (location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] || "overview");
  const title = (h) => (h.childNodes[0]?.textContent || h.textContent).replace(/\(.*?\)|\d[\d,.]*/g, "").replace(/\s+/g, " ").trim().slice(0, 80);
  const id = (c) => view() + "|" + title(c.querySelector(":scope > h2"));
  const LKEY = "netmon_layout";
  let layout = {}; try { layout = JSON.parse(localStorage.getItem(LKEY) || "{}"); } catch (_) {}
  const saveLayout = () => { try { localStorage.setItem(LKEY, JSON.stringify(layout)); } catch (_) {} };
  const SKEY = "netmon_sizes", mobile = window.matchMedia("(max-width: 900px)");
  let sizes = {}; try { sizes = JSON.parse(localStorage.getItem(SKEY) || "{}"); } catch (_) {}
  const saveSizes = () => { try { localStorage.setItem(SKEY, JSON.stringify(sizes)); } catch (_) {} };
  // top-level, titled boxes only (nested cards and the Alerts settings panel are left alone)
  const boxes = () => [...main.querySelectorAll(".card")].filter((c) => c.querySelector(":scope > h2") && !c.parentElement.closest(".card, .slide"));
  const set = (c, collapsed, remember) => {
    c.classList.toggle("collapsed", collapsed); const h = c.querySelector(":scope > h2"); if (h) h.setAttribute("aria-expanded", String(!collapsed));
    if (c.dataset.cc) setTimeout(() => cue(c), 0);
    if (!collapsed) setTimeout(() => { window.dispatchEvent(new Event("resize")); if (c.classList.contains("cc-sized")) applySizes(); }, 0);  // charts sized while hidden; a sized box re-checks its rows
    if (!collapsed && c.isConnected) c.dispatchEvent(new CustomEvent("cc-open", { bubbles: true }));  // on-demand content (related.js) fills in now
    if (remember) { saved[id(c)] = collapsed ? 1 : 0; try { localStorage.setItem(KEY, JSON.stringify(saved)); } catch (_) {} }
  };
  const at = () => new URLSearchParams(location.hash.split("?")[1] || "").get("at");
  function enhance() {
    const list = boxes(), target = at();
    // boxes inside the ?at= section (from that .sec-head to the next one) open too
    const tEl = target && document.getElementById(target), inSec = new Set();
    if (tEl?.classList.contains("sec-head")) { const all = [...main.querySelectorAll(".sec-head, .card")]; let on = false;
      for (const x of all) { if (x.classList.contains("sec-head")) on = x === tEl; else if (on) inSec.add(x); } }
    let fresh = 0;
    list.forEach((c, i) => {
      if (c.dataset.cc) { wrapBody(c);  // content added after enhancing goes into the scroll body too
        if (c.dataset.auto && c.dataset.auto !== c._auto) { c._auto = c.dataset.auto; set(c, c._auto === "closed", false); }  // re-rendered in place
        return; }
      c.dataset.cc = "1"; fresh++;
      const h = c.querySelector(":scope > h2"); h.classList.add("cc-h"); h.setAttribute("role", "button"); h.tabIndex = 0;
      wrapBody(c);
      const mo = document.createElement("button"); mo.type = "button"; mo.className = "cc-more"; mo.textContent = "More below ↓"; mo.tabIndex = -1; c.appendChild(mo);
      // "More above" sits between the title and the body (in flow, like "More below") and fades in once scrolled down
      const ma = document.createElement("button"); ma.type = "button"; ma.className = "cc-above"; ma.textContent = "More above ↑"; ma.tabIndex = -1;
      const bd = c.querySelector(":scope > .cc-body"); bd ? bd.before(ma) : h.after(ma);
      const rs = document.createElement("div"); rs.className = "cc-rs"; rs.title = "Drag to resize · double-click to reset"; c.appendChild(rs);
      const g = document.createElement("span"); g.className = "cc-grip"; g.textContent = "⠿"; g.title = "Drag to move this box"; g.setAttribute("aria-hidden", "true"); h.appendChild(g);
      const k = id(c), pref = saved[k];
      // a drill-down filter or ?at= target must be visible
      const must = c.querySelector(".fchips") || inSec.has(c) || (target && (c.id === target || c.querySelector("#" + CSS.escape(target))));
      // data-open="1": a page's key box starts open even past the first 3 (the user's own toggle still wins)
      // data-auto="open"/"closed": the page decides from its content (Open events: boxes with rows open, empty ones closed),
      // ahead of the remembered toggle, so a box that gains rows is never left collapsed
      const auto = c.dataset.auto; c._auto = auto;
      set(c, must ? false : auto ? auto === "closed" : pref != null ? !!pref : c.dataset.open === "1" ? false : i >= OPEN_N, false);
    });
    bar(list);
    snapshotKeys();  // key every container by its ORIGINAL first box now, before anything is moved
    if (fresh) restore();  // only when boxes were (re)rendered - re-ordering on every DOM change can oscillate
    applySizes();
    list.forEach(watchScroll);
  }

  /* ---------- default size + scroll cues ----------
     Every box's content sits in a .cc-body; unsized boxes are capped a bit below the screen height (CSS), so a long
     list scrolls inside its box with the title still visible. Users can drag the corner to make it bigger. Scroll cues:
     fading edges where there is more (CSS), visible scrollbars, and a "More below ↓" pill while content is hidden. */
  function wrapBody(c) {
    let b = c.querySelector(":scope > .cc-body");
    const h2 = c.querySelector(":scope > h2");
    const stray = [...c.childNodes].filter((n) => n !== b && n !== h2 && !(n.nodeType === 1 && n.matches(".cc-rs, .cc-more, .cc-above, .cc-fade"))
      && !(n.nodeType === 3 && !n.textContent.trim()));
    if (!stray.length) return;
    if (!b) { b = document.createElement("div"); b.className = "cc-body"; const a = c.querySelector(":scope > .cc-above"), h = c.querySelector(":scope > h2");
      a ? a.after(b) : h ? h.after(b) : c.prepend(b); }
    stray.forEach((n) => b.appendChild(n));
    [...b.children].forEach((x) => { if (x.querySelector(":scope > .tblwrap")) x.classList.add("cc-tw"); });  // table wrappers
    c.classList.toggle("cc-chart", !!b.querySelector(":scope > .chart") && !b.querySelector(".tblwrap"));
  }
  const scrollers = (c) => { const b = c.querySelector(":scope > .cc-body"); return b ? [b, ...b.querySelectorAll(".tblwrap, pre")] : []; };
  function cue(c) {
    if (c.classList.contains("collapsed")) {  // nothing to measure in a closed box (reading layout here cost ~1 s on long pages)
      for (const k of ["cc-has-more", "cc-has-above", "cc-can-more"]) if (c.classList.contains(k)) c.classList.remove(k);
      return;
    }
    let more = null, up = null, can = false;
    for (const s of scrollers(c)) {
      // only a real scroller counts: a table wrapper with overflow-y visible is taller than its box but scrolls with the
      // body, so it must not keep "More below" on after the body reaches its end
      const oy = s === scrollers(c)[0] || /auto|scroll/.test(getComputedStyle(s).overflowY);
      const vy = oy && s.scrollHeight - s.clientHeight > 4, vx = s.scrollWidth - s.clientWidth > 4;
      const xm = vx && s.scrollWidth - s.clientWidth - s.scrollLeft > 12, w = s.parentElement;
      if (w && w.classList.contains("cc-tw") && w.classList.contains("sc-x-more") !== xm) w.classList.toggle("sc-x-more", xm);
      if (vy && s.offsetParent) can = true;
      if (!more && vy && s.offsetParent && s.scrollHeight - s.clientHeight - s.scrollTop > 12) more = s;
      if (!up && vy && s.offsetParent && s.scrollTop > 12) up = s;
    }
    if (c._more !== more) { c._more?.classList.remove("sc-more-y"); more?.classList.add("sc-more-y"); }
    if (c._up !== up) { c._up?.classList.remove("sc-up-y"); up?.classList.add("sc-up-y"); }
    c._more = more; c._up = up; const open = !c.classList.contains("collapsed"), hm = !!more && open, ha = !!up && open;
    if (c.classList.contains("cc-has-more") !== hm) c.classList.toggle("cc-has-more", hm);  // only touch the DOM on change
    if (c.classList.contains("cc-has-above") !== ha) c.classList.toggle("cc-has-above", ha);
    // "More below" stays in the layout while the box can scroll and fades out at the bottom (cc-has-more off), instead of jumping away
    const cm = can && !c.classList.contains("collapsed");
    if (c.classList.contains("cc-can-more") !== cm) c.classList.toggle("cc-can-more", cm);
  }
  const ro = typeof ResizeObserver === "function" ? new ResizeObserver((es) => es.forEach((e) => { const c = e.target.closest(".card[data-cc]"); if (c) cue(c); })) : null;
  function watchScroll(c) {
    if (!c._ccw) { c._ccw = 1; const b = c.querySelector(":scope > .cc-body"); if (b && ro) ro.observe(b); }
    if (ro) c.querySelectorAll(":scope > .cc-body .tblwrap").forEach((t) => { if (!t._ccw) { t._ccw = 1; ro.observe(t); } });
    cue(c);
  }
  // Box height cap fixed in px from the screen height at load (and on rotation / real width changes only), so the
  // iOS address bar hiding/showing while scrolling never resizes boxes or redraws their charts.
  let capW = 0;
  const setCap = () => { if (innerWidth === capW) return; capW = innerWidth;
    document.documentElement.style.setProperty("--cc-cap", Math.max(320, innerHeight - (innerWidth <= 900 ? 120 : 150)) + "px"); };
  setCap(); addEventListener("resize", setCap); addEventListener("orientationchange", () => { capW = 0; setTimeout(setCap, 300); });
  const pend = new Set(); let raf2 = 0;
  document.addEventListener("scroll", (e) => { const c = e.target?.closest?.(".card[data-cc]"); if (!c) return; pend.add(c);
    if (!raf2) raf2 = requestAnimationFrame(() => { raf2 = 0; pend.forEach(cue); pend.clear(); }); }, { capture: true, passive: true });
  main.addEventListener("click", (e) => { const m = e.target.closest(".cc-more, .cc-above"); if (!m) return;
    const c = m.parentElement, up = m.classList.contains("cc-above"), s = up ? c._up : c._more;
    if (s) s.scrollBy({ top: (up ? -1 : 1) * Math.max(120, s.clientHeight * 0.8), behavior: "smooth" }); }, true);

  /* ---------- sizes: {view: {boxId: {h: px, w: % of its row}}} ----------
     Height: fixed px, content scrolls inside (charts stretch to fill). Width (desktop only): % of the box's row;
     a grid row with any sized box switches to flex-wrap so neighbours share the rest of the row. */
  const MIN_BASIS = { g2: 460, g3: 360, g4: 280 };
  function flexify(grid) {
    if (!grid.classList.contains("grid") || grid.classList.contains("cc-flex")) return;
    const k = Object.keys(MIN_BASIS).find((c) => grid.classList.contains(c));
    grid.style.setProperty("--cc-min", (MIN_BASIS[k] || 320) + "px"); grid.classList.add("cc-flex");
  }
  // A saved height never hides a box's rows: it is applied as at least min(content, KEEP_H) px, so a box shrunk while it
  // was empty (on a phone a scroll that starts on the bottom grip resizes it) still shows its rows once it has some.
  const KEEP_H = 320;
  function applyOne(c, z, live) {  // live: being resized right now (the person may shrink it as far as they like)
    let h = z && z.h ? z.h : 0;
    if (h && !live && h < KEEP_H && !c.classList.contains("collapsed")) {
      c.style.height = ""; const nat = c.scrollHeight;
      h = Math.max(h, Math.min(nat, KEEP_H));
    }
    c.style.height = h ? h + "px" : ""; c.classList.toggle("cc-sized", !!h);
    const p = c.parentElement, inGrid = p.classList.contains("grid");
    if (z && z.w && !mobile.matches) {
      if (inGrid) { flexify(p); c.style.flex = `0 1 calc(${z.w}% - 14px)`; c.style.width = ""; }
      else { c.style.width = z.w + "%"; c.style.flex = ""; }
    } else { c.style.flex = ""; c.style.width = ""; }
  }
  function applySizes() {
    const S = sizes[view()] || {}, ids = uid();
    for (const [c, k] of ids) if (S[k] || c.style.height || c.style.flex || c.style.width) applyOne(c, S[k]);
    main.querySelectorAll(".grid.cc-flex").forEach((g) => {  // back to a normal grid when nothing in it is sized any more
      if (mobile.matches || ![...g.children].some((x) => x.style.flex)) g.classList.remove("cc-flex"); });
  }
  mobile.addEventListener("change", applySizes);
  let rsz = null;
  main.addEventListener("pointerdown", (e) => {
    const h = e.target.closest(".cc-rs"); if (!h || e.button > 0) return;
    const c = h.parentElement; if (c.classList.contains("collapsed")) return;
    e.preventDefault(); e.stopPropagation();
    const r = c.getBoundingClientRect(), row = c.parentElement.getBoundingClientRect();
    rsz = { c, id: e.pointerId, x: e.clientX, y: e.clientY, w: r.width, h: r.height, rowW: row.width, mob: mobile.matches,
      inGrid: c.parentElement.classList.contains("grid") };
    h.setPointerCapture?.(e.pointerId); document.body.classList.add(rsz.mob ? "cc-rs-v" : "cc-rs-on");
  });
  /* Snapping: while resizing, the moving right/bottom edge snaps (within SNAP px) to the edges of the other boxes
     on screen (their right/bottom edges, or their left/top edge minus the 14px gap), so boxes line up across rows.
     Same-line siblings in a flex row are skipped for x (their width depends on ours). Hold Alt to resize freely. */
  const SNAP = 12, GAP = 14;
  const guide = (ax) => { let g = document.querySelector(".cc-guide-" + ax);
    if (!g) { g = document.createElement("div"); g.className = "cc-guide cc-guide-" + ax; document.body.appendChild(g); } return g; };
  const hideGuides = () => document.querySelectorAll(".cc-guide").forEach((g) => g.remove());
  function snapTargets(c) {
    const r = c.getBoundingClientRect(), xs = [], ys = [];
    for (const o of boxes()) {
      if (o === c || o.classList.contains("cc-dragging")) continue;
      const q = o.getBoundingClientRect();
      if (!q.width || q.bottom < -200 || q.top > innerHeight + 200) continue;
      const sameLine = o.parentElement === c.parentElement && Math.abs(q.top - r.top) < 4;
      if (sameLine) ys.push(q.bottom);
      else { xs.push(q.right, q.left - GAP); ys.push(q.bottom, q.top - GAP); }
    }
    const row = c.parentElement.getBoundingClientRect(); xs.push(row.right);
    return { xs, ys };
  }
  const nearest = (v, list) => { let b = null, d = SNAP + 1;
    for (const t of list) { const k = Math.abs(t - v); if (k < d) { d = k; b = t; } } return b; };
  main.addEventListener("pointermove", (e) => {
    if (!rsz || e.pointerId !== rsz.id) return;
    const r = rsz.c.getBoundingClientRect(), T = e.altKey ? { xs: [], ys: [] } : snapTargets(rsz.c);
    let H = rsz.h + e.clientY - rsz.y, W = rsz.w + e.clientX - rsz.x;
    const sy = nearest(r.top + H, T.ys); if (sy !== null) H = sy - r.top;
    const z = { h: Math.max(90, Math.round(H)) };
    let sx = null;
    if (!rsz.mob) {
      sx = nearest(r.left + W, T.xs); if (sx !== null) W = sx - r.left;
      // grid boxes use flex-basis calc(w% - 14px); page-level boxes use width: w%
      const px = rsz.inGrid ? W + GAP : W;
      z.w = Math.min(100, Math.max(20, Math.round((px / rsz.rowW) * 100000) / 1000));
    } else z.w = (sizes[view()] || {})[uid().get(rsz.c)]?.w;  // phones keep the desktop width setting untouched
    rsz.z = z; applyOne(rsz.c, z, true);
    const gx = guide("x"), gy = guide("y");
    gx.style.cssText = sx === null ? "display:none" : `left:${sx}px`;
    gy.style.cssText = sy === null ? "display:none" : `top:${sy}px`;
  });
  const rsEnd = (e) => {
    if (!rsz || (e && e.pointerId !== rsz.id)) return;
    const { c, z } = rsz; rsz = null; document.body.classList.remove("cc-rs-on", "cc-rs-v"); hideGuides();
    if (!z) return;
    const k = uid().get(c); (sizes[view()] = sizes[view()] || {})[k] = z; saveSizes(); bar(boxes());
    setTimeout(() => window.dispatchEvent(new Event("resize")), 0);
  };
  main.addEventListener("pointerup", rsEnd); main.addEventListener("pointercancel", rsEnd);
  main.addEventListener("dblclick", (e) => {
    const h = e.target.closest(".cc-rs"); if (!h) return;
    const c = h.parentElement, k = uid().get(c);
    if (sizes[view()]) { delete sizes[view()][k]; if (!Object.keys(sizes[view()]).length) delete sizes[view()]; saveSizes(); }
    applyOne(c, null); applySizes(); bar(boxes()); setTimeout(() => window.dispatchEvent(new Event("resize")), 0);
  });

  /* ---------- order: units = boxes; a "container" is the box's parent (a grid row or the page itself) ----------
     Saved per page as {containerKey: [box ids in order]}. containerKey = "main" for the page, else the id of the box
     that was FIRST in that grid when the page rendered (stable across visits). Restoring refills each container's
     box slots in the saved order, so headings, KPIs and tables around the boxes stay where they are. */
  // Each box's id is stamped ONCE, in the order the page rendered it. Boxes with the same title get #2, #3... If ids were
  // recomputed from the current page order, moving one same-named box would swap their ids, the next pass would move
  // them back, and so on forever (the two "IDS signatures" boxes flashed between two places).
  const uid = () => {
    const bx = boxes(), used = new Set(bx.map((c) => c.dataset.ccUid).filter(Boolean)), m = new Map();
    bx.forEach((c) => { if (!c.dataset.ccUid) { const k = id(c); let u = k, n = 1; while (used.has(u)) u = `${k}#${++n}`; c.dataset.ccUid = u; used.add(u); }
      m.set(c, c.dataset.ccUid); });
    return m;
  };
  const ckey = (el, ids) => (el === main ? "main" : el.dataset.ccKey || (el.dataset.ccKey = ids.get([...el.children].find((x) => ids.has(x))) || ""));
  function snapshotKeys() {  // remember each container's key from its original first box
    const ids = uid(); boxes().forEach((c) => ckey(c.parentElement, ids)); return ids;
  }
  let restoring = false;
  function restore() {
    const L = layout[view()]; if (!L || restoring) return;
    const ids = snapshotKeys(), byId = new Map([...ids].map(([c, k]) => [k, c]));
    const conts = new Map(); [...ids.keys()].forEach((c) => { const p = c.parentElement; conts.set(ckey(p, ids), p); });
    restoring = true;
    try {
      for (const [k, order] of Object.entries(L)) {
        const cont = conts.get(k); if (!cont) continue;
        const want = order.map((i) => byId.get(i)).filter(Boolean);
        const here = [...cont.children].filter((x) => ids.has(x));
        const rest = here.filter((x) => !want.includes(x));   // boxes this layout doesn't mention keep their place, after
        const seq = [...want, ...rest];
        if (seq.length === here.length && seq.every((x, i) => x === here[i])) continue;  // already in order
        const slots = here.map((x) => { const m = document.createComment("slot"); x.before(m); return m; });
        seq.forEach((x, i) => { const m = slots[i]; if (m) m.before(x); else (slots[slots.length - 1] || cont.lastChild).after(x); });
        slots.forEach((m) => m.remove());
      }
    } finally { setTimeout(() => (restoring = false), 0); }
  }
  function record() {
    const ids = snapshotKeys(), L = {};
    boxes().forEach((c) => { const k = ckey(c.parentElement, ids); (L[k] = L[k] || []).push(ids.get(c)); });
    layout[view()] = L; saveLayout(); bar(boxes());
  }

  // ---- dragging (pointer events: mouse, pen and touch) ----
  let drag = null;
  main.addEventListener("pointerdown", (e) => {
    const g = e.target.closest(".cc-grip"); if (!g || e.button > 0) return;
    const c = g.closest(".card"); e.preventDefault(); e.stopPropagation();
    const r = c.getBoundingClientRect();
    const ph = document.createElement("div"); ph.className = "card cc-ph"; ph.style.height = r.height + "px";
    if (c.classList.contains("span")) ph.classList.add("span");
    c.before(ph);
    Object.assign(c.style, { position: "fixed", left: r.left + "px", top: r.top + "px", width: r.width + "px", zIndex: 70, pointerEvents: "none" });
    c.classList.add("cc-dragging"); document.body.classList.add("cc-drag-on");
    drag = { c, ph, dx: e.clientX - r.left, dy: e.clientY - r.top, id: e.pointerId, y: e.clientY };
    g.setPointerCapture?.(e.pointerId);
  });
  function place(x, y) {
    const el = document.elementFromPoint(x, y); if (!el) return;
    const t = el.closest(".card[data-cc]");
    if (t && t !== drag.c && main.contains(t) && !t.parentElement.closest(".card, .slide")) {
      const r = t.getBoundingClientRect(), p = getComputedStyle(t.parentElement);
      const inRow = ((p.display === "grid" && p.gridTemplateColumns.split(" ").length > 1) || p.display === "flex") && !t.classList.contains("span");
      const after = inRow ? x > r.left + r.width / 2 : y > r.top + r.height / 2;
      after ? t.after(drag.ph) : t.before(drag.ph);
      drag.ph.classList.toggle("span", drag.c.classList.contains("span"));
      return;
    }
    const gEl = el.closest(".grid");  // empty part of a grid row: drop at its end
    if (gEl && main.contains(gEl) && gEl !== drag.ph.parentElement && !gEl.closest(".card")) gEl.appendChild(drag.ph);
  }
  let raf = 0;
  main.addEventListener("pointermove", (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    drag.c.style.left = e.clientX - drag.dx + "px"; drag.c.style.top = e.clientY - drag.dy + "px"; drag.y = e.clientY;
    place(e.clientX, e.clientY);
    if (!raf) { const tick = () => {  // auto-scroll near the top/bottom edge
      if (!drag) { raf = 0; return; }
      const edge = 70, y = drag.y, v = y < edge ? -(edge - y) / 4 : y > innerHeight - edge ? (y - innerHeight + edge) / 4 : 0;
      if (v) window.scrollBy(0, v); raf = requestAnimationFrame(tick); }; raf = requestAnimationFrame(tick); }
  });
  const end = (e) => {
    if (!drag || (e && e.pointerId !== drag.id)) return;
    const { c, ph } = drag; drag = null;
    ph.replaceWith(c); c.removeAttribute("style"); c.classList.remove("cc-dragging"); document.body.classList.remove("cc-drag-on");
    setTimeout(() => window.dispatchEvent(new Event("resize")), 0);  // charts adopt their new width
    record();
  };
  main.addEventListener("pointerup", end); main.addEventListener("pointercancel", end);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drag) end(); });
  addEventListener("pagehide", () => { if (drag) end(); saveLayout(); });  // saved on every move; also flush on leave
  function bar(list) {  // page-level "Expand all / Collapse all", only when there is something to toggle
    let b = main.querySelector(":scope > .cc-bar");
    if (list.length < 2) { b?.remove(); return; }
    b?.querySelector("[data-cc=reset]")?.toggleAttribute("hidden", !layout[view()] && !sizes[view()]);
    if (!b) { b = document.createElement("div"); b.className = "cc-bar small";
      b.innerHTML = `<span class="muted cc-hint">Drag ⠿ to rearrange · drag a corner to resize</span><button type="button" data-cc="reset" title="Original order and sizes">Reset layout</button><button type="button" data-cc="open">Expand all</button><button type="button" data-cc="close">Collapse all</button>`;
      const h1 = main.querySelector(":scope > h1"); let after = h1; while (after?.nextElementSibling?.classList.contains("sub")) after = after.nextElementSibling;
      after ? after.after(b) : main.prepend(b);
      b.querySelector("[data-cc=reset]").toggleAttribute("hidden", !layout[view()] && !sizes[view()]); }
  }
  main.addEventListener("click", (e) => {
    const all = e.target.closest(".cc-bar [data-cc]");
    if (all?.dataset.cc === "reset") { delete layout[view()]; saveLayout(); delete sizes[view()]; saveSizes(); typeof rerender === "function" ? rerender() : location.reload(); return; }
    if (all) { boxes().forEach((c) => set(c, all.dataset.cc === "close", true)); return; }
    const h = e.target.closest(".cc-h"); if (!h || e.target.closest("a, button, input, select, label, summary, textarea, .cc-grip")) return;
    const c = h.parentElement, to = !c.classList.contains("collapsed");
    rowMates(c).forEach((x) => set(x, to, true));
  });
  // Boxes sitting side by side in one row at the same width open/close together (a row of 4 small charts expands as
  // one), so the row stays even. A stacked layout (phones) or a box resized to a different width toggles alone.
  function rowMates(c) {
    const p = c.parentElement, r = c.getBoundingClientRect();
    if (c.classList.contains("span") || !r.width) return [c];
    const m = [...p.children].filter((x) => x.dataset.cc && x.querySelector(":scope > h2") && !x.classList.contains("span")
      && !x.classList.contains("cc-dragging") && (() => { const q = x.getBoundingClientRect();
        return Math.abs(q.top - r.top) < 4 && Math.abs(q.width - r.width) < 4; })());
    return m.length > 1 ? m : [c];
  }
  main.addEventListener("keydown", (e) => { const h = e.target.closest?.(".cc-h"); if (h && (e.key === "Enter" || e.key === " ") && e.target === h) { e.preventDefault(); h.click(); } });
  let q = false; new MutationObserver(() => { if (q) return; q = true; requestAnimationFrame(() => { q = false; enhance(); }); }).observe(main, { childList: true, subtree: true });
  enhance();
})();
