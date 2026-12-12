"""Attack Flow (MITRE CTID, https://center-for-threat-informed-defense.github.io/attack-flow/) for the report builder.

The report model describes the attack it found as a small graph of steps through the `attack_flow` tool:

  {"name", "description", "steps": [{"id", "kind": action|condition|operator, ...}], "assets": [{"id", "name", ...}]}

clean() validates that (unknown references, bad ATT&CK ids and oversize text are fixed or reported back to the model),
to_stix() turns it into an Attack Flow 2.0 STIX 2.1 bundle (what Attack Flow Builder imports / opens with ?src=),
svg() draws it for the report page (no script: the report carries the dashboard CSP), table() lists the steps.

Everything here comes from a model that read attacker-controlled log data: all text is escaped by the caller's E().
"""
import html as _h
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone

EXT_ID = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"
EXT_AUTHOR = "identity--fb9c968a-745b-4ade-9b25-c324172197f4"
SCHEMA_URL = "https://center-for-threat-informed-defense.github.io/attack-flow/stix/attack-flow-schema-2.0.0.json"
DOCS_URL = "https://center-for-threat-informed-defense.github.io/attack-flow/"
SYN_NS = uuid.UUID("5d0f3c1e-8a52-4f9b-9a8e-3f2b7c9d1e01")  # namespace for Syn's stable STIX ids
CONFIDENCE = {"speculation": 0, "very-doubtful": 10, "doubtful": 30, "even-odds": 50, "probable": 70, "very-probable": 90, "certainty": 100}
KINDS = ("action", "condition", "operator")
MAX_STEPS, MAX_ASSETS = 40, 25
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")

# JSON schema of the tool's arguments (what the model sees)
TOOL_PROPS = {
    "name": {"type": "string", "description": "short name of the attack, e.g. 'SSH brute force then crypto-miner on nas'"},
    "description": {"type": "string", "description": "2-4 sentences: what the attacker did, start to end, per the evidence"},
    "confidence": {"type": "string", "enum": list(CONFIDENCE), "description": "how sure the whole flow is"},
    "steps": {"type": "array", "description": "the attack, in order. Wire it with next / on_true / on_false (ids of later steps).",
              "items": {"type": "object", "properties": {
                  "id": {"type": "string", "description": "short id you choose, e.g. a1, c1, o1"},
                  "kind": {"type": "string", "enum": list(KINDS),
                           "description": "action = one ATT&CK technique the attacker ran; condition = an outcome/state it produced "
                                          "(e.g. 'attacker has valid credentials'); operator = AND/OR joining several paths"},
                  "name": {"type": "string", "description": "action: technique name (Syn fills it from the ATT&CK id when empty)"},
                  "technique_id": {"type": "string", "description": "action: ATT&CK technique id, e.g. T1110.001"},
                  "tactic": {"type": "string", "description": "action: ATT&CK tactic id or name, e.g. TA0006 or credential-access"},
                  "description": {"type": "string", "description": "what happened in this step, with the evidence (IPs, counts, times)"},
                  "start": {"type": "string", "description": "action: when it started (ISO UTC), if known"},
                  "end": {"type": "string", "description": "action: when it ended (ISO UTC), if known"},
                  "confidence": {"type": "string", "enum": list(CONFIDENCE)},
                  "assets": {"type": "array", "items": {"type": "string"}, "description": "action: ids of the assets it touched"},
                  "events": {"type": "array", "items": {"type": "string"},
                             "description": "multi-event incident: refs of the Syn events this step comes from, e.g. [\"E1\", \"E3\"]"},
                  "next": {"type": "array", "items": {"type": "string"}, "description": "action/operator: ids of the steps it leads to"},
                  "operator": {"type": "string", "enum": ["AND", "OR"], "description": "operator only"},
                  "on_true": {"type": "array", "items": {"type": "string"}, "description": "condition: steps that follow when it holds"},
                  "on_false": {"type": "array", "items": {"type": "string"}, "description": "condition: steps that follow when it does not"},
              }, "required": ["id", "kind"]}},
    "assets": {"type": "array", "description": "the devices, accounts or services the attack touched",
               "items": {"type": "object", "properties": {
                   "id": {"type": "string"}, "name": {"type": "string", "description": "device / account / service name"},
                   "description": {"type": "string", "description": "its role and what happened to it"},
                   "ip": {"type": "string", "description": "IPv4/IPv6 address, if it is a host"}}, "required": ["id", "name"]}},
}
TOOL_REQUIRED = ["name", "steps"]
TOOL_DESC = ("Record the attack as an Attack Flow (MITRE CTID): the attacker's ATT&CK techniques in order, the outcomes they "
             "produced and the assets they touched. Syn draws it in the report and exports it for Attack Flow Builder. Only steps "
             "the evidence supports; mark inferred steps with a lower confidence. Call it once, when the picture is clear; "
             "do not call it when your verdict is benign, expected or authorized activity (e.g. the owner's own testing). "
             "Every step must be connected: action.next -> condition, condition.on_true -> next action, and so on. "
             "Fix and resend if it returns errors.")


def _txt(v, n):
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", "" if v is None else str(v)).strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def _ts(v):
    """ISO / epoch -> STIX timestamp (ms precision) or None."""
    if v in (None, ""):
        return None
    try:
        d = datetime.fromtimestamp(float(v), timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        try:
            d = datetime.fromisoformat(str(v).strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        d = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    if not 2000 <= d.year <= 2100:
        return None
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def _conf(v):
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return max(0, min(100, int(v)))
    k = str(v).strip().lower().replace(" ", "-").replace("_", "-")
    if k.isdigit():
        return max(0, min(100, int(k)))
    return CONFIDENCE.get(k)


def conf_term(n):
    if n is None:
        return ""
    for term, lo, hi in (("Speculation", 0, 0), ("Very doubtful", 1, 20), ("Doubtful", 21, 40), ("Even odds", 41, 60),
                         ("Probable", 61, 80), ("Very probable", 81, 99), ("Certainty", 100, 100)):
        if lo <= n <= hi:
            return term
    return ""


def _catalog():
    try:
        import mitre
        return mitre.catalog()
    except Exception:  # noqa: BLE001 - without the catalog ids are only checked for shape
        return {"tactics": {}, "techniques": {}}


def _tactic(v, cat):
    """TA id / shortname / display name -> (TA id, display name) or (None, None)."""
    s = str(v or "").strip()
    if not s:
        return None, None
    tac = cat.get("tactics") or {}
    key = s.lower().replace(" ", "-").replace("_", "-")
    for short, t in tac.items():
        if s.upper() == t.get("id") or key == short or key == str(t.get("name", "")).lower().replace(" ", "-"):
            return t.get("id"), t.get("name")
    return None, None


def clean(spec, refs=None):
    """Model arguments -> (flow, errors, warnings). flow is None when the errors make it unusable.
    refs: the incident's event refs (E1..) a step may cite in `events`; None = single-event report (events ignored)."""
    errs, warns = [], []
    if not isinstance(spec, dict):
        return None, ["the arguments must be an object"], []
    cat = _catalog()
    techs = cat.get("techniques") or {}
    flow = {"name": _txt(spec.get("name"), 200) or "Attack flow", "description": _txt(spec.get("description"), 2000),
            "confidence": _conf(spec.get("confidence")), "steps": [], "assets": []}
    assets, seen = {}, set()
    for a in (spec.get("assets") or [])[:MAX_ASSETS]:
        if not isinstance(a, dict):
            continue
        aid = str(a.get("id") or "").strip()
        if not _ID.match(aid) or aid in seen:
            errs.append(f"asset id {aid!r} is missing, invalid or repeated (letters, digits, _ . - ; max 40)")
            continue
        seen.add(aid)
        ip = str(a.get("ip") or "").strip()
        try:
            ip = str(ipaddress.ip_address(ip)) if ip else ""
        except ValueError:
            warns.append(f"asset {aid}: {ip!r} is not an IP address - dropped")
            ip = ""
        assets[aid] = {"id": aid, "name": _txt(a.get("name"), 160) or aid, "description": _txt(a.get("description"), 600), "ip": ip}
    if len(spec.get("assets") or []) > MAX_ASSETS:
        warns.append(f"only the first {MAX_ASSETS} assets were kept")
    raw = [s for s in (spec.get("steps") or []) if isinstance(s, dict)]
    if not raw:
        errs.append("steps is empty: give at least one action")
    if len(raw) > MAX_STEPS:
        warns.append(f"only the first {MAX_STEPS} steps were kept")
    steps = {}
    for s in raw[:MAX_STEPS]:
        sid, kind = str(s.get("id") or "").strip(), str(s.get("kind") or "").strip().lower()
        if not _ID.match(sid) or sid in steps or sid in assets:
            errs.append(f"step id {sid!r} is missing, invalid or repeated")
            continue
        if kind not in KINDS:
            errs.append(f"step {sid}: kind must be one of {', '.join(KINDS)}")
            continue
        st = {"id": sid, "kind": kind, "description": _txt(s.get("description"), 1200), "confidence": _conf(s.get("confidence")), "events": []}
        if refs:
            evs = [str(x).strip().upper() for x in (s.get("events") or [])][:25]
            bad = [x for x in evs if x not in refs]
            if bad:
                warns.append(f"step {sid}: unknown event ref(s) {', '.join(bad[:5])} - dropped (use {', '.join(sorted(refs, key=lambda r: int(r[1:]))[:8])} ...)")
            st["events"] = sorted({x for x in evs if x in refs}, key=lambda r: int(r[1:]))
        if kind == "action":
            tid = str(s.get("technique_id") or "").strip().upper()
            name = _txt(s.get("name"), 200)
            tac_id, tac_name = _tactic(s.get("tactic"), cat)
            if tid:
                if not _TECH.match(tid):
                    errs.append(f"step {sid}: technique_id {tid!r} is not an ATT&CK id like T1110 or T1110.001")
                    tid = ""
                elif techs and tid not in techs:
                    errs.append(f"step {sid}: {tid} is not in the ATT&CK catalog (v{cat.get('version')}) - use a current id, or leave it empty and give a tactic")
                    tid = ""
            t = techs.get(tid) or {}
            if s.get("tactic") and not tac_id:
                warns.append(f"step {sid}: tactic {str(s.get('tactic'))[:40]!r} is unknown - taken from the technique")
            if not tac_id and t.get("tactics"):
                tac_id, tac_name = _tactic(t["tactics"][0], cat)
            if not name:
                name = t.get("name") or tac_name or ""
            if not name:
                errs.append(f"step {sid}: an action needs a name, a technique_id or a tactic")
                continue
            st.update(name=name, technique_id=tid or None, tactic_id=tac_id, tactic=tac_name, url=t.get("url"),
                      start=_ts(s.get("start")), end=_ts(s.get("end")),
                      assets=[x for x in dict.fromkeys(str(y) for y in (s.get("assets") or []))][:10],
                      next=[str(x) for x in (s.get("next") or [])][:10])
        elif kind == "condition":
            if not st["description"]:
                errs.append(f"step {sid}: a condition needs a description (the outcome, e.g. 'attacker holds a valid password')")
                continue
            st.update(on_true=[str(x) for x in (s.get("on_true") or s.get("next") or [])][:10],
                      on_false=[str(x) for x in (s.get("on_false") or [])][:10])
        else:
            op = str(s.get("operator") or "").strip().upper()
            if op not in ("AND", "OR"):
                errs.append(f"step {sid}: operator must be AND or OR")
                continue
            st.update(operator=op, next=[str(x) for x in (s.get("next") or [])][:10])
        steps[sid] = st
    for st in steps.values():
        for key in ("next", "on_true", "on_false"):
            if key in st:
                bad = [x for x in st[key] if x not in steps or x == st["id"]]
                if bad:
                    warns.append(f"step {st['id']}: {key} refers to unknown step(s) {', '.join(bad[:5])} - dropped")
                st[key] = [x for x in dict.fromkeys(st[key]) if x in steps and x != st["id"]]
        if st["kind"] == "action":
            bad = [x for x in st["assets"] if x not in assets]
            if bad:
                warns.append(f"step {st['id']}: unknown asset(s) {', '.join(bad[:5])} - dropped")
            st["assets"] = [x for x in st["assets"] if x in assets]
    if not any(s["kind"] == "action" for s in steps.values()):
        errs.append("the flow has no valid action")
    if len(steps) > 1:  # a flow is a graph: every step must lead somewhere or be reached from somewhere
        linked = {x for a, b, _ in _edges({"steps": list(steps.values())}) for x in (a, b)}
        lone = [s for s in steps if s not in linked]
        if lone:
            errs.append(f"step(s) {', '.join(lone[:10])} are not connected: wire the steps in order with next (action/operator) "
                        "and on_true / on_false (condition), e.g. a1.next=[c1], c1.on_true=[a2]")
    flow["steps"] = list(steps.values())
    used = {a for s in flow["steps"] for a in s.get("assets", [])}
    flow["assets"] = [a for a in assets.values() if a["id"] in used]
    if len(used) < len(assets):
        warns.append("assets no action refers to were dropped")
    return (flow if flow["steps"] and not errs else None), errs, warns


def _edges(flow):
    """[(src, dst, label)] over steps."""
    out = []
    for s in flow["steps"]:
        for x in s.get("next", []):
            out.append((s["id"], x, ""))
        for x in s.get("on_true", []):
            out.append((s["id"], x, "true"))
        for x in s.get("on_false", []):
            out.append((s["id"], x, "false"))
    return out


def starts(flow):
    ids = [s["id"] for s in flow["steps"]]
    has_in = {d for _, d, _ in _edges(flow)}
    return [i for i in ids if i not in has_in] or ids[:1]


# ------------------------------------------------------------------ STIX
def _now():
    return _ts(datetime.now(timezone.utc).timestamp())


def to_stix(flow, title, report_id="", created=None):
    """Attack Flow 2.0 bundle (STIX 2.1) for Attack Flow Builder / other STIX tools."""
    ts = _ts(created) or _now()
    ext = {EXT_ID: {"extension_type": "new-sdo"}}
    syn = "identity--" + str(uuid.uuid5(SYN_NS, "syn"))
    ids = {s["id"]: f"attack-{s['kind']}--{uuid.uuid4()}" for s in flow["steps"]}
    aids = {a["id"]: f"attack-asset--{uuid.uuid4()}" for a in flow["assets"]}
    base = lambda t, i: {"type": t, "spec_version": "2.1", "id": i, "created": ts, "modified": ts}  # noqa: E731
    objs = [
        {"type": "extension-definition", "id": EXT_ID, "spec_version": "2.1", "created": "2022-08-02T19:34:35.143Z",
         "modified": "2022-08-02T19:34:35.143Z", "created_by_ref": EXT_AUTHOR, "name": "Attack Flow",
         "description": "Extends STIX 2.1 with features to create Attack Flows.", "schema": SCHEMA_URL, "version": "2.0.0",
         "extension_types": ["new-sdo"],
         "external_references": [{"source_name": "Documentation", "description": "Documentation for Attack Flow", "url": DOCS_URL},
                                 {"source_name": "GitHub", "description": "Source code repository for Attack Flow",
                                  "url": "https://github.com/center-for-threat-informed-defense/attack-flow"}]},
        {"type": "identity", "spec_version": "2.1", "id": EXT_AUTHOR, "created_by_ref": EXT_AUTHOR, "created": "2022-08-02T19:34:35.143Z",
         "modified": "2022-08-02T19:34:35.143Z", "name": "MITRE Center for Threat-Informed Defense", "identity_class": "organization"},
        {**base("identity", syn), "created_by_ref": syn, "name": "Syn (home network defender)", "identity_class": "system"},
    ]
    af = {**base("attack-flow", "attack-flow--" + str(uuid.uuid4())), "created_by_ref": syn, "name": _txt(title or flow["name"], 250),
          "description": flow["description"] or flow["name"], "scope": "incident", "start_refs": [ids[i] for i in starts(flow)],
          "extensions": ext}
    if flow.get("confidence") is not None:
        af["confidence"] = flow["confidence"]
    if report_id:
        af["external_references"] = [{"source_name": "Syn report", "description": f"Syn report builder, report {report_id}",
                                      "external_id": str(report_id)}]
    objs.append(af)
    for s in flow["steps"]:
        o = {**base(f"attack-{s['kind']}", ids[s["id"]]), "extensions": ext}
        evn = f" [Syn events: {', '.join(s['events'])}]" if s.get("events") else ""
        if s.get("confidence") is not None:
            o["confidence"] = s["confidence"]
        if s["kind"] == "action":
            o["name"] = s["name"]
            for k in ("technique_id", "tactic_id"):
                if s.get(k):
                    o[k] = s[k]
            if s["description"] or evn:
                o["description"] = (s["description"] + evn).strip()
            if s.get("start"):
                o["execution_start"] = s["start"]
            if s.get("end"):
                o["execution_end"] = s["end"]
            if s["assets"]:
                o["asset_refs"] = [aids[a] for a in s["assets"]]
            if s["next"]:
                o["effect_refs"] = [ids[x] for x in s["next"]]
        elif s["kind"] == "condition":
            o["description"] = s["description"] + evn
            if s["on_true"]:
                o["on_true_refs"] = [ids[x] for x in s["on_true"]]
            if s["on_false"]:
                o["on_false_refs"] = [ids[x] for x in s["on_false"]]
        else:
            o["operator"] = s["operator"]
            if s["next"]:
                o["effect_refs"] = [ids[x] for x in s["next"]]
        objs.append(o)
    for a in flow["assets"]:
        o = {**base("attack-asset", aids[a["id"]]), "name": a["name"], "extensions": ext}
        if a["description"]:
            o["description"] = a["description"]
        if a["ip"]:
            kind = "ipv6-addr" if ":" in a["ip"] else "ipv4-addr"
            sco = {"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(SYN_NS, a['ip'])}", "value": a["ip"]}
            if sco["id"] not in {x["id"] for x in objs}:
                objs.append(sco)
            o["object_ref"] = sco["id"]
        objs.append(o)
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}


def dumps(bundle):
    return json.dumps(bundle, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ drawing
E = lambda s: _h.escape("" if s is None else str(s), quote=True)  # noqa: E731
NW, GX, GY, PAD = 250, 34, 58, 16
TACTIC_COLORS = {"TA0043": "#6e7681", "TA0042": "#6e7681", "TA0001": "#d29922", "TA0002": "#f85149", "TA0003": "#a371f7",
                 "TA0004": "#db61a2", "TA0005": "#8957e5", "TA0006": "#e3b341", "TA0007": "#58a6ff", "TA0008": "#39c5cf",
                 "TA0009": "#3fb950", "TA0011": "#f0883e", "TA0010": "#ff7b72", "TA0040": "#da3633"}


def _wrap(s, width, lines):
    words, out, cur = str(s or "").split(), [], ""
    for w in words:
        while len(w) > width:
            if cur:
                out.append(cur)
                cur = ""
            out.append(w[:width])
            w = w[width:]
        if len(cur) + len(w) + (1 if cur else 0) <= width:
            cur = (cur + " " + w) if cur else w
        else:
            out.append(cur)
            cur = w
    if cur:
        out.append(cur)
    if len(out) > lines:
        out = out[:lines]
        out[-1] = out[-1][:max(0, width - 1)].rstrip() + "…"
    return out


def _layers(flow):
    """Longest-path layering from the start steps (back edges of cycles ignored)."""
    nxt = {}
    for a, b, _ in _edges(flow):
        nxt.setdefault(a, []).append(b)
    order, state = [], {}

    def dfs(n):  # iterative topological order, cycle-safe
        stack = [(n, iter(nxt.get(n, [])))]
        state[n] = 1
        while stack:
            node, it = stack[-1]
            for m in it:
                if state.get(m) is None:
                    state[m] = 1
                    stack.append((m, iter(nxt.get(m, []))))
                    break
            else:
                state[node] = 2
                order.append(node)
                stack.pop()
    for s in starts(flow) + [x["id"] for x in flow["steps"]]:
        if state.get(s) is None:
            dfs(s)
    order.reverse()
    pos = {n: i for i, n in enumerate(order)}
    layer = {n: 0 for n in order}
    for n in order:
        for m in nxt.get(n, []):
            if pos[m] > pos[n]:
                layer[m] = max(layer[m], layer[n] + 1)
    return layer, pos


def _span(s):
    """(first line, second line) of a step's time: '2026-12-11 22:05–22:06 UTC' on one day, else start / '→ end UTC'."""
    a, b = (s.get("start") or "")[:16].replace("T", " "), (s.get("end") or "")[:16].replace("T", " ")
    if not a and not b:
        return ()
    if not b or b == a:
        return ((a or b) + " UTC",)
    if not a:
        return ("until " + b + " UTC",)
    if a[:10] == b[:10]:
        return (f"{a}–{b[11:]} UTC",)
    return (a, f"→ {b} UTC")


def _box(s, assets):
    """-> (height, svg parts at origin 0,0)."""
    if s["kind"] == "operator":
        return 44, [f'<circle cx="{NW // 2}" cy="22" r="22" class="af-op"/>',
                    f'<text x="{NW // 2}" y="27" text-anchor="middle" class="af-opt">{E(s["operator"])}</text>']
    if s["kind"] == "condition":
        lines = _wrap(s["description"], 36, 4)
        h = 30 + 16 * len(lines)
        p = [f'<rect width="{NW}" height="{h}" rx="16" class="af-cond"/>', '<text x="12" y="18" class="af-k">CONDITION</text>']
        p += [f'<text x="12" y="{36 + 16 * i}" class="af-t">{E(x)}</text>' for i, x in enumerate(lines)]
        return h, p
    color = TACTIC_COLORS.get(s.get("tactic_id") or "", "#d9b65d")
    head = (s.get("tactic") or "Action").upper()
    name = _wrap(((s["technique_id"] + " ") if s.get("technique_id") else "") + s["name"], 32, 3)
    desc = _wrap(s["description"], 40, 5)
    an = [assets[a]["name"] + (f" ({assets[a]['ip']})" if assets[a]["ip"] else "") for a in s["assets"] if a in assets]
    al = _wrap("on: " + ", ".join(an), 40, 2) if an else []
    when = _span(s)
    h = 30 + 18 * len(name) + 15 * len(desc) + 15 * len(al) + 15 * len(when) + 10
    p = [f'<rect width="{NW}" height="{h}" rx="6" class="af-act"/>', f'<rect width="{NW}" height="22" rx="6" fill="{color}"/>',
         f'<rect y="14" width="{NW}" height="8" fill="{color}"/>', f'<text x="10" y="15" class="af-h">{E(_wrap(head, 38, 1)[0])}</text>']
    y = 22
    for x in name:
        y += 18
        p.append(f'<text x="10" y="{y}" class="af-n">{E(x)}</text>')
    y += 4
    for x in desc:
        y += 15
        p.append(f'<text x="10" y="{y}" class="af-t">{E(x)}</text>')
    for x in al:
        y += 15
        p.append(f'<text x="10" y="{y}" class="af-a">{E(x)}</text>')
    for x in when:
        y += 15
        p.append(f'<text x="10" y="{y}" class="af-a">{E(x)}</text>')
    tag = " ".join(x for x in (", ".join(s.get("events") or []), conf_term(s.get("confidence"))) if x)
    if tag:
        p.append(f'<text x="{NW - 8}" y="15" text-anchor="end" class="af-h">{E(_wrap(tag, 22, 1)[0])}</text>')
    return h, p


SVG_CSS = (".af-act{fill:#161b22;stroke:#30363d}.af-cond{fill:#1f1a0e;stroke:#d29922}.af-op{fill:#0d1117;stroke:#d9b65d;stroke-width:2}"
           ".af-opt{fill:#d9b65d;font:700 13px sans-serif}.af-k{fill:#d29922;font:700 10px sans-serif;letter-spacing:.06em}"
           ".af-h{fill:#0d1117;font:700 10px sans-serif;letter-spacing:.04em}.af-n{fill:#e6edf3;font:600 13px sans-serif}"
           ".af-t{fill:#c9d1d9;font:11.5px sans-serif}.af-a{fill:#8b949e;font:11px ui-monospace,monospace}"
           ".af-e{fill:none;stroke:#8b949e;stroke-width:1.6}.af-eb{fill:none;stroke:#8b949e;stroke-width:1.4;stroke-dasharray:5 4}"
           ".af-el{fill:#8b949e;font:600 10px sans-serif}"
           "@media print{.af-act{fill:#fff;stroke:#999}.af-n,.af-t{fill:#000}.af-cond{fill:#fff8e5}}")


def svg(flow):
    """Inline SVG of the flow (top to bottom, one row per layer)."""
    assets = {a["id"]: a for a in flow["assets"]}
    layer, pos = _layers(flow)
    rows = {}
    for s in sorted(flow["steps"], key=lambda s: pos.get(s["id"], 0)):
        rows.setdefault(layer.get(s["id"], 0), []).append(s)
    boxes = {s["id"]: _box(s, assets) for s in flow["steps"]}
    ncol = max(len(r) for r in rows.values())
    W = PAD * 2 + ncol * NW + (ncol - 1) * GX
    xy, y = {}, PAD
    for li in sorted(rows):
        r = rows[li]
        rw = len(r) * NW + (len(r) - 1) * GX
        x0 = (W - rw) / 2
        rh = max(boxes[s["id"]][0] for s in r)
        for i, s in enumerate(r):
            xy[s["id"]] = (x0 + i * (NW + GX), y, boxes[s["id"]][0])
        y += rh + GY
    H = y - GY + PAD
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" class="af-svg" viewBox="0 0 {int(W)} {int(H)}" width="{int(W)}" '
             f'role="img" aria-label="{E(flow["name"])}"><style>{SVG_CSS}</style>'
             '<defs><marker id="afarr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             '<path d="M0,0L10,5L0,10z" fill="#8b949e"/></marker></defs>']
    for a, b, lab in _edges(flow):
        ax, ay, ah = xy[a]
        bx, by, _ = xy[b]
        sx, sy, ex, ey = ax + NW / 2, ay + ah, bx + NW / 2, by
        if by > ay:
            my = (sy + ey) / 2
            d, cls = f"M{sx:.0f},{sy:.0f} C{sx:.0f},{my:.0f} {ex:.0f},{my:.0f} {ex:.0f},{ey - 2:.0f}", "af-e"
        else:  # back edge (a loop, e.g. repeated attempts): around the right side
            rx = max(ax, bx) + NW + GX / 2
            d, cls = f"M{ax + NW:.0f},{ay + ah / 2:.0f} C{rx:.0f},{ay + ah / 2:.0f} {rx:.0f},{by + 12:.0f} {bx + NW:.0f},{by + 12:.0f}", "af-eb"
        parts.append(f'<path d="{d}" class="{cls}" marker-end="url(#afarr)"/>')
        if lab:
            parts.append(f'<text x="{(sx + ex) / 2 + 6:.0f}" y="{(sy + ey) / 2:.0f}" class="af-el">{E(lab)}</text>')
    for s in flow["steps"]:
        x, yy, _ = xy[s["id"]]
        parts.append(f'<g transform="translate({x:.0f},{yy:.0f})">' + "".join(boxes[s["id"]][1]) + "</g>")
    parts.append("</svg>")
    return "".join(parts)


def table(flow):
    """Steps as an HTML table (escaped). An Events column appears when steps cite incident events."""
    ev = any(s.get("events") for s in flow["steps"])
    evc = (lambda s: f'<td class="nw">{E(", ".join(s.get("events") or []))}</td>') if ev else (lambda s: "")  # noqa: E731
    assets = {a["id"]: a for a in flow["assets"]}
    layer, pos = _layers(flow)
    rows = []
    for n, s in enumerate(sorted(flow["steps"], key=lambda s: (layer.get(s["id"], 0), pos.get(s["id"], 0))), 1):
        if s["kind"] == "action":
            tech = (f'<a href="{E(s["url"])}" rel="noopener noreferrer" target="_blank">{E(s["technique_id"])}</a> ' if s.get("url") and
                    str(s["url"]).startswith("https://attack.mitre.org/") else (E(s.get("technique_id") or "") + " ")) + E(s["name"])
            what = E(s["description"])
            on = ", ".join(E(assets[a]["name"]) + (f' <span class="mono">{E(assets[a]["ip"])}</span>' if assets[a]["ip"] else "") for a in s["assets"])
            when = "<br>".join(f'<span class="nw">{E(x.removesuffix(" UTC"))}</span>' for x in _span(s))
            rows.append(f"<tr><td>{n}</td><td class=\"t\">{E(s.get('tactic') or '—')}</td><td class=\"t\">{tech}</td><td class=\"w\">{what}</td><td>{on}</td><td>{when}</td>"
                        f'<td class="nw">{E(conf_term(s.get("confidence")))}</td>{evc(s)}</tr>')
        elif s["kind"] == "condition":
            rows.append(f'<tr><td>{n}</td><td class="mu">condition</td><td colspan="5"><i>{E(s["description"])}</i></td>{evc(s)}</tr>')
        else:
            rows.append(f'<tr><td>{n}</td><td class="mu">operator</td><td colspan="5">{E(s["operator"])}</td>{evc(s)}</tr>')
    return ('<div class="tw"><table><thead><tr><th>#</th><th>Tactic</th><th>Technique</th><th>What happened</th><th>Assets</th>'
            "<th>When (UTC)</th><th>Confidence</th>" + ("<th>Events</th>" if ev else "") + "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>")
