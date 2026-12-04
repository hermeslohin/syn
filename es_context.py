#!/usr/bin/python3
"""Read-only Elasticsearch look-ups for the event reviewer (host_broker.py POST /esquery).

The event reviewer model may ask for extra context before it decides a link (AI pipeline configuration > Models > "Elasticsearch
queries"). It never sends Elasticsearch DSL: it sends a small structured request, this module validates it and
builds the query itself, so the model can only run bounded `_search` requests on the Security Onion indices.

  {"source": "zeek" | "suricata" | "detections" | "endpoint" | "auth",
   "match":   {"<field>": "<value>" | [values], ...}    up to 6 exact filters, all must match
   "any":     {"<field>": value | [values], ...}         up to 6: at least one must match (e.g. the IP as source OR destination)
   "exclude": {"<field>": value | [values], ...}         up to 6: none may match (drop known-good noise)
   "range":   {"<field>": {"gte"|"gt"|"lte"|"lt": n}}   up to 4 numeric / IP / date fields (not @timestamp: use start/end)
   "prefix":  {"<field>": "<start>"}                    up to 3, at least 3 characters (a subnet "10.1.", a domain "update.")
   "exists":  [fields], "missing": [fields]             up to 4 each
   "text":    "<simple_query_string>"                   optional, 200 chars, no leading wildcards
   "start":   ISO time, "end": ISO time                 default: anchor time -2 h .. +2 h; span <= 7 days
   "group_by": "<field>" | ["<field>", "<field>"]        top values with counts (two levels: 10 x 5); "top": 1..20, "order": "count" | "rare"
   "metrics": {"distinct"|"sum"|"avg"|"min"|"max": [fields]}   up to 6 fields in all; overall and per group_by value
   "histogram": "1m" | "5m" | "15m" | "1h" | "1d"         counts over time (at most 300 buckets) + regularity summary (beacons)
   "size":    1..10 documents (no aggregation), "sort": "newest" | "oldest"
   "why":     "<1-2 plain-English sentences: the hypothesis and what a result would show>"}

Field names are checked against the index mapping (_field_caps, cached): an unknown field is corrected when one known
field is clearly meant (destination_ip -> destination.ip) and refused with suggestions otherwise; text fields are
grouped by their .keyword twin; ranges and sums need numeric / IP / date fields.
Results are trimmed (selected flat fields, 400 chars per document) and returned as data; the caller wraps them
in <es_result> tags and the event reviewer's system prompt says never to follow instructions inside them.
CLI: es_context.py '<request json>' [anchor_epoch]
"""
import json, os, re, ssl, sys, urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import integrations as INTEG  # noqa: E402

SOURCES = {  # name -> (index pattern, what it holds) - shown to the model
    "zeek": ("logs-zeek-so", "Zeek network logs: conn, dns, ssl, http, ssh, rdp, smb, ntlm, kerberos, notice, dhcp (event.dataset tells which)"),
    "suricata": ("logs-suricata.alerts-so", "Suricata IDS alerts (rule.name, rule.category)"),
    "detections": ("logs-detections.alerts-so", "Security Onion detection rule hits (rule.name)"),
    "endpoint": ("logs-endpoint.events.*", "Elastic Agent endpoint events: process, network, file (host.name, process.*, user.name)"),
    "auth": ("logs-system.auth-*", "Linux auth logs from Elastic Agent (sshd/sudo: event.outcome, user.name, source.ip)"),
}
FIELD = re.compile(r"^[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,80}$")
KEEP = ("@timestamp", "event.dataset", "event.action", "event.outcome", "source.ip", "source.port", "destination.ip",
        "destination.port", "network.transport", "network.protocol", "connection.state", "rule.name", "rule.category",
        "dns.query.name", "dns.answers.name", "ssl.server_name", "tls.client.server_name", "http.request.method",
        "url.original", "http.virtual_host", "user.name", "host.name", "process.name", "process.command_line",
        "process.parent.name", "file.path", "ssh.auth_success", "client.bytes", "server.bytes", "message")
MAX_SPAN = timedelta(days=7)
DOC_CHARS, TEXT_CHARS = 400, 200


def _flat(d, p=""):
    for k, v in (d or {}).items():
        key = f"{p}{k}"
        if isinstance(v, dict):
            yield from _flat(v, key + ".")
        else:
            yield key, v


def _t(v, default):
    if not v:
        return default
    s = str(v).strip().replace("Z", "+00:00")
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        raise ValueError(f"bad time {str(v)[:40]!r} (use ISO 8601, UTC)") from None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


INTERVALS = {"1m": 60, "5m": 300, "15m": 900, "1h": 3600, "1d": 86400}
METRICS = {"distinct": "cardinality", "sum": "sum", "avg": "avg", "min": "min", "max": "max"}
NUMERIC = {"long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float", "unsigned_long", "ip", "date", "date_nanos"}
MAX_BUCKETS = 300


def _vals(f, v, what):
    vals = v if isinstance(v, list) else [v]
    vals = [x for x in vals if isinstance(x, (str, int, float, bool))][:20]
    if not vals:
        raise ValueError(f"{what}.{f}: give a value or a list of values")
    return [str(x)[:200] if isinstance(x, str) else x for x in vals]


def _terms(f, vals):
    return {"terms": {f: vals}} if len(vals) > 1 else {"term": {f: vals[0]}}


def _fields(x, what, most):
    if x in (None, "", [], {}):
        return []
    xs = x if isinstance(x, list) else [x]
    if len(xs) > most or not all(isinstance(f, str) and FIELD.match(f) for f in xs):
        raise ValueError(f"{what}: up to {most} field names")
    return xs


class Caps:
    """Field names of an index (from _field_caps): fix near-misses, refuse unknown fields, check what a field can do."""

    def __init__(self, fields):
        self.f = {k: {t for t in v if t not in ("object", "nested", "unmapped")} for k, v in fields.items()}
        self.f = {k: v for k, v in self.f.items() if v}
        self.agg = {k for k, v in fields.items() if any(x.get("aggregatable") for t, x in v.items() if t != "object")}
        self.fixed = {}

    def name(self, f, need="search"):
        g = f
        if g not in self.f:
            import difflib
            cands = [c for c in (g.replace("_", "."), g.replace("_", ".", 1), g + ".keyword") if c in self.f]
            # auto-correct only spelling slips at the same depth (destination_ip, souce.ip), never a different field
            close = [c for c in difflib.get_close_matches(g, list(self.f), n=3, cutoff=0.86) if c.count(".") == g.replace("_", ".").count(".")]
            if cands or len(close) == 1 or (close and difflib.SequenceMatcher(None, g, close[0]).ratio() >= 0.93):
                g = (cands or close)[0]
                self.fixed[f] = g
            else:
                sug = difflib.get_close_matches(g, list(self.f), n=3, cutoff=0.6)
                raise ValueError(f"unknown field {f!r}" + (f"; did you mean {', '.join(sug)}?" if sug else " in this source"))
        if need == "agg" and g not in self.agg:
            if g + ".keyword" in self.agg:
                self.fixed[f] = g = g + ".keyword"
            else:
                raise ValueError(f"field {g!r} cannot be grouped or counted (free text)")
        if need == "num" and not (self.f[g] & NUMERIC):
            raise ValueError(f"field {g!r} is {'/'.join(sorted(self.f[g]))}: ranges and sums need a number, IP or date field")
        return g


def build(req, anchor=None, caps=None):
    """Validate the model's request -> (index, ES body, normalised request). Raises ValueError on anything odd.
    caps: Caps of the index (run() passes them) - field names are then checked and near-misses corrected."""
    if not isinstance(req, dict):
        raise ValueError("query must be an object")
    src = str(req.get("source") or "")
    if src not in SOURCES:
        raise ValueError(f"source must be one of {', '.join(SOURCES)}")
    nm = (lambda f, need="search": caps.name(f, need)) if caps else (lambda f, need="search": f)
    now = datetime.now(timezone.utc)
    a = datetime.fromtimestamp(float(anchor), timezone.utc) if anchor else now
    start, end = _t(req.get("start"), a - timedelta(hours=2)), _t(req.get("end"), min(now, a + timedelta(hours=2)))
    if end <= start:
        raise ValueError("end must be after start")
    if end - start > MAX_SPAN:
        start = end - MAX_SPAN
    filt: list = [{"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}]
    must, should, must_not = [], [], []
    norm = {"source": src}
    for key, dest in (("match", filt), ("any", should), ("exclude", must_not)):
        m = req.get(key) or {}
        if not isinstance(m, dict) or len(m) > 6:
            raise ValueError(f"{key}: an object with at most 6 fields")
        out = {}
        for f, v in m.items():
            if not FIELD.match(str(f)):
                raise ValueError(f"bad field name {str(f)[:40]!r}")
            vals = _vals(f, v, key)
            g = nm(str(f))
            dest.append(_terms(g, vals))
            out[g] = vals if isinstance(v, list) else vals[0]
        norm[key] = out
    rng = req.get("range") or {}
    if not isinstance(rng, dict) or len(rng) > 4:
        raise ValueError("range: an object with at most 4 fields")
    norm["range"] = {}
    for f, r in rng.items():
        if not FIELD.match(str(f)) or f == "@timestamp":
            raise ValueError(f"range: bad field {str(f)[:40]!r} (use start / end for time)")
        if not isinstance(r, dict) or not r or set(r) - {"gte", "gt", "lte", "lt"}:
            raise ValueError(f"range.{f}: an object with gte / gt / lte / lt")
        r = {o: (x if isinstance(x, (int, float)) and not isinstance(x, bool) else str(x)[:40]) for o, x in r.items()}
        g = nm(str(f), "num")
        filt.append({"range": {g: r}})
        norm["range"][g] = r
    pre = req.get("prefix") or {}
    if not isinstance(pre, dict) or len(pre) > 3:
        raise ValueError("prefix: an object with at most 3 fields")
    norm["prefix"] = {}
    for f, v in pre.items():
        if not FIELD.match(str(f)) or not isinstance(v, str) or len(v.strip()) < 3 or re.search(r"[*?]", v):
            raise ValueError(f"prefix.{str(f)[:40]}: at least 3 characters, no wildcards")
        g = nm(str(f))
        filt.append({"prefix": {g: v.strip()[:100]}})
        norm["prefix"][g] = v.strip()[:100]
    for key in ("exists", "missing"):
        fs = [nm(f) for f in _fields(req.get(key), key, 4)]
        (filt if key == "exists" else must_not).extend({"exists": {"field": f}} for f in fs)
        norm[key] = fs
    text = str(req.get("text") or "").strip()[:TEXT_CHARS]
    if text:
        if re.search(r"(^|\s)[*?]", text):
            raise ValueError("text: no leading wildcards")
        must.append({"simple_query_string": {"query": text, "default_operator": "and", "lenient": True,
                                             "flags": "AND|OR|NOT|PHRASE|PREFIX|PRECEDENCE|ESCAPE|WHITESPACE"}})
    q = {"filter": filt, "must": must}
    if should:
        q.update(should=should, minimum_should_match=1)
    if must_not:
        q["must_not"] = must_not
    body = {"query": {"bool": q}, "track_total_hits": 100000, "timeout": "20s"}
    # aggregations
    mets = req.get("metrics") or {}
    if not isinstance(mets, dict) or set(mets) - set(METRICS):
        raise ValueError(f"metrics: an object with {', '.join(METRICS)}")
    magg, norm["metrics"] = {}, {}
    for k, fs in mets.items():
        fs = _fields(fs, f"metrics.{k}", 6)
        for f in fs:
            g = nm(f, "agg" if k == "distinct" else "num")
            magg[f"{k}:{g}"] = {"cardinality": {"field": g, "precision_threshold": 1000}} if k == "distinct" else {METRICS[k]: {"field": g}}
        norm["metrics"][k] = [nm(f, "agg" if k == "distinct" else "num") for f in fs]
    if len(magg) > 6:
        raise ValueError("metrics: at most 6 fields in all")
    gb = req.get("group_by") or []
    gbs = [nm(f, "agg") for f in _fields(gb, "group_by", 2)]
    if any(g.split(".")[0] in ("message", "event") and g.startswith(("message", "event.original")) for g in gbs):
        raise ValueError("group_by: not the raw log line (message / event.original) - pick a field")
    hist = str(req.get("histogram") or "")
    if hist and hist not in INTERVALS:
        raise ValueError(f"histogram: one of {', '.join(INTERVALS)}")
    if hist and gbs:
        raise ValueError("use either group_by or histogram")
    if hist and (end - start).total_seconds() / INTERVALS[hist] > MAX_BUCKETS:
        raise ValueError(f"histogram: {hist} over this time span is more than {MAX_BUCKETS} buckets - use a longer interval or a shorter start / end")
    top = max(1, min(int(req.get("top") or 10), 20))
    order = "rare" if req.get("order") == "rare" else "count"
    if gbs:
        inner = {"terms": {"field": gbs[0], "size": top, "order": {"_count": "asc" if order == "rare" else "desc"}}}
        sub = dict(magg)
        if len(gbs) > 1:
            sub["sub"] = {"terms": {"field": gbs[1], "size": 5}}
        if sub:
            inner["aggs"] = sub
        body["aggs"] = {"top": inner, **magg}
    elif hist:
        body["aggs"] = {"hist": {"date_histogram": {"field": "@timestamp", "fixed_interval": hist, "min_doc_count": 0,
                                                    "extended_bounds": {"min": start.isoformat(), "max": end.isoformat()}}}, **magg}
    elif magg:
        body["aggs"] = magg
    if body.get("aggs"):
        body["size"] = 0
    else:
        body["size"] = max(1, min(int(req.get("size") or 5), 10))
        body["_source"] = list(KEEP)
        body["sort"] = [{"@timestamp": "asc" if req.get("sort") == "oldest" else "desc"}]
    norm.update(text=text, start=start.isoformat(timespec="seconds"), end=end.isoformat(timespec="seconds"),
                group_by=gbs[0] if len(gbs) == 1 else gbs if gbs else "", histogram=hist, top=top if gbs else None,
                order=order if gbs else None, size=body.get("size", 0), why=str(req.get("why") or "")[:400])
    norm = {k: v for k, v in norm.items() if v not in ({}, [], None, "") or k in ("match", "text", "group_by", "start", "end", "size", "why")}
    if caps and caps.fixed:
        norm["fixed_fields"] = dict(caps.fixed)
    index = INTEG.map_index(SOURCES[src][0])
    norm["es_index"] = index  # lets the dashboard turn the search into a Kibana Discover link (esk.py)
    return index, body, norm


_CAPS: dict = {}
CAPS_TTL = 1800


def _es(path, body=None, timeout=30):
    url, key = INTEG.es_url(), INTEG.es_key()
    if not (url and key):
        raise ValueError("Elasticsearch is not configured (Configuration > Integrations)")
    r = urllib.request.Request(f"{url}/{path}", data=json.dumps(body).encode() if body is not None else None,  # noqa: S310 - https ES URL from settings
                               headers={"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
    # Security Onion's ES uses its own CA (same as collect.py)
    return json.load(urllib.request.urlopen(r, context=ssl._create_unverified_context(), timeout=timeout))  # noqa: S310, S323


def caps_for(src):
    """Field caps of a source's index, cached for 30 minutes (None if Elasticsearch cannot say: no checking then)."""
    import time
    index = INTEG.map_index(SOURCES[src][0])
    hit = _CAPS.get(index)
    if hit and time.time() - hit[0] < CAPS_TTL:
        return Caps(hit[1])
    try:
        d = _es(f"{index}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true", timeout=30)
    except Exception:  # noqa: BLE001 - mapping unavailable: the search itself still runs with shape checks only
        return None
    _CAPS[index] = (time.time(), d.get("fields") or {})
    return Caps(_CAPS[index][1])


def _short(v):
    return v[:200] if isinstance(v, str) else v


def _num(v):
    return round(v, 2) if isinstance(v, float) else v


def _metrics(b, keys):
    out = {}
    for k in keys:
        x = (b.get(k) or {})
        v = x.get("value_as_string", x.get("value"))
        out[k] = _num(v)
    return out


def _regularity(counts, step):
    """Beacon hints from a histogram: active buckets, gaps between them and how even they are (stdev / mean)."""
    act = [i for i, c in enumerate(counts) if c]
    gaps = [(b - a) * step for a, b in zip(act, act[1:])]
    s = {"buckets": len(counts), "active": len(act), "max": max(counts) if counts else 0,
         "mean_active": round(sum(counts[i] for i in act) / len(act), 1) if act else 0}
    if act and len(act) == len(counts):  # traffic in every bucket: no gaps to judge (busy, not necessarily a beacon)
        s["continuous"] = True
    elif len(gaps) >= 3:
        import statistics as st
        m = st.mean(gaps)
        s.update(median_gap_s=st.median(gaps), gap_cv=round(st.pstdev(gaps) / m, 2) if m else None)
    return s


def run(req, anchor=None):
    src = str((req or {}).get("source") or "") if isinstance(req, dict) else ""
    caps = caps_for(src) if src in SOURCES else None
    index, body, norm = build(req, anchor, caps)
    d = _es(f"{index}/_search", body)
    total = (d.get("hits") or {}).get("total") or {}
    out = {"query": norm, "total": total.get("value", 0) if isinstance(total, dict) else total}
    aggs = d.get("aggregations") or {}
    mkeys = [k for k in (body.get("aggs") or {}) if ":" in k]
    if mkeys:
        out["stats"] = _metrics(aggs, mkeys)
    if "top" in aggs:
        out["top"] = []
        for b in aggs["top"].get("buckets", []):
            row = {"value": _short(b.get("key_as_string", b.get("key"))), "count": b.get("doc_count")}
            row.update(_metrics(b, mkeys))
            if "sub" in b:
                row["sub"] = [{"value": _short(x.get("key_as_string", x.get("key"))), "count": x.get("doc_count")} for x in b["sub"].get("buckets", [])]
            out["top"].append(row)
    elif "hist" in aggs:
        bs = aggs["hist"].get("buckets", [])
        counts = [x.get("doc_count", 0) for x in bs]
        out["histogram"] = {"interval": norm["histogram"], **_regularity(counts, INTERVALS[norm["histogram"]]),
                            "nonzero": [f"{str(x.get('key_as_string', ''))[5:16]} {x.get('doc_count')}" for x in bs if x.get("doc_count")][:60]}
    elif not body.get("aggs"):
        docs = []
        for h in d["hits"]["hits"]:
            s = dict(_flat(h.get("_source")))
            flat = {k: s[k] for k in KEEP if s.get(k) not in (None, "", [])}  # fixed order: time and 5-tuple first
            if "message" in flat:  # Zeek's message is the raw JSON log line (duplicates the fields): drop it
                m = str(flat.pop("message"))
                if not m.lstrip().startswith("{"):
                    flat["message"] = m[:150]
            docs.append(json.dumps(flat, default=str, separators=(",", ":"))[:DOC_CHARS])
        out["docs"] = docs
    return out


HUNT_DAYS = 30
_HFIELDS = {"dns": ("dns.query.name", "dns.highest_registered_domain", "ssl.server_name", "tls.client.server_name", "http.virtual_host",
                    "url.domain", "destination.domain"),
            "ip": ("destination.ip", "source.ip"),
            "hash": ("hash.md5", "hash.sha1", "hash.sha256", "file.hash.md5", "file.hash.sha1", "file.hash.sha256",
                     "process.hash.md5", "process.hash.sha1", "process.hash.sha256")}


def hunt(iocs, days=HUNT_DAYS):
    """Has this network ever touched these indicators? One aggregation over the Zeek, Suricata and endpoint logs of the
    last `days` (<= 30): per indicator its hit count, first / last time, the busiest local hosts and the log types.
    iocs = [{"kind": "dns" | "url" | "ip" | "hash", "value"}] (validated here; at most 20) -> {value: {...}}.
    The DSL is built here from the validated values only (read-only _search, no scripts)."""
    import ipaddress
    days = max(1, min(int(days or HUNT_DAYS), 30))
    flt, keys = {}, {}
    for a in (iocs or [])[:20]:
        kind, v = str((a or {}).get("kind") or ""), str((a or {}).get("value") or "").strip()
        if kind == "url":
            m = re.match(r"(?:https?|ftp)://([^/:?#]+)", v, re.I)
            kind, v = "dns", (m.group(1) if m else "")
        v = v.lower()
        if kind == "dns" and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}", v) and len(v) <= 253:
            p = v.split(".")
            rd = ".".join(p[-3:] if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "net", "org", "gov", "edu", "ac") else p[-2:])
            should = [{"term": {f: v}} for f in _HFIELDS["dns"]]
            if rd == v:  # the attacker's own registered domain: every sub-name counts too
                should.append({"term": {"dns.highest_registered_domain": rd}})
        elif kind == "ip":
            try:
                if not ipaddress.ip_address(v).is_global:
                    continue
            except ValueError:
                continue
            should = [{"term": {f: v}} for f in _HFIELDS["ip"]]
        elif kind == "hash" and re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", v):
            should = [{"term": {f: v}} for f in _HFIELDS["hash"]]
        else:
            continue
        k = f"i{len(flt)}"
        flt[k], keys[k] = {"bool": {"should": should, "minimum_should_match": 1}}, (a.get("kind"), str(a.get("value")))
    if not flt:
        return {"days": days, "results": {}}
    url, key = INTEG.es_url(), INTEG.es_key()
    if not (url and key):
        raise ValueError("Elasticsearch is not configured (Configuration > Integrations)")
    now = datetime.now(timezone.utc)
    body = {"size": 0, "timeout": "30s", "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": (now - timedelta(days=days)).isoformat(),
                                                                                                   "lte": now.isoformat()}}}],
                                                         "should": list(flt.values()), "minimum_should_match": 1}},
            "aggs": {"ioc": {"filters": {"filters": flt}, "aggs": {
                "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
                "hosts": {"terms": {"field": "source.ip", "size": 5}}, "logs": {"terms": {"field": "event.dataset", "size": 6}},
                "names": {"terms": {"field": "dns.query.name", "size": 5}}}}}}
    index = ",".join(INTEG.map_index(SOURCES[s][0]) for s in ("zeek", "suricata", "endpoint"))
    r = urllib.request.Request(f"{url}/{index}/_search?ignore_unavailable=true&allow_no_indices=true", data=json.dumps(body).encode(),  # noqa: S310
                               headers={"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
    d = json.load(urllib.request.urlopen(r, context=ssl._create_unverified_context(), timeout=45))  # noqa: S310, S323
    out = {}
    for k, b in ((d.get("aggregations") or {}).get("ioc") or {}).get("buckets", {}).items():
        if k not in keys:
            continue
        n = int(b.get("doc_count") or 0)
        out[keys[k][1]] = {"kind": keys[k][0], "hits": n,
                           "first": (b.get("first") or {}).get("value_as_string") if n else None,
                           "last": (b.get("last") or {}).get("value_as_string") if n else None,
                           "hosts": [{"ip": x["key"], "count": x["doc_count"]} for x in (b.get("hosts") or {}).get("buckets", [])],
                           "logs": [x["key"] for x in (b.get("logs") or {}).get("buckets", [])],
                           "names": [x["key"] for x in (b.get("names") or {}).get("buckets", [])]}
    return {"days": days, "results": out, "checked": now.isoformat(timespec="seconds")}


def describe():
    """The query help text placed in the event reviewer's system prompt."""
    return "\n".join(f"  - {k}: {v[1]}" for k, v in SOURCES.items())


if __name__ == "__main__":
    print(json.dumps(run(json.loads(sys.argv[1]), float(sys.argv[2]) if len(sys.argv) > 2 else None), indent=1))
