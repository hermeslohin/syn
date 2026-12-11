"""Notes knowledge base: per-host/device notes (written mostly by the AI) and per-event notes (written by people).

Host notes are what the AI has learned about a device or endpoint - its role, normal behaviour, decisions made
about it, things to watch. Every AI run reads them before deciding and adds or corrects them afterwards, so the
knowledge carries over between runs instead of being re-researched. People can add and delete host notes too.

Event notes are written by people on any event row (the 📝 button next to the Related count). They are keyed by the
same stable event key as the AI research notes (enrich.skey), so a note carries over to later snapshots of the same
finding / alert family. The AI treats them as analyst guidance: the twice-daily enrichment run, the local-LLM event
reviewer and the chat assistant all read them.

Approval gate: notes written by an admin or network defender are approved when written. Notes written by a User-role
account (on events of their own assigned devices) start as `pending` and are NEVER given to any AI until an admin or
defender approves them (`rejected` ones never are). Every AI read path goes through event_notes(..., ai=True) / dump(),
or filters status='approved' itself (netmon_mcp.py).

Subjects (host notes):
  mac:<mac>      a network device with a known MAC (preferred - survives DHCP changes)
  ip:<ip>        a network device without a MAC in the registry, or an external IP
  host:<name>    an Elastic Agent endpoint (short host name, lower case)
  art:<kind>:<value>  a correlated artifact (file path, process, user, ip, dns) listed by the event reviewer
  dom:<domain>   a DNS domain name (lower case, dot-trimmed) - internal or external
resolve() turns an IP / MAC / host name / domain into the canonical subject (IP -> MAC via the device registry).

CLI (inside the dashboard container; host wrapper: netmon/enrich.sh kb ...):
  kb.py dump [FILTER]                    all host notes + event notes as JSON (optional subject/text substring filter)
  kb.py seed-settings                    move settings lists that are notes now into pinned notes (setup.sh)
  kb.py put -                            {"model", "via", "host_notes": [...], "host_notes_delete": [ids]} from stdin
"""
import json, os, re, sqlite3, sys, time
_R = os.environ.get("NETMON_DIR", "/netmon")
if os.path.isdir(_R) and _R not in sys.path:
    sys.path.append(_R)
import store  # noqa: E402  /netmon/store.py (SQLite docs table)

DB = os.path.join(os.environ.get("STATE_DIR", "/state"), "kb.db")
CATEGORIES = ("role", "baseline", "behavior", "decision", "risk", "config", "watch", "other")
MAX_TEXT = 2000
MAX_PER_SUBJECT, PER_SUBJECT_LIMIT = 40, 500  # default / most an admin can set (AI pipeline configuration > Models, Notes per host / user)


def max_per_subject():
    """Most notes stored per host / user / domain subject (admin setting in llm_config.json context_notes.per_subject)."""
    try:
        v = int(((store.jload(os.path.join(os.environ.get("STATE_DIR", "/state"), "llm_config.json"), {}) or {}).get("context_notes") or {}).get("per_subject") or MAX_PER_SUBJECT)
        return max(1, min(v, PER_SUBJECT_LIMIT))
    except (OSError, ValueError, TypeError, AttributeError):
        return MAX_PER_SUBJECT


EXPIRE_DAYS_DEFAULT, EXPIRE_DAYS_LIMIT = 30, 3650  # unused host notes are deleted after this many days (0 = never); AI pipeline configuration > Models, Note expiry
TOUCH_EVERY = 600  # a note read again within this many seconds is not re-stamped (saves writes on every review)


def expire_days():
    """Days a host note lives without being used (admin setting llm_config.json context_notes.expire_days; 0 = never expires)."""
    try:
        v = ((store.jload(os.path.join(os.environ.get("STATE_DIR", "/state"), "llm_config.json"), {}) or {}).get("context_notes") or {}).get("expire_days")
        v = EXPIRE_DAYS_DEFAULT if v is None or v == "" else int(v)
        return max(0, min(v, EXPIRE_DAYS_LIMIT))
    except (OSError, ValueError, TypeError, AttributeError):
        return EXPIRE_DAYS_DEFAULT
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_DOM = re.compile(r"^(?:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _db():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("""CREATE TABLE IF NOT EXISTS host_notes (id INTEGER PRIMARY KEY, subject TEXT, label TEXT, category TEXT, text TEXT,
                 author TEXT, model TEXT, via TEXT, ts REAL, updated REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS host_notes_subject ON host_notes(subject)")
    c.execute("""CREATE TABLE IF NOT EXISTS event_notes (id INTEGER PRIMARY KEY, skey TEXT, eid TEXT, label TEXT, author TEXT, text TEXT, ts REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS event_notes_skey ON event_notes(skey)")
    c.execute("CREATE TABLE IF NOT EXISTS note_artifacts (note_id INTEGER, art TEXT, PRIMARY KEY (note_id, art))")
    c.execute("CREATE INDEX IF NOT EXISTS note_artifacts_art ON note_artifacts(art)")
    if c.execute("PRAGMA user_version").fetchone()[0] < 1:  # first start with artifact indexing: index the notes written before
        for nid, subj, text in c.execute("SELECT id, subject, text FROM host_notes").fetchall():
            _index(c, nid, subj, text)
        c.execute("PRAGMA user_version=1")
    hh = {r[1] for r in c.execute("PRAGMA table_info(host_notes)")}
    for col, decl in (("status", "TEXT NOT NULL DEFAULT ''"), ("reviewed_by", "TEXT"), ("reviewed_at", "REAL")):  # '' = not reviewed, approved = authoritative, rejected = kept but never sent to the AI
        if col not in hh:
            c.execute(f"ALTER TABLE host_notes ADD COLUMN {col} {decl}")
    if "last_used" not in hh:  # last time an AI read the note for an event / host, or a person edited or reviewed it (expiry clock)
        c.execute("ALTER TABLE host_notes ADD COLUMN last_used REAL")
        c.execute("UPDATE host_notes SET last_used=? WHERE last_used IS NULL", (time.time(),))  # notes written before expiry existed get a full period
    for col, decl in (("pinned", "REAL"), ("pinned_by", "TEXT"),  # pinned: kept for good - never expires, never consolidated (Pinned notes page)
                      ("suggest", "TEXT NOT NULL DEFAULT ''"),  # the AI's reason for proposing to pin the note ('' = no proposal)
                      ("benign_sig", "TEXT NOT NULL DEFAULT ''"),  # IDS signature (substring) this pinned note marks benign on its subject
                      ("benign_beacon", "TEXT NOT NULL DEFAULT ''"),  # domain whose regular check-ins are expected from the subject (beacon detection)
                      ("benign_dns", "TEXT NOT NULL DEFAULT ''"),  # domain cleared of DNS-tunnel suspicion for the subject
                      ("flag", "TEXT NOT NULL DEFAULT ''")):  # honeypot / crown_jewel (a device) or game (a port): replaced the site settings
        if col not in hh:
            c.execute(f"ALTER TABLE host_notes ADD COLUMN {col} {decl}")
    have = {r[1] for r in c.execute("PRAGMA table_info(event_notes)")}
    for col, decl in (("status", "TEXT NOT NULL DEFAULT 'approved'"), ("role", "TEXT"), ("reviewed_by", "TEXT"), ("reviewed_at", "REAL"),
                      ("verdict", "TEXT NOT NULL DEFAULT ''"),  # verdict: a person's expected / benign / suspicious call (authoritative)
                      ("scope", "TEXT NOT NULL DEFAULT ''"),  # JSON list of artifact keys an expected / benign verdict applies to (any event showing all of them)
                      ("edited_by", "TEXT"), ("edited_at", "REAL"),  # last person who changed the note on Security > Event notes
                      ("expires_at", "REAL"),  # a verdict stops counting after this time (NULL = until removed)
                      ("ti_seen", "TEXT")):  # JSON {feeds, score}: the threat intel the event showed when the verdict was given
        if col not in have:  # older kb.db: every existing note was written by an admin/defender, so it stays approved
            c.execute(f"ALTER TABLE event_notes ADD COLUMN {col} {decl}")
    for col in ("pinned", "pinned_by"):
        if col not in have:
            c.execute(f"ALTER TABLE event_notes ADD COLUMN {col} {'REAL' if col == 'pinned' else 'TEXT'}")
    if c.execute("PRAGMA user_version").fetchone()[0] < 2:  # pinned notes arrive: every note a person already wrote is pinned
        now = time.time()
        c.execute("UPDATE host_notes SET pinned=?, pinned_by=substr(author, 6) WHERE author LIKE 'user:%' AND pinned IS NULL", (now,))
        c.execute("UPDATE event_notes SET pinned=?, pinned_by=author WHERE status='approved' AND pinned IS NULL AND expires_at IS NULL", (now,))
        c.execute("PRAGMA user_version=2")
    return c


# ---------------------------------------------------------------- artifact index
# Every host note carries the artifacts it is about (IPs, internet IPs, DNS names, ports, processes/files, accounts), read from its
# subject, its [reviewer:<kind>:<value>] tag and its text. The event reviewer looks an event's artifacts up in this index
# BEFORE it chooses which notes to hand to the model (corr_llm._context_notes), so a note about a process, port or internet
# address reaches the events that show it even when it hangs on a different host.
_A_IP = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.]*\d)")
_A_PORT = re.compile(r"(?:\bports?\s+(\d{1,5})\b|(?<=[\d\]]):(\d{2,5})\b|\b(\d{1,5})/(?:tcp|udp)\b)", re.I)
_A_DNS = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)
_A_PATH = re.compile(r"(?<![\w.])(/(?:[\w.+@-]+/)*[\w.+@-]+)")
_A_PROC = re.compile(r"\b(?:process|binary|executable|daemon|service|command)\s+[`'\"]?([\w.+-]{2,40})\b", re.I)
_A_TAG = re.compile(r"\[reviewer:(file|process|user|ip|dns|cert):([^\]]{1,200})\]")
_A_STOP_PROC = {"is", "as", "was", "that", "which", "and", "the", "for", "from", "with", "this", "runs", "ran", "named", "called", "on", "in", "to", "of", "or", "by", "at", "an", "a"}
_A_FILE_EXT = {"py", "sh", "so", "txt", "log", "conf", "cfg", "json", "yml", "yaml", "md", "html", "js", "css", "png", "jpg", "pdf", "zip", "gz", "tar", "xml", "ini", "db", "exe", "dll", "sys", "bin", "deb", "rpm", "pem", "crt", "key", "service", "local", "lan", "home", "internal", "arpa"}
ART_WEIGHT = {"ip": 3, "dns": 3, "cert": 3, "proc": 3, "user": 2, "port": 1}  # a port alone never selects a note (needs >= MIN_ART_SCORE)
MIN_ART_SCORE = 2
SHARED_ARTS = ("ip", "dns", "cert")  # (cert = a TLS certificate by its SHA-256 fingerprint) artifacts that mean the same thing on every host; proc / user / port keys are host-local


_V_DNS = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
_V_PORTISH = re.compile(r"^\d{1,5}(?:/(?:tcp|udp))?$", re.I)
_V_USER = re.compile(r"^[\w.$@\\-]{1,64}$")


_V_PROCNAME = re.compile(r"^[a-z0-9][a-z0-9_.+-]{1,63}$")
_V_FNAME = re.compile(r"^[\w .()+-]{1,120}\.(?:exe|dll|scr|msi|ps1|bat|cmd|vbs|js|jse|hta|lnk|jar|apk|elf|bin|sh|py|iso|img|zip|rar|7z|gz|docm|xlsm|pptm|doc|xls|pdf|one)$", re.I)
_V_WINEXE = re.compile(r"^[\w .+-]{1,80}\.(?:exe|dll|app|ps1|bat|cmd|scr|msi)$", re.I)
_dev_names = {"t": 0, "names": set()}
# protocol / analyzer names a model files as a "process": never a program on the host
_V_PROTO = {"dns", "mdns", "llmnr", "http", "https", "http2", "http3", "quic", "ssl", "tls", "dtls", "ssh", "sftp", "scp", "ftp", "tftp", "smtp",
            "imap", "pop3", "icmp", "icmpv6", "tcp", "udp", "ip", "ipv4", "ipv6", "arp", "dhcp", "dhcpv6", "ntp", "snmp", "smb", "smb2", "cifs",
            "nfs", "rdp", "vnc", "telnet", "ldap", "kerberos", "krb", "rpc", "dce_rpc", "sip", "rtp", "stun", "turn", "upnp", "ssdp", "mqtt",
            "syslog", "radius", "netbios", "nbns", "wireguard", "openvpn", "ipsec", "ike", "gre", "bittorrent", "websocket", "grpc"}


def _device_names():
    """Lowercased device / host names from the registry (a device name is never a process or an account); cached 10 minutes."""
    import time as _t
    if _t.time() - _dev_names["t"] > 600:
        names = set()
        for k, d in (_registry() or {}).items():
            for n in (d.get("name"), d.get("hostname")):
                if n:
                    names |= {str(n).strip().lower(), str(n).strip().lower().split(".")[0]}
        _dev_names.update(t=_t.time(), names=names)
    return _dev_names["names"]


def valid_art(kind, value):
    """An artifact value really is of its kind, so a note is linked only to what it is about:
      ip      a dotted-quad address
      dns     a domain name (has a dot and a TLD; not an IP, not a port)
      process a path (/usr/bin/x, C:\\x.exe), a Windows image name (x.exe) or a lowercase binary name (sshd, python3.12) -
      file    not a port, protocol (SSH, DNS), address, device name or a phrase
      user    a single account name, not an address or a device name
      hash    an md5 / sha1 / sha256 / sha512 hex digest
      cert    a TLS certificate: its SHA-256 fingerprint (64 hex, as Zeek's x509 hash.sha256)
    Anything else is dropped, never re-filed under a guessed kind."""
    v = str(value or "").strip()
    if not v or len(v) > 300 or "\n" in v:
        return False
    if kind == "cert":
        return bool(re.fullmatch(r"[0-9a-fA-F]{64}", v)) and len(set(v.lower())) > 4
    if kind == "hash":
        return bool(re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", v)) and len(set(v.lower())) > 4
    if kind == "file" and _V_FNAME.match(v) and not _IP.match(v):
        return True
    if kind == "ip":
        return bool(_IP.match(v)) and all(int(x) <= 255 for x in v.split("."))
    if kind == "dns":
        return bool(_V_DNS.match(v.strip("."))) and not _IP.match(v)
    if kind in ("process", "file"):
        if "/" in v or "\\" in v:  # a path: absolute (/usr/bin/x, C:\\x, \\\\share\\x), never "ssh/publickey" or "443/tcp"
            if " " in v.strip():
                return False
            return bool(re.match(r"^(?:/|[A-Za-z]:\\|\\\\)", v)) or kind == "file" and bool(re.search(r"\.[A-Za-z0-9]{1,8}$", v)) \
                and not re.match(r"^\d{1,5}/", v)  # a relative file path needs an extension (static/app.js), never "443/tcp"
        lv = v.lower()
        if _V_PORTISH.match(v) or _IP.match(v) or lv in _device_names() or lv in _V_PROTO or lv.startswith(("spicy_", "zeek_")):
            return False
        return bool(_V_PROCNAME.match(v) or _V_WINEXE.match(v))
    if kind == "user":
        return bool(_V_USER.match(v)) and not _IP.match(v) and v.lower() not in _device_names() and not re.fullmatch(r"[A-Z0-9]+(?:_[A-Z0-9]+)+", v)
    return False


def _proc_key(v):
    v = str(v).strip().rstrip(".,;:)")
    return "proc:" + v.rsplit("/", 1)[-1].lower() if v else ""


def artifact_keys(text="", subject="", kinds=None):
    """Normalised artifact keys of a note / text: ip:1.2.3.4, dns:example.com, port:443, proc:sshd (process or file base name), user:alice."""
    out = set()
    text = str(text or "")
    k, _, v = str(subject or "").partition(":")
    if k == "ip" and _IP.match(v):
        out.add("ip:" + v)
    elif k == "dom" and v:
        out.add("dns:" + v.lower().strip("."))
    elif k == "art":
        kind, _, val = v.partition(":")
        if kind == "ip":
            out.add("ip:" + val)
        elif kind == "dns":
            out.add("dns:" + val.lower().strip("."))
        elif kind in ("file", "process"):
            out.add(_proc_key(val))
        elif kind == "user" and val:
            out.add("user:" + val.lower())
        elif kind == "cert" and val:
            out.add("cert:" + val.lower())
    for kind, val in _A_TAG.findall(text):
        if valid_art(kind, val):  # a malformed tag ([reviewer:ip:25565]) must not link the note to anything
            out |= artifact_keys(subject=f"art:{kind}:{val}")
    for m in _A_IP.finditer(text):
        ip = m.group(1)
        if all(int(x) <= 255 for x in ip.split(".")) and not ip.startswith(("0.", "127.", "255.")) and not ip.endswith(".255"):
            out.add("ip:" + ip)
    for m in _A_PORT.finditer(text):
        p = next(g for g in m.groups() if g)
        if 0 < int(p) < 65536:
            out.add("port:" + str(int(p)))
    for m in _A_DNS.finditer(text):
        d = m.group(1).lower()
        if d.rsplit(".", 1)[-1] not in _A_FILE_EXT and not _IP.match(d) and len(d) > 4:
            out.add("dns:" + d)
    for m in _A_PATH.finditer(text):
        if m.group(1).count("/") >= 2:
            out.add(_proc_key(m.group(1)))
    for m in _A_PROC.finditer(text):
        if m.group(1).lower() not in _A_STOP_PROC:
            out.add("proc:" + m.group(1).lower())
    out.discard("")
    return {x for x in out if not kinds or x.split(":", 1)[0] in kinds}


def event_artifact_keys(ev):
    """The artifact keys one event shows: its IPs (internal and internet), the artifacts the script read from it (files, processes,
    users, DNS, IPs) and the ports / addresses / names mentioned in its label."""
    out = set()
    for ip in [*(ev.get("ips") or []), *(ev.get("host_ips") or []), *(ev.get("dst_ips") or [])]:
        if _IP.match(str(ip)):
            out.add("ip:" + str(ip))
    for a in ev.get("arts") or []:
        if not a or len(a) < 2:
            continue
        kind, val = a[0], str(a[1])
        if kind in ("file", "process"):
            out.add(_proc_key(val))
        elif kind == "user":
            out.add("user:" + val.lower())
        elif kind == "dns":
            out.add("dns:" + val.lower().strip("."))
        elif kind == "ip":
            out.add("ip:" + val)
        elif kind == "cert":
            out.add("cert:" + val.lower())
    out |= artifact_keys(ev.get("label") or "")
    out.discard("")
    return out


def _index(c, nid, subject, text):
    c.execute("DELETE FROM note_artifacts WHERE note_id=?", (nid,))
    c.executemany("INSERT OR IGNORE INTO note_artifacts VALUES (?,?)", [(nid, a) for a in sorted(artifact_keys(text, subject))[:60]])


def note_artifacts(ids):
    """{note_id: [artifact key, ...]} for host notes."""
    ids = [int(i) for i in ids][:2000]
    out = {}
    if ids:
        with _db() as c:
            for nid, a in c.execute(f"SELECT note_id, art FROM note_artifacts WHERE note_id IN ({','.join('?' * len(ids))}) ORDER BY art", ids):
                out.setdefault(nid, []).append(a)
    return out


def art_score(note_arts, ev_arts):
    """(score, matched keys) of one note against an event's artifact keys."""
    hit = sorted(set(note_arts) & set(ev_arts))
    return sum(ART_WEIGHT.get(h.split(":", 1)[0], 1) for h in hit), hit


def notes_by_artifacts(ev_arts, exclude_ids=(), limit=12, use=True):
    """Host notes (any subject) that carry at least one of the event's artifacts: [(score, matched, note)], best first.
    Notes scoring under MIN_ART_SCORE (a shared port only) are left out.
    A note on another host matches only on an IP or DNS name: a process, file, account or port of one host says nothing about another."""
    ev_arts = sorted(ev_arts)[:200]
    if not ev_arts:
        return []
    # a note filed on a domain (dom:<d> / art:dns:<d>) covers all its subdomains: dns:a.b.example.com also reaches the notes
    # on b.example.com and example.com - but only notes ABOUT that domain, never a note that merely mentions it in its text
    parents = {}
    for k in ev_arts:
        if k.startswith("dns:"):
            for d in dns_suffixes(k[4:])[1:]:
                parents.setdefault("dns:" + d, k)
    q_arts = sorted(set(ev_arts) | set(parents))[:400]
    with _db() as c:
        ids = [r[0] for r in c.execute(f"SELECT DISTINCT note_id FROM note_artifacts WHERE art IN ({','.join('?' * len(q_arts))})", q_arts)]
    ids = [i for i in ids if i not in set(exclude_ids)]
    if not ids:
        return []
    na = note_artifacts(ids)
    with _db() as c:
        rows = [dict(zip(_COLS, r)) for r in c.execute(f"SELECT {','.join(_COLS)} FROM host_notes WHERE id IN ({','.join('?' * len(ids))})", ids)]
    out = []
    for n in rows:
        mine = na.get(n["id"], [])
        if not str(n["subject"]).startswith("art:"):  # a note on ANOTHER host: its processes, files, accounts and ports are that host's own,
            mine = [k for k in mine if k.split(":", 1)[0] in SHARED_ARTS]  # so only a shared IP / DNS name links it to this event
        sc, hit = art_score(mine, ev_arts)
        subj = str(n["subject"])
        own = "dns:" + subj[4:] if subj.startswith("dom:") else "dns:" + subj[8:] if subj.startswith("art:dns:") else ""
        if own in parents and own not in hit:  # a parent-domain note: covers the event's subdomain
            sc, hit = sc + ART_WEIGHT["dns"], hit + [own]
        if n.get("status") != "rejected" and sc >= MIN_ART_SCORE and not str(n["text"]).startswith("[profile:"):  # generated per-host profiles list many peers: they stay with their own host
            out.append((sc, hit, n))
    out.sort(key=lambda t: (-t[0], -float(t[2].get("updated") or 0)))
    out = out[:limit]
    if use:  # matched to an event for an AI by its artifacts: used (dashboard views pass use=False)
        touch([n["id"] for _sc, _hit, n in out])
    _expiry([n for _sc, _hit, n in out])
    return out


# ---------------------------------------------------------------- subjects
def _registry():
    try:
        import store
        return store.registry_load()
    except Exception:  # noqa: BLE001 - without the registry, IPs stay ip: subjects
        return {}


# ---------------------------------------------------------------- Kubernetes pod notes
# Pods come and go (new names on every restart, rollout or reschedule), so a pod note is filed on the object that CREATES the
# pods - its Deployment, StatefulSet, DaemonSet, CronJob or Job - and applies to every pod that object makes, now and later.
# Subject: pod:<cluster>/<namespace>/<kind>/<name> (kind lower case). A pod nothing owns (static / mirror pods) uses kind "pod".
# Old 3-part subjects pod:<cluster>/<namespace>/<workload> are still read.
_K8S_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
_POD_SUFFIX = re.compile(r"(-[a-f0-9]{8,10})?-[a-z0-9]{5}$")
_STS_SUFFIX = re.compile(r"-\d{1,4}$")
OWNER_KINDS = ("deployment", "statefulset", "daemonset", "cronjob", "job", "replicaset", "pod")
OWNER_LABEL = {"deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet", "cronjob": "CronJob", "job": "Job",
               "replicaset": "ReplicaSet", "pod": "Pod"}
_OWNER_TAG = re.compile(r"\(owner (deployment|statefulset|daemonset|cronjob|job|replicaset|pod)/([a-z0-9][a-z0-9.-]{0,252})\)")


def stable_pod(name):
    """Pod name -> its workload (ReplicaSet / DaemonSet suffix removed), so notes outlive restarts; same rule as k8s.py."""
    return _POD_SUFFIX.sub("", str(name or "").lower())


def pod_subject(cluster, ns, kind, name=None):
    """Subject of the notes on a pod-creating object: pod_subject(cluster, ns, kind, name).
    The legacy 3-argument form pod_subject(cluster, ns, workload) still gives the old 3-part subject."""
    if name is None:
        return resolve(subject=f"pod:{cluster or 'default'}/{ns}/{kind}")[0]
    return resolve(subject=f"pod:{cluster or 'default'}/{ns}/{kind or 'pod'}/{name}")[0]


def pod_of_event(ev_or_eid):
    """(cluster or "", ns, kind or "", name) of a Kubernetes event (hf|k8s-log|kind|ns|wl|container, hf|k8s-ev|ns|reason|wl), else None.
    The owner (kind/name) comes from the finding text's "(owner <kind>/<name>)" tag (k8s.py); without it kind is "" and the
    name is the pod name without its random suffix."""
    eid = ev_or_eid if isinstance(ev_or_eid, str) else str((ev_or_eid or {}).get("eid") or (ev_or_eid or {}).get("id") or "")
    p = eid.split("|")
    if p[0] == "hf":
        p = p[1:]
    ns = wl = ""
    if len(p) >= 4 and p[0] == "k8s-log":
        ns, wl = p[2], p[3]
    elif len(p) >= 4 and p[0] == "k8s-ev":
        ns, wl = p[1], p[3]
    if not (ns and wl and _K8S_NAME.match(ns) and _K8S_NAME.match(wl)):
        return None
    text = "" if isinstance(ev_or_eid, str) else str(ev_or_eid.get("label") or ev_or_eid.get("text") or "")
    m = re.search(r"\[([a-z0-9][a-z0-9.-]{0,62})\]", text)
    o = _OWNER_TAG.search(text)
    if o:
        return (m.group(1) if m else ""), ns, o.group(1), o.group(2)
    full = re.search(r"(?:on Pod|container logs of|logged by) " + re.escape(ns) + r"/([a-z0-9][a-z0-9.-]{0,252})", text)  # older texts: guess from the pod name
    kind, name = guess_owner(full.group(1)) if full else ("", stable_pod(wl))
    return (m.group(1) if m else ""), ns, kind, name


def guess_owner(pod):
    """(kind, name) from a pod name alone, for texts written before findings carried "(owner kind/name)":
    <name>-<hash>-<5> Deployment, <name>-<ordinal> StatefulSet, <name>-<5> DaemonSet, else the pod itself."""
    pod = str(pod or "").lower()
    for rx, kind in ((r"^(.+)-[a-z0-9]{6,10}-[a-z0-9]{5}$", "deployment"), (r"^(.+)-\d{1,4}$", "statefulset"), (r"^(.+)-[a-z0-9]{5}$", "daemonset")):
        mm = re.match(rx, pod)
        if mm:
            return kind, mm.group(1)
    return "pod", pod


def _like(s):
    return str(s).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def pod_notes(ns, name, cluster="", kind="", ai=True):
    """Notes on the object that creates a pod (kind/name). Without a kind: that name under any owner kind (and the old
    3-part subjects, and a StatefulSet's name for an ordinal pod name). Without a cluster: every cluster."""
    name = str(name or "").lower()
    if cluster and kind:
        return host_notes([pod_subject(cluster, ns, kind, name), pod_subject(cluster, ns, name)], ai=ai)
    names = {name, stable_pod(name)}
    if _STS_SUFFIX.search(name):
        names.add(_STS_SUFFIX.sub("", name))
    pats = []
    cl = _like(cluster.lower()) if cluster else "%"
    for nm in names:
        if not nm:
            continue
        pats.append(f"pod:{cl}/{_like(ns)}/{_like(kind) if kind else '%'}/{_like(nm)}")
        pats.append(f"pod:{cl}/{_like(ns)}/{_like(nm)}")
    def ok(subj):  # LIKE's % also matches "/": check every part
        p = subj[4:].split("/")
        return ((not cluster or p[0] == cluster.lower()) and p[1] == ns and p[-1] in names
                and (len(p) == 3 or (len(p) == 4 and (not kind or p[2] == kind))))
    with _db() as c:
        subs = sorted({r[0] for pat in pats for r in c.execute("SELECT DISTINCT subject FROM host_notes WHERE subject LIKE ? ESCAPE '\\'", (pat,))
                       if ok(r[0])})
    return host_notes(subs, ai=ai) if subs else []


def pod_note_counts():
    """{subject: number of notes} for every pod-creating object that has notes (Kubernetes page: which pods have notes)."""
    with _db() as c:
        return {r[0]: r[1] for r in c.execute("SELECT subject, COUNT(*) FROM host_notes WHERE subject LIKE 'pod:%' AND COALESCE(status,'') != 'rejected' GROUP BY subject")}


ART_KINDS = ("file", "process", "user", "ip", "dns", "hash", "cert")


def resolve(ip=None, mac=None, host=None, dom=None, subject=None, reg=None):
    """Canonical subject + display label for an IP, MAC, endpoint host name, DNS domain or an explicit subject."""
    if subject:
        s = str(subject).strip()
        k, _, v = s.partition(":")
        if k == "mac" and _MAC.match(v.lower()):
            return resolve(mac=v, reg=reg)
        if k == "ip" and _IP.match(v):
            return resolve(ip=v, reg=reg)
        if k == "host" and v:
            return resolve(host=v, reg=reg)
        if k == "dom" and v:
            return resolve(dom=v, reg=reg)
        if k == "net" and v:
            return resolve(ip=v, reg=reg)
        if k == "art":  # a correlated artifact the event reviewer listed: art:<file|process|user|ip|dns>:<value>
            ak, _, av = v.partition(":")
            av = av.strip()
            if ak in ART_KINDS and av and len(av) <= 300 and "\n" not in av and valid_art(ak, av):
                av = av.lower() if ak in ("ip", "dns", "cert") else av
                return f"art:{ak}:{av}", f"{ak} {av}"
        if k == "sig" and v.strip():  # an IDS signature itself (a note that holds on every device): sig:<signature name or part of it>
            return "sig:" + clean_sig(v), "signature " + clean_sig(v)
        if k in ("exe", "path", "cmd"):  # a program (name, path, prefix or glob), a file / directory path or glob, a command-line regex
            v = v.strip()
            if not v or len(v) > 300 or "\n" in v:
                raise ValueError(f"bad {k} {v!r} (one line, at most 300 characters)")
            if k == "cmd":
                try:
                    re.compile(v)
                except re.error as e:
                    raise ValueError(f"bad regular expression {v!r}: {e}") from None
            return f"{k}:{v}", {"exe": "program ", "path": "path ", "cmd": "command line /"}[k] + v + ("/" if k == "cmd" else "")
        if k == "port":  # a service port (e.g. a game server you run): port:<number>[/<tcp|udp>]
            m = re.fullmatch(r"(\d{1,5})(?:/(tcp|udp))?", v.strip().lower())
            if not m or not 0 < int(m.group(1)) < 65536:
                raise ValueError(f"bad port {v!r} (use port:<1-65535>[/tcp|udp])")
            pv = f"{int(m.group(1))}/{m.group(2) or 'tcp'}"
            return "port:" + pv, "port " + pv
        if k == "pod":  # the object that creates pods: pod:<cluster>/<namespace>/<kind>/<name>; notes apply to all its pods
            parts = v.strip().lower().split("/")
            if len(parts) == 4 and parts[2] in OWNER_KINDS and all(_K8S_NAME.match(x) for x in (parts[0], parts[1], parts[3])):
                return "pod:" + "/".join(parts), f"{OWNER_LABEL[parts[2]]} {parts[1]}/{parts[3]} ({parts[0]})"
            if len(parts) == 3 and all(_K8S_NAME.match(x) for x in parts):  # legacy: pod name without its random suffix
                parts[2] = stable_pod(parts[2])
                return "pod:" + "/".join(parts), f"pod {parts[1]}/{parts[2]} ({parts[0]})"
            raise ValueError(f"bad pod subject {s!r} (use pod:<cluster>/<namespace>/<kind>/<name>, kind one of {', '.join(OWNER_KINDS)})")
        raise ValueError(f"bad subject {s!r} (use mac:<mac>, ip:<ip>, net:<cidr>, host:<name>, dom:<domain>, sig:<IDS signature>, port:<n>/<proto>, exe:<program>, path:<path>, cmd:<regex>, pod:<cluster>/<namespace>/<kind>/<name> or art:<kind>:<value>)")
    if dom:
        d = str(dom).strip().lower().rstrip(".")
        d = d[2:] if d.startswith("*.") else d  # *.example.com = example.com: a domain note covers all its subdomains
        if not _DOM.match(d):
            raise ValueError(f"bad domain {dom!r}")
        return "dom:" + d, d
    if host:
        h = str(host).strip().lower().split(".")[0]
        if not re.match(r"^[a-z0-9_-]{1,63}$", h):
            raise ValueError(f"bad host name {host!r}")
        return "host:" + h, h
    reg = _registry() if reg is None else reg
    if mac:
        m = str(mac).strip().lower()
        if not _MAC.match(m):
            raise ValueError(f"bad MAC {mac!r}")
        d = reg.get(m) or {}
        return "mac:" + m, d.get("name") or m
    if ip and "/" in str(ip):  # a CIDR range (net:<network>/<prefix>): the note covers every address in it
        net = cidr(ip)
        if net.num_addresses == 1:
            return resolve(ip=str(net.network_address), reg=reg)
        return "net:" + str(net), str(net)
    if ip:
        i = str(ip).strip()
        if not _IP.match(i):
            raise ValueError(f"bad IP {ip!r}")
        best = None
        for k, d in reg.items():  # newest registry entry that holds this IP and has a MAC
            if i in (d.get("ips") or []) and _MAC.match(str(d.get("mac") or k).lower()):
                if best is None or str(d.get("last_seen") or "") > str(best[1].get("last_seen") or ""):
                    best = (str(d.get("mac") or k).lower(), d)
        if best:
            return "mac:" + best[0], best[1].get("name") or i
        return "ip:" + i, (reg.get(i) or {}).get("name") or i
    raise ValueError("give ip, mac, host or subject")


def cidr(v):
    """A CIDR range (1.2.3.0/24; host bits are cleared) -> ip_network. IPv4 /8../32 or IPv6 /16../128, else ValueError."""
    import ipaddress
    try:
        net = ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        raise ValueError(f"bad CIDR range {v!r} (e.g. 203.0.113.0/24)") from None
    if net.prefixlen < (8 if net.version == 4 else 16):
        raise ValueError(f"CIDR range {net} is too wide (at most /8 for IPv4, /16 for IPv6)")
    return net


def net_subjects_for(ip, ai=True):
    """CIDR-range notes (subject net:<cidr>) whose range holds this IP -> [(cidr, note)], narrowest range first."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return []
    with _db() as c:
        subs = [r[0] for r in c.execute("SELECT DISTINCT subject FROM host_notes WHERE subject LIKE 'net:%'")]
    hit = []
    for s in subs:
        try:
            n = ipaddress.ip_network(s[4:], strict=False)
        except ValueError:
            continue
        if n.version == a.version and a in n:
            hit.append((n.prefixlen, s))
    hit.sort(reverse=True)
    out = []
    for _pl, s in hit:
        out += [(s[4:], n) for n in host_notes([s], ai=ai)]
    return out


def ip_notes_for(ip, ai=True):
    """Internet notes that apply to this IP: its own (ip:/art:ip:) first, then notes on CIDR ranges that hold it.
    -> [(range or '', note)]."""
    return [("", n) for n in host_notes([f"ip:{ip}", f"art:ip:{ip}"], ai=ai)] + net_subjects_for(ip, ai=ai)


def subjects_for_ip(ip, reg=None):
    """Every subject that may hold notes about this IP (its MAC subject and the bare ip: subject)."""
    out = {"ip:" + ip}
    try:
        out.add(resolve(ip=ip, reg=reg)[0])
    except ValueError:
        pass
    return out


# ---------------------------------------------------------------- host notes
_COLS = ("id", "subject", "label", "category", "text", "author", "model", "via", "ts", "updated", "status", "reviewed_by", "reviewed_at", "last_used",
         "pinned", "pinned_by", "suggest", "benign_sig", "benign_beacon", "benign_dns", "flag")
_HN_SEL = ("SELECT id, subject, label, category, text, author, model, via, ts, updated, status, reviewed_by, reviewed_at, last_used, "
           "pinned, pinned_by, suggest, benign_sig, benign_beacon, benign_dns, flag FROM host_notes ")  # = _COLS (asserted below)
if _HN_SEL.split("SELECT ", 1)[1].split(" FROM", 1)[0].replace(" ", "").split(",") != list(_COLS):
    raise RuntimeError("kb._HN_SEL must list exactly _COLS")


def _expiry(notes, days=None):
    """Adds n["expires"] (epoch the note is deleted unless used again; None when expiry is off) to each note dict."""
    days = expire_days() if days is None else days
    for n in notes:
        base = n.get("last_used") or n.get("updated") or n.get("ts")
        n["expires"] = float(base) + days * 86400 if days and base and not n.get("pinned") else None  # a pinned note never expires
    return notes


def touch(ids, now=None):
    """Mark notes as used (resets their expiry clock). Called where notes are handed to an AI for a specific event / host."""
    ids = sorted({int(i) for i in ids if i is not None})
    if not ids:
        return 0
    now = time.time() if now is None else now
    try:
        with _db() as c:
            return c.execute(f"UPDATE host_notes SET last_used=? WHERE id IN ({','.join('?' * len(ids))}) AND coalesce(last_used, 0) < ?",
                             [now, *ids, now - TOUCH_EVERY]).rowcount
    except sqlite3.Error as e:  # a busy database must never break a review
        print(f"kb touch: {e}", file=sys.stderr)
        return 0


def purge_expired(now=None):
    """Delete host notes not used for expire_days() days -> [(id, subject)] deleted. Expiry off (0 days): nothing."""
    days = expire_days()
    if not days:
        return []
    cut = (time.time() if now is None else now) - days * 86400
    with _db() as c:
        gone = c.execute("SELECT id, subject FROM host_notes WHERE coalesce(last_used, updated, ts, 0) < ? AND pinned IS NULL", (cut,)).fetchall()
        for nid, _s in gone:
            c.execute("DELETE FROM note_artifacts WHERE note_id=?", (nid,))
            c.execute("DELETE FROM host_notes WHERE id=?", (nid,))
        if gone:  # an IP / range / domain / certificate / artifact whose last note timed out is gone too: nothing about it is kept
            if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='consolidate_subjects'").fetchone():
                c.execute("DELETE FROM consolidate_subjects WHERE subject NOT IN (SELECT subject FROM host_notes)")
    _purged["t"] = time.time()
    return gone


_purged = {"t": 0.0}


def purge_due(every=60):
    """purge_expired() at most once a minute: the Network artifacts lists call it so an entry whose last note just timed out
    disappears at once instead of waiting for the hourly sweep."""
    if time.time() - _purged["t"] >= every:
        try:
            gone = purge_expired()
            if gone:
                print(f"kb: deleted {len(gone)} timed-out note(s); entries left without notes are gone: "
                      + ", ".join(str(s_)[:40] for _i, s_ in gone[:10]), file=sys.stderr)
        except Exception as e:  # noqa: BLE001 - a read must not fail on the sweep
            _purged["t"] = time.time()
            print(f"host note expiry: {e}", file=sys.stderr)


def host_notes(subjects=None, q="", ai=False):
    """ai=True: the notes the AI may read (rejected ones are left out)."""
    with _db() as c:
        if subjects is not None:
            subs = [s for s in subjects if s][:50]
            if not subs:
                return []
            rows = c.execute(f"SELECT {','.join(_COLS)} FROM host_notes WHERE subject IN ({','.join('?' * len(subs))}) ORDER BY updated DESC", subs).fetchall()
        else:
            rows = c.execute(f"SELECT {','.join(_COLS)} FROM host_notes ORDER BY subject, updated DESC").fetchall()
    out = [dict(zip(_COLS, r)) for r in rows]
    if ai:
        out = [n for n in out if n.get("status") != "rejected"]
    if out:
        na = note_artifacts([n["id"] for n in out])
        for n in out:
            n["artifacts"] = na.get(n["id"], [])
    if q:
        ql = q.lower()
        out = [n for n in out if ql in (n["subject"] + " " + (n["label"] or "") + " " + n["text"]).lower()]
    if ai and subjects is not None and out:  # handed to an AI for these hosts: the notes were used (full listings / dumps do not count)
        now = time.time()
        if touch([n["id"] for n in out], now):
            for n in out:
                if float(n.get("last_used") or 0) < now - TOUCH_EVERY:
                    n["last_used"] = now
    return _expiry(out)


def add_host_note(subject_spec, text, category="other", author="", model="", via="", note_id=None, reg=None, benign_sig=None, suggest=None,
                  benign_beacon=None, benign_dns=None, flag=None):
    """Add a host note, or replace note `note_id` when given. subject_spec: {ip|mac|host|dom|subject}; an edit with no
    subject keeps the note's own. A person may edit any note, the AI's included: the edited note becomes theirs
    (author user:<name>, authoritative) and the AI may no longer change or delete it. A person's note is pinned (kept for
    good). benign_sig: an IDS signature (substring) the note marks benign on its subject (sig:<name> = on every device);
    it only counts once the note is pinned. benign_beacon / benign_dns: a domain (subdomains match) whose regular check-ins
    / high-volume lookups are expected from the subject (a dom: note: from every device; True there = its own domain);
    also only once pinned. flag (a person only): honeypot / crown_jewel on a device or IP, game on a port (port:<n>/<proto>).
    suggest: the AI's reason for proposing the note for pinning (AI notes only)."""
    if note_id and not any(subject_spec.get(k) for k in ("ip", "mac", "host", "dom", "subject")):
        with _db() as c:
            r = c.execute("SELECT subject FROM host_notes WHERE id=?", (int(note_id),)).fetchone()
        if not r:
            raise ValueError(f"note {note_id} not found")
        subject_spec = {"subject": r[0]}
    subj, label = resolve(**{k: subject_spec.get(k) for k in ("ip", "mac", "host", "dom", "subject")}, reg=reg)
    text = str(text or "").strip()[:MAX_TEXT]
    if not text:
        raise ValueError("empty note")
    cat = str(category or "other").lower()
    cat = cat if cat in CATEGORIES else "other"
    now = time.time()
    person = is_person_note(author)
    bsig = None if benign_sig is None else clean_sig(benign_sig)
    if subj.startswith("sig:") and not bsig and benign_sig is None and not note_id and person:
        bsig = subj[4:]  # a person's note on a signature itself marks it benign everywhere
    if bsig and not person and subj.split(":", 1)[0] not in ("mac", "ip", "host"):
        raise ValueError("the AI may mark a signature benign only on one device (mac / ip / host), never network-wide or on a range")
    if bsig and subj.split(":", 1)[0] in ("dom", "art", "pod"):
        raise ValueError("a benign IDS signature goes on a device, IP / range, endpoint or the signature itself (sig:), not on a domain or artifact")
    kind = subj.split(":", 1)[0]
    bdom = {}
    for col, v in (("benign_beacon", benign_beacon), ("benign_dns", benign_dns)):
        if v is None:
            continue
        if v is True or (kind == "dom" and v and str(v).strip().lower() in ("1", "true", "yes", subj[4:])):
            v = subj[4:] if kind == "dom" else ""
        bdom[col] = clean_dom(v)
        if bdom[col] and kind not in ("mac", "ip", "host", "net", "dom"):
            raise ValueError("a benign beacon / DNS domain goes on a device, IP / range, endpoint or the domain itself (dom:)")
        if bdom[col] and not person and kind not in ("mac", "ip", "host"):
            raise ValueError("the AI may mark a domain benign only for one device (mac / ip / host), never network-wide or for a range")
        if bdom[col] and kind == "dom" and bdom[col] != subj[4:]:
            raise ValueError("a domain note can only clear its own domain")
    if flag is not None:
        flag = str(flag or "").strip().lower()
        if flag and flag not in FLAGS:
            raise ValueError(f"flag must be one of {', '.join(FLAGS)}")
        if flag and not person:
            raise ValueError("only a person may flag a note (honeypot, crown jewel, game port, endpoint findings rule)")
        if flag and kind not in FLAGS[flag]:
            raise ValueError(f"a {flag.replace('_', ' ')} note goes on {' / '.join(FLAGS[flag])}")
        bdom["flag"] = flag
    sug = "" if person or not suggest else str(suggest).strip()[:300]
    with _db() as c:
        if sug and c.execute("SELECT count(*) FROM host_notes WHERE suggest != '' AND pinned IS NULL").fetchone()[0] >= SUGGEST_MAX_OPEN:
            sug = ""  # enough proposals are waiting for a person
        if note_id:
            r = c.execute("SELECT subject, status, author, pinned, benign_sig FROM host_notes WHERE id=?", (int(note_id),)).fetchone()
            if not r:
                raise ValueError(f"note {note_id} not found")
            if author == "ai" and r[1] in ("approved", "rejected"):
                raise ValueError(f"note {note_id} was {r[1]} by a person: the AI may not change it")
            if author == "ai" and is_person_note(r[2]):
                raise ValueError(f"note {note_id} was written or edited by a person: the AI may not change it")
            if author == "ai" and r[3]:
                raise ValueError(f"note {note_id} is pinned: the AI may not change it")
            pin = r[3] or (now if person else None)
            c.execute("UPDATE host_notes SET subject=?, label=?, category=?, text=?, author=?, model=?, via=?, updated=?, last_used=?, "
                      "status=CASE WHEN ?='ai' THEN status ELSE '' END, pinned=?, pinned_by=CASE WHEN pinned IS NULL AND ? IS NOT NULL THEN ? ELSE pinned_by END, "
                      "benign_sig=?, suggest=CASE WHEN ? != '' THEN ? WHEN ? THEN '' ELSE suggest END WHERE id=?",
                      (subj, label, cat, text, author, model, via, now, now, author, pin, pin, str(author)[5:] if person else "",
                       r[4] if bsig is None else bsig, sug, sug, person, int(note_id)))
            for col, v in bdom.items():
                c.execute(_BDOM_SET[col], (v, int(note_id)))
            _index(c, int(note_id), subj, text)
            return int(note_id)
        n = c.execute("SELECT count(*) FROM host_notes WHERE subject=? AND pinned IS NULL", (subj,)).fetchone()[0]  # pinned notes do not count
        cap = max_per_subject()
        if n >= cap and not person:
            raise ValueError(f"{subj} already has {n} notes (limit {cap}) - update or delete old ones instead of adding")
        cur = c.execute("INSERT INTO host_notes (subject, label, category, text, author, model, via, ts, updated, last_used, pinned, pinned_by, suggest, benign_sig) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (subj, label, cat, text, author, model, via, now, now, now, now if person else None, str(author)[5:] if person else None, sug, bsig or ""))
        for col, v in bdom.items():
            c.execute(_BDOM_SET[col], (v, cur.lastrowid))
        _index(c, cur.lastrowid, subj, text)
        return cur.lastrowid


# ---------------------------------------------------------------- pinned notes
# A pinned note is kept for good: the expiry sweep never deletes it, the nightly consolidation never merges or rewrites it,
# and the AI may not change or delete it. Every note a person writes is pinned; an AI note is pinned when a person accepts
# the AI's proposal (suggest) on Security > Pinned notes. A pinned note with benign_sig marks that IDS signature benign on
# the note's subject (a device, an IP / range, an endpoint, or sig:<name> = every device) - this replaced the global
# "Known benign" signature list.
SIG_MAX = 200
SIG_MIN = 6
SUGGEST_MAX_OPEN = 40  # most open AI proposals at a time (oldest are not replaced; the AI stops proposing until people decide)
KIND_OF = {"mac": "host", "ip": "host", "host": "host", "net": "host", "pod": "host", "dom": "domain", "art": "artifact", "sig": "signature", "port": "artifact", "exe": "executable", "path": "artifact", "cmd": "artifact"}


def clean_sig(v):
    """An IDS signature name (or the part of it a note matches) - one line, trimmed, at most SIG_MAX characters."""
    v = re.sub(r"\s+", " ", str(v or "")).strip()
    if not v:
        return ""
    if len(v) > SIG_MAX or len(v) < SIG_MIN:
        raise ValueError(f"signature must be {SIG_MIN}-{SIG_MAX} characters of the alert name (a shorter one would match almost every alert)")
    return v


BDOM_COLS = ("benign_beacon", "benign_dns", "flag")
_BDOM_SET = {"benign_beacon": "UPDATE host_notes SET benign_beacon=? WHERE id=?",  # one fixed statement per column
             "benign_dns": "UPDATE host_notes SET benign_dns=? WHERE id=?",
             "flag": "UPDATE host_notes SET flag=? WHERE id=?"}
FLAGS = {"label": ("ip", "mac"), "honeypot": ("ip", "mac"), "crown_jewel": ("ip", "mac", "host"), "game": ("port",),  # flag -> subject kinds it may sit on
         # endpoint findings rules (replaced the host_policy lists of the same name; hosts.py / osq.py read them via benignsig.policy_list)
         "package_processes": ("exe",), "package_managed_prefixes": ("path",), "memfd_allow": ("exe", "path"),
         "exec_allow_prefixes": ("exe", "path"), "trusted_tool_paths": ("exe", "path"), "suspicious_exec_dirs": ("path",),
         "sensitive_paths": ("path",), "suspicious_cmdline": ("cmd",), "service_parents": ("cmd",), "net_suspicious_ports": ("port",)}
RULE_FLAGS = ("package_processes", "package_managed_prefixes", "memfd_allow", "exec_allow_prefixes", "trusted_tool_paths",
              "suspicious_exec_dirs", "sensitive_paths", "suspicious_cmdline", "service_parents", "net_suspicious_ports")
FLAG_TEXT = {"label": "Name for this address (shown in alerts and maps)", "honeypot": "Honeypot (any connection to it is suspicious)", "crown_jewel": "Crown jewel (maximum impact in risk scoring)",
             "game": "Game server port (expected traffic)", "package_processes": "Package manager / updater process",
             "package_managed_prefixes": "Package-managed system path", "memfd_allow": "May run code from anonymous memory (memfd)",
             "exec_allow_prefixes": "May run for the first time without a new-executable finding", "trusted_tool_paths": "Trusted tool path",
             "suspicious_exec_dirs": "Suspicious place to run a program from", "sensitive_paths": "Sensitive file (changes are reported)",
             "suspicious_cmdline": "Suspicious command line (regular expression)", "service_parents": "Service that should not spawn shells (regular expression)",
             "net_suspicious_ports": "Suspicious outbound port"}


def clean_dom(v):
    """A domain a note clears (lowercase, no leading *. or trailing dot); '' = none. Raises on anything that is not a domain."""
    d = str(v or "").strip().lower().rstrip(".")
    d = d[2:] if d.startswith("*.") else d
    if not d:
        return ""
    if not _DOM.match(d):
        raise ValueError(f"bad domain {v!r}")
    return d


def note_kind(subject):
    """host / domain / artifact / signature / event - which list a note shows up in on Pinned notes."""
    k = str(subject or "").split(":", 1)[0]
    if k == "art" and str(subject).split(":")[1] in ("process", "file", "hash"):
        return "executable"
    return KIND_OF.get(k, "host")


def note_subject(note_id):
    """The subject of host note note_id ('' when there is none or the id is not a number)."""
    try:
        nid = int(note_id)
    except (TypeError, ValueError):
        return ""
    with _db() as c:
        r = c.execute("SELECT subject FROM host_notes WHERE id=?", (nid,)).fetchone()
    return r[0] if r else ""


_NOTE_COLS_SQL = {"flag": "SELECT flag FROM host_notes WHERE id=?",
                  "subject, benign_beacon, benign_dns": "SELECT subject, benign_beacon, benign_dns FROM host_notes WHERE id=?"}


def _note_cols(note_id, cols):
    try:
        nid = int(note_id)
    except (TypeError, ValueError):
        return None
    with _db() as c:
        return c.execute(_NOTE_COLS_SQL[cols], (nid,)).fetchone()


SEED_KIND = {"package_processes": "exe", "memfd_allow": "exe", "exec_allow_prefixes": "exe", "trusted_tool_paths": "exe",
             "package_managed_prefixes": "path", "suspicious_exec_dirs": "path", "sensitive_paths": "path",
             "suspicious_cmdline": "cmd", "service_parents": "cmd", "net_suspicious_ports": "port"}


def seed_settings(author="user:setup"):
    """Move the endpoint findings rule lists (host_policy) and site honeypot_ips / crown_jewels / game_ports into pinned
    flagged notes, then drop them from the settings (setup.sh runs this after loading the *.example.json templates).
    Idempotent: a list that already has notes is only dropped from the settings. -> {list: notes added}."""
    out = {}
    with _db() as c:
        have = {r[0] for r in c.execute("SELECT DISTINCT flag FROM host_notes WHERE flag != '' AND pinned IS NOT NULL")}
    hp = store.cfg_load("host_policy") if store.cfg_has("host_policy") else {}
    for k, kind in SEED_KIND.items():
        vals = list(hp.get(k) or []) + (list((hp.get("osquery") or {}).get(k) or []) if k == "package_managed_prefixes" else [])
        if k in have:
            continue
        n = 0
        for v in dict.fromkeys(vals):
            subj = f"port:{int(v)}/tcp" if kind == "port" else f"{kind}:{v}"
            add_host_note({"subject": subj}, f"{FLAG_TEXT[k]}: {v}", "config", author=author, via="Settings", flag=k)
            n += 1
        out[k] = n
    site = store.cfg_load("site") if store.cfg_has("site") else {}
    for k, flag in (("honeypot_ips", "honeypot"), ("crown_jewels", "crown_jewel"), ("game_ports", "game")):
        if flag in have or not site.get(k):
            continue
        items = site[k].items() if isinstance(site[k], dict) else ((x, "") for x in site[k])
        for key, why in items:
            subj = f"port:{key}/tcp" if flag == "game" else "ip:" + str(key)
            add_host_note({"subject": subj}, f"{FLAG_TEXT[flag]}{': ' + str(why) if why else ''}", "role", author=author, via="Settings", flag=flag)
        out[k] = len(site[k])
    if hp:
        hp = {k: v for k, v in hp.items() if k not in SEED_KIND and k[5:] not in SEED_KIND}
        if isinstance(hp.get("osquery"), dict):
            hp["osquery"] = {k: v for k, v in hp["osquery"].items() if k != "package_managed_prefixes"}
        store.cfg_save("host_policy", hp)
    if site:
        store.cfg_save("site", {k: v for k, v in site.items() if k not in ("honeypot_ips", "crown_jewels", "game_ports") and k[5:] not in ("honeypot_ips", "crown_jewels", "game_ports")})
    return out


def note_flag(note_id):
    r = _note_cols(note_id, "flag")
    return r[0] if r else ""


def note_domain_wide(note_id):
    """A dom: note that clears its domain (beacon / DNS) for every device."""
    r = _note_cols(note_id, "subject, benign_beacon, benign_dns")
    return bool(r and str(r[0]).startswith("dom:") and (r[1] or r[2]))


def pin_host_note(note_id, by, pin=True):
    """A person pins (accepts) or unpins a host note. Accepting an AI proposal also approves the note, so the AI and the
    consolidation leave it alone. -> rows changed."""
    now = time.time()
    with _db() as c:
        if pin:
            return c.execute("UPDATE host_notes SET pinned=?, pinned_by=?, suggest='', last_used=?, "
                             "status=CASE WHEN status='' THEN 'approved' ELSE status END, reviewed_by=COALESCE(reviewed_by, ?), "
                             "reviewed_at=COALESCE(reviewed_at, ?) WHERE id=?", (now, str(by)[:60], now, str(by)[:60], now, int(note_id))).rowcount
        return c.execute("UPDATE host_notes SET pinned=NULL, pinned_by=NULL, last_used=? WHERE id=?", (now, int(note_id))).rowcount  # unpinned: the expiry clock starts again


def dismiss_suggestion(note_id, by):
    """A person turns down the AI's proposal to pin a note: the note is marked rejected (kept, never sent to the AI again,
    never proposed again). -> rows changed."""
    with _db() as c:
        return c.execute("UPDATE host_notes SET suggest='', status='rejected', reviewed_by=?, reviewed_at=? WHERE id=? AND pinned IS NULL",
                         (str(by)[:60], time.time(), int(note_id))).rowcount


def pin_event_note(note_id, by, pin=True):
    """Pin / unpin a person's event note. Pinning clears the verdict's expiry (kept for good) and approves a pending note."""
    with _db() as c:
        if pin:
            return c.execute("UPDATE event_notes SET pinned=?, pinned_by=?, expires_at=NULL, status=CASE WHEN status='pending' THEN 'approved' ELSE status END, "
                             "reviewed_by=CASE WHEN status='pending' THEN ? ELSE reviewed_by END WHERE id=? AND status != 'rejected'",
                             (time.time(), str(by)[:60], str(by)[:60], int(note_id))).rowcount
        return c.execute("UPDATE event_notes SET pinned=NULL, pinned_by=NULL WHERE id=?", (int(note_id),)).rowcount


def suggest_pin(note_id, reason, model="", via="AI"):
    """The AI proposes pinning one of its own notes. Refused for a person's note, a reviewed or already pinned note, or when
    SUGGEST_MAX_OPEN proposals are waiting. -> True when proposed."""
    reason = str(reason or "").strip()[:300]
    if not reason:
        raise ValueError("give the reason the note should be kept for good")
    with _db() as c:
        r = c.execute("SELECT author, status, pinned FROM host_notes WHERE id=?", (int(note_id),)).fetchone()
        if not r:
            raise ValueError(f"note {note_id} not found")
        if is_person_note(r[0]) or r[1] or r[2]:
            return False
        if c.execute("SELECT count(*) FROM host_notes WHERE suggest != '' AND pinned IS NULL").fetchone()[0] >= SUGGEST_MAX_OPEN:
            return False
        return bool(c.execute("UPDATE host_notes SET suggest=?, last_used=? WHERE id=?", (reason, time.time(), int(note_id))).rowcount)


def benign_rules(reg=None, kind="sig"):
    """Pinned notes that mark something benign -> [{id, sig, subject, label, ips (None = every device), reason}].
    kind: sig (IDS signature), beacon or dns (sig holds the domain then)."""
    import benignsig
    return [r.as_dict() for r in benignsig.rules(reg=_registry() if reg is None else reg, kind=kind)]


def pinned_view():
    """Security > Pinned notes: every pinned host / domain / artifact / signature note and pinned event note, plus the AI's
    open proposals. All statuses: for people's screens, never for an AI prompt."""
    with _db() as c:
        hn = [dict(zip(_COLS, r)) for r in c.execute(_HN_SEL + "WHERE pinned IS NOT NULL OR suggest != '' ORDER BY COALESCE(pinned, ts) DESC")]
        en = [dict(zip(_ECOLS, r)) for r in c.execute(_ENOTE_SEL + "WHERE pinned IS NOT NULL ORDER BY ts DESC")]
    for n in hn:
        n["kind"] = "rule" if n.get("flag") in RULE_FLAGS else note_kind(n["subject"])
        n["flag_text"] = FLAG_TEXT.get(n.get("flag") or "", "")
    pinned = [n for n in hn if n["pinned"]]
    sugg = [n for n in hn if not n["pinned"] and n["suggest"] and n.get("status") != "rejected"]
    ev = []
    for r in en:
        n = _enote(r)
        n["kind"] = "event"
        ev.append(n)
    return {"pinned": pinned, "suggested": sugg, "events": ev}


IOC_SOURCES_KEPT = 4  # reports listed on one indicator note (newest first)


def add_ioc_notes(iocs, model="", via="event reviewer"):
    """Researched artifacts -> artifact notes saying they are bad, with the threat report(s) that name them.
    iocs: [{kind: dns|url|ip|hash, value, src_url, src_title?, hunt?}] from corr_llm._ioc_pivot / research. One AI note per
    indicator on art:<kind>:<value> (a URL is filed on its host domain, the URL kept in the text), tagged [ioc:<kind>:<value>]:
    a later report naming it adds its link to the same note instead of a new one. Notes a person approved or rejected are
    left alone (add_host_note refuses). -> number of notes written."""
    n = 0
    try:
        cleared = scoped_verdicts()
    except Exception:  # noqa: BLE001
        cleared = []
    for a in iocs or []:
        kind, val, src = str(a.get("kind") or ""), str(a.get("value") or "").strip(), str(a.get("src_url") or "").strip()
        url = ""
        if kind == "url":
            m = re.match(r"(?:https?|ftp)://([^/:?#]+)", val, re.I)
            kind, url, val = "dns", val, (m.group(1) if m else "")
        val = val.lower() if kind in ("dns", "ip", "hash") else val
        if kind not in ("dns", "ip", "hash") or not valid_art(kind, val) or not re.match(r"https?://", src):
            continue
        if kind == "dns" and dns_cleared(val, cleared):  # a person said this domain is fine: no "malicious" note for it
            continue
        tag, subj = f"[ioc:{kind}:{val}]", f"art:{kind}:{val}"
        try:
            old = [x for x in host_notes([subj]) if str(x.get("text") or "").startswith(tag)]
            prev = old[0]["text"] if old else ""
            srcs = [src] + [u for u in re.findall(r"https?://\S+", prev.split("Reported in:", 1)[1] if "Reported in:" in prev else "") if u.rstrip(".,;)") != src]
            srcs = [u.rstrip(".,;)") for u in srcs][:IOC_SOURCES_KEPT]
            m_ = re.search(r"URLs? in the reports?: (.*?)\. ", prev)
            urls = sorted(set(m_.group(1).split(", ") if m_ else []) | set(re.findall(r"URL seen in reports: (\S+)", prev)) | ({url} if url else set()))
            h = a.get("hunt") or {}
            seen = ("SEEN on this network: " + f"{h.get('hits')}x in {h.get('days') or 30} days, last {h.get('last') or '?'}, devices "
                    + ", ".join(str(x.get('ip')) for x in h.get("hosts") or []) + ".") if h.get("hits") else \
                   (f"Not seen on this network in the {h.get('days') or 30} days before {str(h.get('checked') or '')[:10] or 'the check'}." if h and not h.get("error") else "")
            title = str(a.get("src_title") or "").strip()[:120]
            text = (f"{tag} MALICIOUS: attacker infrastructure named in a threat report"
                    + (f" (\"{title}\")" if title and len(srcs) == 1 else "") + ". Treat any contact with it as an indicator of compromise. "
                    + ((f"URL{'s' if len(urls) > 1 else ''} in the report{'s' if len(srcs) > 1 else ''}: " + ", ".join(urls) + ". ") if urls else "")
                    + (seen + " " if seen else "")
                    + "Reported in: " + " ".join(srcs) + f" (found by Syn research, {via}{', ' + model if model else ''}; source-based, not verified here).")
            add_host_note({"subject": subj}, text, "risk", author="ai", model=model, via=via, note_id=old[0]["id"] if old else None)
            n += 1
        except ValueError as ex:  # limit reached or a person reviewed the note: keep going with the others
            print(f"kb: indicator note not written for {kind} {val}: {ex}", file=sys.stderr)
    return n


def is_person_note(author):
    """A host note written (or edited) by a person: authoritative; the AI may not change or delete it."""
    return str(author or "").startswith("user:")


def review_host_note(note_id, decision, by):
    """Admin / defender: 'approve' (authoritative for the event reviewer and event research), 'reject' (kept, never sent to the AI) or 'clear'."""
    st = {"approve": "approved", "reject": "rejected", "clear": ""}.get(decision)
    if st is None:
        raise ValueError("decision must be approve, reject or clear")
    with _db() as c:
        return c.execute("UPDATE host_notes SET status=?, reviewed_by=?, reviewed_at=?, last_used=? WHERE id=?",
                         (st, str(by)[:60] if st else None, time.time() if st else None, time.time(), int(note_id))).rowcount


_RTAG = re.compile(r"\[reviewer:(?:file|process|user|ip|dns|cert):[^\]]{1,200}\]")


def tagged_slot(notes, tag, decision=""):
    """Where the event reviewer puts its note for one artifact tag -> (action, note_id).
    'update' its own single-artifact note; 'skip' when a consolidated note (several tags, see notes_consolidate.py) already
    covers the tag - overwriting it would wipe the other artifacts - unless the new judgement is suspicious; else 'add'."""
    own = [x for x in notes if x["text"].startswith(tag) and len(_RTAG.findall(x["text"])) == 1]
    if own:
        return "update", own[0]["id"]
    if decision != "suspicious" and any(tag in x["text"] for x in notes):
        return "skip", None
    return "add", None


def delete_host_note(note_id):
    with _db() as c:
        c.execute("DELETE FROM note_artifacts WHERE note_id=?", (int(note_id),))
        return c.execute("DELETE FROM host_notes WHERE id=?", (int(note_id),)).rowcount


def is_external(ip):
    """A public address: not private / loopback / link-local / CGNAT and not in the site's internal prefixes."""
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if a.version != 4 or a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a in ipaddress.ip_network("100.64.0.0/10"):
        return False
    try:
        import site_cfg
        return not site_cfg.is_internal(str(ip))
    except Exception:  # noqa: BLE001 - without the site config the standard private ranges are enough
        return True


def external_ips(ev):
    """External IPs an event involves (its destinations, artifacts and non-internal hosts), max 8."""
    out = []
    for ip in [*(ev.get("dst_ips") or []), *(ev.get("ips") or []), *(a[1] for a in ev.get("arts") or [] if a and a[0] == "ip")]:
        ip = str(ip).strip()
        if ip not in out and is_external(ip):
            out.append(ip)
    return out[:8]


def _grp_expires(ns):
    """When a grouped entry (IP / domain / certificate) disappears: its last note's expiry (None = expiry off). Each use of
    any of its notes restarts that note's clock, so the entry lives as long as its most recently used note."""
    ex = [float(x["expires"]) for x in ns if x.get("expires")]
    return max(ex) if ex and len(ex) == len(ns) else None


def internet_notes(q=""):
    """Notes about external IPs (subject ip:<public ip> or art:ip:<public ip>) and CIDR ranges (net:<cidr>), grouped per
    IP / range: [{ip, notes: [...], n, updated, range}]. An IP / range whose notes all timed out is not listed (it is deleted)."""
    purge_due()
    by = {}
    for n in host_notes(q=q):
        s = str(n["subject"])
        ip = s[3:] if s.startswith("ip:") else s[7:] if s.startswith("art:ip:") else s[4:] if s.startswith("net:") else None
        if ip and ("/" in ip or is_external(ip)):
            by.setdefault(ip, []).append(n)
    out = [{"ip": ip, "n": len(ns), "updated": max(float(x.get("updated") or 0) for x in ns), "notes": ns, "range": "/" in ip,
            "expires": _grp_expires(ns)} for ip, ns in by.items()]
    return sorted(out, key=lambda r: -r["updated"])


# ---------------------------------------------------------------- DNS notes (Network > Internet notes): by domain or subdomain
def dns_suffixes(name):
    """a.b.example.com -> [a.b.example.com, b.example.com, example.com] (most specific first; the bare TLD is never a subject)."""
    p = str(name or "").lower().strip().strip(".").split(".")
    return [".".join(p[i:]) for i in range(len(p) - 1)] if len(p) >= 2 else []


def dns_names(ev):
    """DNS names an event involves: its dns artifacts + domain names in its label."""
    out = []
    for a in (ev.get("arts") or []):
        if a and a[0] == "dns" and a[1]:
            out.append(str(a[1]).lower().strip("."))
    out += [k[4:] for k in artifact_keys(text=str(ev.get("label") or ""), kinds={"dns"})]
    seen, res = set(), []
    for d in out:
        if d not in seen and _DOM.match(d):
            seen.add(d)
            res.append(d)
    return res


def dns_notes_for(names, limit=6, ai=True):
    """Notes that apply to these DNS names: a note on a domain covers all its subdomains, a note on a subdomain only that name and below.
    -> [(name, subject domain, note, exact)] most specific first."""
    subs, owner = [], {}
    for n in names or []:
        for i, d in enumerate(dns_suffixes(n)):
            for pre in ("dom:", "art:dns:"):
                owner.setdefault(pre + d, []).append((n, d, i == 0))
                subs.append(pre + d)
    notes = host_notes(sorted(set(subs)), ai=ai) if subs else []
    out, seen = [], set()
    for nt in notes:
        for name, d, exact in owner.get(nt["subject"], []):
            if (name, nt["id"]) not in seen:
                seen.add((name, nt["id"]))
                out.append((name, d, nt, exact))
    out.sort(key=lambda t: (not t[3], -len(t[1]), -float(t[2].get("updated") or 0)))
    return out[:limit]


def dns_notes(q=""):
    """Every domain with notes (subject dom:<d> or art:dns:<d>), grouped per domain: [{domain, parent, notes, n, updated}]."""
    purge_due()
    by = {}
    for n in host_notes(q=q):
        s = str(n["subject"])
        d = s[4:] if s.startswith("dom:") else s[8:] if s.startswith("art:dns:") else None
        if d:
            by.setdefault(d, []).append(n)
    out = [{"domain": d, "n": len(ns), "updated": max(float(x.get("updated") or 0) for x in ns), "notes": ns,
            "parent": (dns_suffixes(d)[1] if len(dns_suffixes(d)) > 1 else ""), "expires": _grp_expires(ns)} for d, ns in by.items()]
    return sorted(out, key=lambda r: -r["updated"])


def cert_notes(q=""):
    """Every TLS certificate with notes (subject art:cert:<sha256>), grouped per certificate: [{sha256, notes, n, updated}]."""
    purge_due()
    by = {}
    for n in host_notes(q=q):
        s = str(n["subject"])
        if s.startswith("art:cert:"):
            by.setdefault(s[9:], []).append(n)
    out = [{"sha256": k, "n": len(ns), "updated": max(float(x.get("updated") or 0) for x in ns), "notes": ns, "expires": _grp_expires(ns)}
           for k, ns in by.items()]
    return sorted(out, key=lambda r: -r["updated"])


def port_notes(q=""):
    """Every port with notes (subject port:<n>/<proto>), grouped per port: [{port, notes, n, updated, flags, expires}]."""
    purge_due()
    by = {}
    for n in host_notes(q=q):
        s = str(n["subject"])
        if s.startswith("port:"):
            by.setdefault(s[5:], []).append(n)
    out = [{"port": k, "n": len(ns), "updated": max(float(x.get("updated") or 0) for x in ns), "notes": ns,
            "flags": sorted({x.get("flag") for x in ns if x.get("flag")}), "expires": _grp_expires(ns)} for k, ns in by.items()]
    return sorted(out, key=lambda r: -r["updated"])


def cert_names(ev):
    """TLS certificate fingerprints an event carries (its cert artifacts)."""
    return [str(a[1]).lower() for a in (ev.get("arts") or []) if a and a[0] == "cert" and valid_art("cert", a[1])]


def put(doc):
    """AI write path: {"model", "via", "host_notes": [{ip|mac|host|subject, category, text, id?}], "host_notes_delete": [ids]}."""
    model = str(doc.get("model") or "unknown")[:80]
    via = str(doc.get("via") or "Syn research")[:80]
    reg, added, updated, bad = _registry(), 0, 0, []
    for n in doc.get("host_notes") or []:
        try:
            add_host_note(n, n.get("text"), n.get("category"), author="ai", model=model, via=via, note_id=n.get("id"), reg=reg,
                          benign_sig=n.get("benign_sig"), suggest=n.get("pin"),
                          benign_beacon=n.get("benign_beacon"), benign_dns=n.get("benign_dns"))  # pin: the AI's reason to keep it for good (a person accepts it)
            updated += 1 if n.get("id") else 0
            added += 0 if n.get("id") else 1
        except (ValueError, TypeError) as e:
            bad.append(f"{json.dumps({k: n.get(k) for k in ('ip', 'mac', 'host', 'subject', 'id') if n.get(k)})}: {e}")
    deleted = 0
    for i in doc.get("host_notes_delete") or []:
        try:
            with _db() as c:
                st = c.execute("SELECT status, author FROM host_notes WHERE id=?", (int(i),)).fetchone()
            if st and st[0] in ("approved", "rejected"):  # reviewed by a person: the AI may not delete it
                bad.append(f"delete {i!r}: reviewed by a person")
                continue
            if st and is_person_note(st[1]):  # written or edited by a person: the AI may not delete it
                bad.append(f"delete {i!r}: written or edited by a person")
                continue
            deleted += delete_host_note(i)
        except (ValueError, TypeError):
            bad.append(f"delete {i!r}: bad id")
    return {"host_notes_added": added, "host_notes_updated": updated, "host_notes_deleted": deleted, "host_notes_rejected": bad[:50]}


# ---------------------------------------------------------------- event notes (people)
_ECOLS = ("id", "skey", "eid", "label", "author", "text", "ts", "status", "role", "reviewed_by", "reviewed_at", "verdict", "scope",
          "edited_by", "edited_at", "expires_at", "ti_seen", "pinned", "pinned_by")
# fixed statements (column list is the constant above; values are always bound parameters)
_ENOTE_SEL = ("SELECT id, skey, eid, label, author, text, ts, status, role, reviewed_by, reviewed_at, verdict, scope, edited_by, edited_at, "
              "expires_at, ti_seen, pinned, pinned_by "
              "FROM event_notes ")
SCOPE_VERDICTS = ("expected", "benign")  # verdicts a person may extend to other events by choosing the artifacts they apply to
SCOPE_MAX = 20
_SCOPE_KINDS = {"ip": "ip", "dns": "dns", "cert": "cert", "proc": "process", "user": "user", "port": None, "dev": None, "find": None, "sig": None}
_SIG = re.compile(r"'((?:ET|ETPRO|GPL|SURICATA) [^']{3,200})'")
_PORT = re.compile(r"\b(?:port |to port )?(\d{1,5})/(?:tcp|udp)\b", re.I)
_FIND = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,59}$", re.I)
_HOSTLABEL = re.compile(r"^(?![0-9]+$)[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$", re.I)  # a bare host name (Mac, minecraft)


def _dev_ok(d):
    """A device id a verdict may be scoped to: a MAC, a FQDN (Mac.localdomain) or a bare host name (Mac)."""
    return bool(_MAC.match(d) or valid_art("dns", d) or _HOSTLABEL.match(d))


def _event_host(eid, ev):
    """(kind, host) the event is about, as the card shows it: hf|kind|host, iss|agent|host, or an alert whose
    item key is host|kind|host. ("", "") when the event names no host."""
    p = str(eid or "").split("|")
    if p[0] in ("hf", "iss") and len(p) > 2:
        return p[1], p[2]
    k = str(((ev or {}).get("item") or {}).get("key") or (ev or {}).get("key") or "").split("|")
    if p[0] == "alert" and k[0] == "host" and len(k) > 2:
        return k[1], k[2]
    return "", ""


def scope_keys(eid, ev):
    """Everything a person may scope a verdict to for one event: its artifact keys (IPs, DNS names, processes / files,
    accounts, ports) plus what its id and label name: dev:<MAC or host> (the device), find:<check or gateway type> (the
    kind of finding), sig:<IDS signature> and ports written as 443/tcp."""
    out = set(event_artifact_keys(ev or {}))
    p, lab = str(eid or "").split("|"), str((ev or {}).get("label") or "")
    if p[0] in ("f", "hf") and len(p) > 1 and _FIND.match(p[1]):
        out.add("find:" + p[1].lower())
    if p[0] == "f" and len(p) > 2 and p[2] not in ("", "-"):
        d = p[2].lower()
        if _dev_ok(d):
            out.add("dev:" + d)
    hk, h = _event_host(eid, ev)  # the host the event is about is always offered
    if h.strip().lower() not in ("", "-") and _dev_ok(h.strip().lower()):
        out.add("dev:" + h.strip().lower())
        if p[0] == "alert" and _FIND.match(hk):
            out.add("find:" + hk.lower())
    if p[0] == "gw" and len(p) > 2 and _FIND.match(p[2]):
        out.add("find:" + p[2].lower())
    if p[0] == "ids" and len(p) > 1 and p[1].strip():
        out.add("sig:" + p[1].strip()[:200])
    for m in _SIG.finditer(lab):
        out.add("sig:" + m.group(1).strip())
    for m in _PORT.finditer(lab):
        if 0 < int(m.group(1)) < 65536:
            out.add("port:" + m.group(1))
    out.discard("")
    return out
VERDICTS = ("expected", "benign", "suspicious")  # the 📝 popover's buttons: a person's call on the event, authoritative for the AI and auto-close
VERDICT_TAG = "ANALYST VERDICT: "  # prefix of the note text, so every AI prompt that reads notes sees the verdict
STATUSES = ("pending", "approved", "rejected")
MAX_PENDING_PER_USER = 50


def _ekey(eid, ak):
    """Stable key for people's event notes: enrich.skey, except that IP addresses in finding ids are kept, so a note
    on one device's finding does not show up on the same kind of finding for another device."""
    import enrich
    s = str(eid)
    if s.split("|")[0] != "f":
        return enrich.skey(s, ak)
    ips = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", s)
    k = enrich._NUM.sub("#", re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "\x00", s))
    for ip in ips:
        k = k.replace("\x00", ip, 1)
    return k


def _skeys(eids):
    import enrich
    ak = enrich._alert_keys()
    keys = {}
    for e in eids:
        keys.setdefault(_ekey(e, ak), []).append(e)
    return keys


def event_notes(eids, ai=False, author=None):
    """{eid: [note, ...]} for the given event ids (notes carry over via the stable event key).
    ai=True: approved notes only - REQUIRED for anything that goes into an AI prompt. author: only that person's notes."""
    keys = _skeys(list(eids))
    out = {}
    if not keys:
        return out
    ks = list(keys)
    extra, xargs = "", []
    if ai:  # approved, and a verdict that has run out no longer counts (the note's words still show on screens)
        extra, xargs = extra + " AND status='approved' AND (expires_at IS NULL OR expires_at > ?)", [time.time()]
    if author is not None:
        extra, xargs = extra + " AND author=?", xargs + [str(author)]
    with _db() as c:
        for i in range(0, len(ks), 500):
            ch = ks[i:i + 500]
            for r in c.execute(f"SELECT {','.join(_ECOLS)} FROM event_notes WHERE skey IN ({','.join('?' * len(ch))}){extra} ORDER BY ts", ch + xargs):
                n = _enote(r)
                for eid in keys[n["skey"]]:
                    out.setdefault(eid, []).append({**n, "same_event": n["eid"] == eid})
    return out


def all_event_notes(limit=500, ai=False):
    with _db() as c:
        w = "WHERE status='approved' AND (expires_at IS NULL OR expires_at > ?) " if ai else ""  # an expired verdict no longer counts
        rows = [dict(zip(_ECOLS, r)) for r in c.execute(f"SELECT {','.join(_ECOLS)} FROM event_notes {w}ORDER BY ts DESC LIMIT ?",
                                                        ((time.time(), limit) if ai else (limit,)))]
        if not ai:  # pending notes must never fall off the human review list
            seen = {n["id"] for n in rows}
            rows += [dict(zip(_ECOLS, r)) for r in c.execute(f"SELECT {','.join(_ECOLS)} FROM event_notes WHERE status='pending' ORDER BY ts DESC")
                     if r[0] not in seen]
        return [_enote(n) for n in rows]


def _enote(r):
    """One event_notes row as a dict: scope = the artifact keys a person chose (list); artifacts = the scope when set, else
    the artifacts read from the text."""
    n = dict(zip(_ECOLS, r)) if not isinstance(r, dict) else dict(r)
    try:
        n["scope"] = [str(x) for x in json.loads(n.get("scope") or "[]")][:SCOPE_MAX]
    except (TypeError, ValueError):
        n["scope"] = []
    n["artifacts"] = n["scope"] or sorted(artifact_keys(n["text"]))
    try:
        t = json.loads(n.get("ti_seen") or "null")
        n["ti_seen"] = t if isinstance(t, dict) else None
    except (TypeError, ValueError):
        n["ti_seen"] = None
    n["expired"] = bool(n.get("expires_at") and n["expires_at"] <= time.time())
    return n


def clean_scope(keys):
    """Artifact keys a person chose for a verdict ("kind:value", kind ip / dns / proc / user / port), deduplicated and
    validated like every other note artifact; anything else is dropped."""
    out = []
    for k in keys or []:
        k = str(k or "").strip()
        kind, _, v = k.partition(":")
        kind, v = kind.lower(), v.strip()
        if kind not in _SCOPE_KINDS or not v:
            continue
        if kind == "port":
            if not v.isdigit() or not 0 < int(v) < 65536:
                continue
        elif kind == "dev":
            v = v.lower()
            if not _dev_ok(v):
                continue
        elif kind == "find":
            v = v.lower()
            if not _FIND.match(v):
                continue
        elif kind == "sig":
            v = v[:200]
            if not v.isprintable():
                continue
        elif kind == "dns" and v.startswith("*."):  # a domain and all of its subdomains
            v = v[2:].lower().strip(".")
            if not valid_art("dns", v) or not wild_ok(v):
                continue
            v = "*." + v
        elif kind == "proc":
            v = _proc_key(v)[5:]  # same base-name form as event_artifact_keys
            if not valid_art("process", v):
                continue
        elif not valid_art(_SCOPE_KINDS[kind], v):
            continue
        if kind in ("dns", "user", "cert") and not v.startswith("*."):
            v = v.lower().strip(".")
        k = f"{kind}:{v}"
        if k not in out:
            out.append(k)
    return out[:SCOPE_MAX]


def scoped_verdicts():
    """Approved, unexpired expected / benign verdict notes that carry a scope (the artifacts a person said they apply to),
    newest first."""
    with _db() as c:
        rows = c.execute(f"SELECT {','.join(_ECOLS)} FROM event_notes WHERE status='approved' AND verdict IN ('expected','benign') "
                         "AND scope NOT IN ('', '[]') AND (expires_at IS NULL OR expires_at > ?) ORDER BY ts DESC LIMIT 2000",
                         (time.time(),)).fetchall()
    return [n for n in (_enote(r) for r in rows) if n["scope"] and not host_only(n["scope"])]  # a host-only scope (saved before the guard) covers nothing beyond its own event


# second-level labels under which every registrable domain sits one label deeper (example.co.uk, example.com.au)
_SLD = ("co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go")


def wild_ok(base):
    """A domain a person may extend a verdict to with all of its subdomains: at least a registrable domain (optimizely.com,
    example.co.uk), never a bare suffix such as com or co.uk."""
    p = str(base or "").lower().strip(".").split(".")
    if len(p) < 2:
        return False
    return not (len(p) == 2 and len(p[-1]) == 2 and p[0] in _SLD)


def dns_wild_keys(names):
    """For DNS names an event shows: the dns:*.<parent> scope keys a person may pick (the name itself with its subdomains and
    each parent down to the registrable domain)."""
    out = []
    for nm in names:
        p = str(nm or "").lower().strip(".").split(".")
        for i in range(len(p) - 1):
            b = ".".join(p[i:])
            if wild_ok(b) and valid_art("dns", b) and f"dns:*.{b}" not in out:
                out.append(f"dns:*.{b}")
    return out


def key_in(k, ev):
    """Does an event with artifact keys ev show scope key k? dns:*.<d> = <d> itself or any name under it."""
    if k in ev:
        return True
    if k.startswith("dns:*."):
        d = k[6:]
        return any(x.startswith("dns:") and not x.startswith("dns:*.") and (x[4:] == d or x[4:].endswith("." + d)) for x in ev)
    return False


def scope_matches(ev_keys, notes):
    """The scoped verdict notes whose EVERY chosen artifact the event shows (a person's call on those artifacts)."""
    ev = set(ev_keys or ())
    return [n for n in notes if n["scope"] and all(key_in(k, ev) for k in n["scope"])]


def dns_cleared(name, notes=None):
    """A person's approved, unexpired expected / benign verdict that clears a DNS name everywhere: its scope is DNS only
    (no device, finding or other artifact limits it) and names the domain or a *. parent of it. -> note or None."""
    name = str(name or "").lower().strip(".")
    if not name:
        return None
    for n in scoped_verdicts() if notes is None else notes:
        sc = n.get("scope") or []
        if sc and all(k.startswith("dns:") for k in sc) and covers_dns(sc, name):
            return n
    return None


# AI notes that call a domain bad: indicator notes from threat reports and the event reviewer's per-domain judgements
_DNS_BAD_TAG = re.compile(r"^\[(?:ioc|reviewer):dns:([^\]]{1,253})\]")


def dispute_dns_notes(scope, by):
    """A person cleared the DNS names in `scope` (expected / benign; dns:<name> or dns:*.<domain>): the AI's notes that call
    one of them bad (a [ioc:dns:..] note, or a suspicious [reviewer:dns:..] note) are marked rejected - kept, never sent to
    the AI again, and never rewritten by it (add_host_note refuses reviewed notes). -> ids marked."""
    dns = [k for k in scope or () if k.startswith("dns:")]
    if not dns:
        return []
    out = []
    with _db() as c:
        rows = c.execute("SELECT id, text, COALESCE(status,'') FROM host_notes WHERE author='ai' AND COALESCE(status,'') != 'rejected' "
                         "AND (text LIKE '[ioc:dns:%' OR text LIKE '[reviewer:dns:%')").fetchall()
        for nid, text, _st in rows:
            m = _DNS_BAD_TAG.match(str(text or ""))
            if not m or not covers_dns(dns, m.group(1)):
                continue
            if str(text).startswith("[reviewer:") and "(suspicious" not in text and "malicious" not in text.lower():
                continue  # the reviewer's own expected / benign judgement agrees with the person
            c.execute("UPDATE host_notes SET status='rejected', reviewed_by=?, reviewed_at=?, last_used=? WHERE id=?",
                      (f"verdict:{str(by)[:50]}", time.time(), time.time(), nid))
            out.append(nid)
    return out


def covers_dns(scope, name):
    """Does a verdict scope name the DNS name (exactly, or with a *. parent above it)?"""
    return key_in_any(scope, "dns:" + str(name or "").lower().strip("."))


def key_in_any(scope, key):
    return any(key_in(k, {key}) for k in scope or ())


def verdict_text(verdict, author, text="", scope=None):
    """Note text for a person's verdict: the AI reads it as the analyst's final, authoritative call on the event (and, with a
    scope, on any event that shows all of those artifacts; dns:*.<d> = <d> and all of its subdomains)."""
    who = str(author or "").replace("user:", "")
    sc = f"; applies to any event with {', '.join(scope)}" if scope else ""
    return (f"{VERDICT_TAG}{verdict.upper()} (set by {who}; authoritative - the network owner/defender has decided this event is "
            f"{verdict}{sc}; do not contradict it)" + (f". {text}" if text else ""))[:MAX_TEXT]


EXPIRY_DAYS = (0, 7, 30, 90, 365)  # choices for how long an expected / benign verdict counts (0 = until removed)


def _verdict_expiry(days, now=None):
    """expires_at for a verdict that should count `days` days (None = until removed); only the offered choices are accepted."""
    try:
        d = int(days or 0)
    except (TypeError, ValueError):
        raise ValueError("expiry must be a number of days")
    if d not in EXPIRY_DAYS:
        raise ValueError(f"expiry must be one of {', '.join(map(str, EXPIRY_DAYS))} days")
    return (now or time.time()) + d * 86400 if d else None


def _ti_json(ti):
    """The threat intel an event showed when the verdict was given -> stored JSON {feeds, score} ('' when none)."""
    if not isinstance(ti, dict) or not ti.get("feeds"):
        return ""
    sc = ti.get("score")
    return json.dumps({"feeds": sorted({str(f)[:60] for f in ti["feeds"]})[:20], "score": float(sc) if isinstance(sc, (int, float)) else None})


def _internal_ip(v):
    import ipaddress
    try:
        a = ipaddress.ip_network(str(v).strip(), strict=False)
    except ValueError:
        return False
    return not is_external(str(a.network_address))


def host_only(scope):
    """A scope that names nothing but a device / internal host (dev:<x>, ip:<private or site-internal address or range>):
    every event on that host would match it, so one verdict would whitelist the whole machine. Never allowed for an
    expected / benign verdict - it must also name what is benign (a finding kind, signature, external IP, domain,
    process, account or port)."""
    sc = list(scope or ())
    return bool(sc) and all(k.startswith("dev:") or (k.startswith("ip:") and _internal_ip(k[3:])) for k in sc)


HOST_ONLY_MSG = ("A verdict scoped only to a device or an internal IP would cover every event on that host. Also tick what is "
                 "benign about it (the kind of finding, signature, external IP, domain, process, account or port), or untick "
                 "everything so the verdict covers just this event and its repeats.")


def add_event_note(eid, text, author, label="", role="admin", verdict="", scope=None, expires_days=0, ti_seen=None):
    """Notes by a User-role account start 'pending' (hidden from the AI until approved); others are approved at once.
    verdict (expected / benign / suspicious): a person's call on the event - stored in its own column and written into the
    text, so it reaches every AI prompt; once approved, auto-close applies it to this event and its repeats."""
    eid, text = str(eid or "").strip()[:600], str(text or "").strip()[:MAX_TEXT]
    verdict = str(verdict or "").strip().lower()
    if verdict and verdict not in VERDICTS:
        raise ValueError("verdict must be expected, benign or suspicious")
    scope = clean_scope(scope) if verdict in SCOPE_VERDICTS else []
    if host_only(scope):
        raise ValueError(HOST_ONLY_MSG)
    if verdict:
        text = verdict_text(verdict, author, text, scope)
    if not eid or not text:
        raise ValueError("event id and text required")
    status = "pending" if role == "user" else "approved"
    exp = _verdict_expiry(expires_days) if verdict in SCOPE_VERDICTS else None
    k = next(iter(_skeys([eid])))
    with _db() as c:
        if status == "pending":
            n = c.execute("SELECT count(*) FROM event_notes WHERE author=? AND status='pending'", (str(author)[:60],)).fetchone()[0]
            if n >= MAX_PENDING_PER_USER:
                raise ValueError(f"you already have {n} notes waiting for approval - wait for a defender to review them")
        now = time.time()
        cur = c.execute("INSERT INTO event_notes (skey, eid, label, author, text, ts, status, role, verdict, scope, expires_at, ti_seen, pinned, pinned_by) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (k, eid, str(label or "")[:200], str(author)[:60], text, now, status, str(role or "")[:20], verdict,
                         json.dumps(scope) if scope else "", exp, _ti_json(ti_seen) if verdict in SCOPE_VERDICTS else "",
                         now if status == "approved" and not exp else None, str(author)[:60] if status == "approved" and not exp else None))  # a person's note is pinned (a User's once approved) unless they gave it an expiry
        return cur.lastrowid


def person_verdicts(eids):
    """{eid: latest APPROVED verdict note} - a person's expected / benign / suspicious call, carried over to repeats of the
    event via the stable event key. Pending (User) and rejected notes never count."""
    out = {}
    for eid, ns in event_notes(eids, ai=True).items():
        v = [n for n in ns if n.get("verdict") in VERDICTS]
        if v:
            out[eid] = max(v, key=lambda n: n["ts"] or 0)
    return out


def event_note(note_id):
    with _db() as c:
        r = c.execute(f"SELECT {','.join(_ECOLS)} FROM event_notes WHERE id=?", (int(note_id),)).fetchone()
    return dict(zip(_ECOLS, r)) if r else None


def review_event_note(note_id, approve, by):
    """Admin / defender decision on a note: approved notes are given to the AI, rejected ones never are."""
    with _db() as c:
        return c.execute("UPDATE event_notes SET status=?, reviewed_by=?, reviewed_at=?, pinned=CASE WHEN ? AND expires_at IS NULL THEN COALESCE(pinned, ?) ELSE NULL END, "
                         "pinned_by=CASE WHEN ? AND expires_at IS NULL THEN COALESCE(pinned_by, author) ELSE NULL END WHERE id=?",
                         ("approved" if approve else "rejected", str(by)[:60], time.time(), bool(approve), time.time(), bool(approve), int(note_id))).rowcount


def note_body(n):
    """The person's own words of an event note: its text without the ANALYST VERDICT boilerplate verdict_text() puts in front."""
    t = str((n or {}).get("text") or "")
    if t.startswith(VERDICT_TAG):
        i = t.find("do not contradict it)")
        t = t[i + len("do not contradict it)"):].lstrip(".").strip() if i >= 0 else ""
    return t


SIG_TYPES = {"ids": "IDS signature", "finding": "Detection", "host": "Host finding", "ti": "Threat intel", "admin": "Admin access",
             "alert": "Alert", "event": "Event"}


def note_sigs(n):
    """(type, signature) pairs an event note is about, most specific first, without repeats. The signature is the detection
    that raised the event: the IDS signature (ids|<sig>, sig: scope keys, 'ET ...' quoted in the label), the detection kind of
    a finding (f|<kind>|..., find:<kind> scope keys, e.g. newly-registered-domain), a host finding kind (hf|<kind>|...), the
    threat-intel direction (ti|in / ti|out), the admin service (adm|src|dst|<service>), or the alert's title. Every note gets one."""
    out = []
    p = str(n.get("eid") or "").split("|")
    k, rest = p[0], [x.strip() for x in p[1:]]
    if k == "ids" and rest and rest[0]:
        out.append(("ids", "|".join(p[1:]).strip()[:200]))
    elif k == "f" and rest and rest[0]:
        out.append(("finding", rest[0][:80]))
    elif k == "hf" and rest and rest[0]:
        out.append(("host", rest[0][:80]))
    elif k == "ti" and rest and rest[0]:
        out.append(("ti", {"in": "inbound from a listed IP", "out": "outbound to a listed IP"}.get(rest[0], rest[0])[:80]))
    elif k == "adm" and len(rest) >= 3 and rest[-1]:
        out.append(("admin", rest[-1][:80]))
    out += [("ids", x[4:]) for x in n.get("scope") or [] if str(x).startswith("sig:") and x[4:]]
    out += [("finding", x[5:]) for x in n.get("scope") or [] if str(x).startswith("find:") and x[5:]]
    out += [("ids", m.group(1).strip()) for m in _SIG.finditer(str(n.get("label") or ""))]
    if not out:
        t = str(n.get("label") or "").split(":", 1)[0].strip()
        out.append(("alert", t[:80]) if k == "alert" and t else ("event", (k or "other")[:40]))
    return list(dict.fromkeys(out))


def signature_notes(author=None):
    """[{type, sig, notes}] every person's event note grouped by the detection (signature) it applies to (Security > Event
    notes), signatures with the newest note first. All statuses: for defenders' / admins' screens, never for an AI prompt.
    author: only that person's notes."""
    with _db() as c:
        if author is not None:
            rows = c.execute(_ENOTE_SEL + "WHERE author=? ORDER BY ts DESC", (str(author),)).fetchall()
        else:
            rows = c.execute(_ENOTE_SEL + "ORDER BY ts DESC").fetchall()
    out = {}
    for r in rows:
        n = _enote(r)
        n["body"] = note_body(n)
        for g in note_sigs(n):
            out.setdefault(g, []).append(n)
    return [{"type": t, "sig": k, "notes": v} for (t, k), v in out.items()]


def update_event_note(note_id, text, by, role="admin", verdict=None, scope=None, author=None, expires_days=None):
    """Edit an event note (Security > Event notes): the person's words, the verdict and the artifacts it covers.
    verdict None keeps the current one, "" removes it; scope None keeps the current one (expected / benign only);
    expires_days None keeps the expiry, 0 = until removed, else counted from now.
    author: only that person's note (User-role accounts edit only their own). A User's edit goes back to 'pending' for a
    defender's approval; a defender's / admin's edit keeps the note's review status. Returns the updated note, or None."""
    try:
        nid = int(note_id)
    except (TypeError, ValueError):
        raise ValueError("bad note id")
    with _db() as c:
        r = c.execute(_ENOTE_SEL + "WHERE id=?", (nid,)).fetchone()
        if not r:
            return None
        n = _enote(r)
        if author is not None and n["author"] != str(author):
            return None
        v = n["verdict"] if verdict is None else str(verdict or "").strip().lower()
        if v and v not in VERDICTS:
            raise ValueError("verdict must be expected, benign or suspicious")
        sc = clean_scope(n["scope"] if scope is None else scope) if v in SCOPE_VERDICTS else []
        if host_only(sc):
            raise ValueError(HOST_ONLY_MSG)
        body = str(text or "").strip()[:MAX_TEXT]
        who = n["author"] if v == n["verdict"] else by  # a changed verdict is the editor's call
        full = verdict_text(v, who, body, sc) if v else body
        if not full:
            raise ValueError("note text required")
        status, rb, ra = (("pending", None, None) if role == "user" else (n["status"], n["reviewed_by"], n["reviewed_at"]))
        exp = n["expires_at"] if expires_days is None else _verdict_expiry(expires_days)
        exp = exp if v in SCOPE_VERDICTS else None
        c.execute("UPDATE event_notes SET text=?, verdict=?, scope=?, status=?, reviewed_by=?, reviewed_at=?, edited_by=?, edited_at=?, "
                  "expires_at=?, pinned=CASE WHEN ? IS NOT NULL OR ?='pending' THEN NULL WHEN pinned IS NULL AND ?='approved' THEN ? ELSE pinned END, "
                  "pinned_by=CASE WHEN ? IS NOT NULL OR ?='pending' THEN NULL WHEN pinned IS NULL AND ?='approved' THEN ? ELSE pinned_by END WHERE id=?",
                  (full, v, json.dumps(sc) if sc else "", status, rb, ra, str(by)[:60], time.time(), exp,
                   exp, status, status, time.time(), exp, status, status, str(by)[:60], nid))  # an expiry or a pending edit unpins; else it stays / becomes pinned
        return _enote(c.execute(_ENOTE_SEL + "WHERE id=?", (nid,)).fetchone())


def delete_event_note(note_id, author=None):
    """author: only delete if that person wrote it (User-role accounts may only delete their own notes)."""
    with _db() as c:
        if author is not None:
            return c.execute("DELETE FROM event_notes WHERE id=? AND author=?", (int(note_id), str(author))).rowcount
        return c.execute("DELETE FROM event_notes WHERE id=?", (int(note_id),)).rowcount


def apply(res):
    """Attach people's event notes (all statuses - for admins/defenders' screens, never for an AI prompt) to a correlation result."""
    if not res or res.get("error"):
        return res
    try:
        return {**res, "unotes": event_notes((res.get("events") or {}).keys())}
    except Exception as e:  # noqa: BLE001 - notes are optional
        print(f"event notes unavailable: {e}", file=sys.stderr)
        return res


def dump(q=""):
    hn = host_notes(q=q, ai=True)
    en = all_event_notes(ai=True)  # dump feeds the AI research run: approved event notes only
    if q:
        ql = q.lower()
        en = [n for n in en if ql in (n["eid"] + " " + (n["label"] or "") + " " + n["text"]).lower()]
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else ""  # noqa: E731
    return {"host_notes": [{**n, "ts": fmt(n["ts"]), "updated": fmt(n["updated"])} for n in hn],
            "event_notes": [{k: v for k, v in {**n, "ts": fmt(n["ts"]), "reviewed_at": fmt(n["reviewed_at"])}.items() if k not in ("status", "role")} for n in en],
            "how_to_use": "event_notes are written (or approved) by the network owner / defenders: treat them as authoritative analyst guidance "
                          "(e.g. 'expected - my backup job', 'escalate if seen again'). host_notes are what earlier AI runs "
                          "(and the owner, author user:<name>) learned about each device; correct or delete stale ones. A note with status 'approved' was accepted by a network defender or admin: treat it as authoritative and do not edit or delete it (rejected notes are not listed)."}


def main(argv):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    # as server.py does: store.py lives in the Syn root, and must use the writable /state DB, not the read-only copy
    os.environ.setdefault("NETMON_DB", os.path.join(os.path.dirname(DB), "netmon.db"))
    root = os.environ.get("NETMON_DIR", "/netmon")
    if os.path.isdir(root) and root not in sys.path:
        sys.path.append(root)
    if argv[:1] == ["dump"]:
        print(json.dumps(dump(argv[1] if len(argv) > 1 else ""), indent=1))
    elif argv[:1] == ["seed-settings"]:  # setup.sh: endpoint rule lists / honeypots / crown jewels / game ports -> pinned notes
        print(json.dumps(seed_settings()))
    elif argv[:1] == ["put"]:
        doc = json.load(sys.stdin if argv[1:2] in (["-"], []) else open(argv[1]))
        out = put(doc)
        try:  # AI-written host notes coming back from event research (audit log, see audit.py)
            import audit
            audit.llm("research-hostnotes", "event research", str(doc.get("model") or ""), user="Syn (event research)",
                      response=json.dumps(doc, default=str), message=f"event research: host notes from the LLM -> {json.dumps(out, default=str)[:200]}")
            audit.flush(drain=False)
        except Exception as e:  # noqa: BLE001 - never fail the job over the audit log
            print(f"audit: {e}", file=sys.stderr)
        print(json.dumps(out))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
