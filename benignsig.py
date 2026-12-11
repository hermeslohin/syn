"""Known-benign IDS signatures, beacon domains and DNS-tunnel domains, and IP labels - all from pinned notes.

A person marks an IDS signature benign by pinning a note on the device, IP / range or endpoint that generates it
(kb.db host_notes: benign_sig = the signature name or part of it, pinned IS NOT NULL, not rejected). A note on the
signature itself (subject sig:<name>) holds on every device. This replaced the global Settings > Known benign >
signatures table, which muted a signature for the whole network.

The same holds for domains (replaced Known benign > beacon_domains / dns_domains): a pinned note with benign_beacon /
benign_dns = <domain> clears that domain (and its subdomains) for the note's device; a note on the domain itself
(dom:<domain>) clears it for every device. IP labels (replaced Known benign > names): a pinned note on an ip: / mac:
subject flagged label names that address in alerts and maps.

    rules(kind="sig")            -> [Rule]   kind sig | beacon | dns (read-only; [] when kb.db is missing)
    benign(sig, src_ip, rules)   -> the Rule that covers this signature from this source, or None
    all_benign(sig, ips, rules)  -> True when every source IP is covered (a signature with no source never is,
                                    unless a network-wide rule covers it)
    dom_benign(name, src_ip, rules) / dom_all_benign(name, ips, rules)  -> the same for a domain or DNS name
    labels()                     -> {ip: label}
    policy_list(name, default)   -> the values of pinned notes flagged <name> (an endpoint findings rule list, e.g.
                                    memfd_allow -> ["/opt/google/chrome/", ...]); default when none is pinned
    flags(flag)                  -> honeypot / crown_jewel: {ip: reason}; game: {"25565/tcp": name}
                                    (replaced the site settings honeypot_ips, crown_jewels, game_ports)
"""
import ipaddress
import os
import sqlite3
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def kb_path():
    return os.path.join(os.environ.get("STATE_DIR") or os.path.join(HERE, "dashboard", "state"), "kb.db")


class Rule:
    __slots__ = ("id", "sig", "subject", "label", "ips", "nets", "reason")

    def __init__(self, i, sig, subject, label, ips, reason):
        self.id, self.sig, self.subject, self.label, self.reason = i, sig, subject, label, reason
        self.ips, self.nets = None, []
        if ips is not None:
            self.ips = {x for x in ips if "/" not in x}
            for x in ips:
                if "/" in x:
                    try:
                        self.nets.append(ipaddress.ip_network(x, strict=False))
                    except ValueError:
                        pass

    def covers(self, ip):
        if self.ips is None:
            return True
        if not ip:
            return False
        if ip in self.ips:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.nets)

    def as_dict(self):
        return {"id": self.id, "sig": self.sig, "subject": self.subject, "label": self.label,
                "ips": None if self.ips is None else sorted(self.ips | {str(n) for n in self.nets}), "reason": self.reason}


def subject_ips(subject, reg):  # noqa: C901
    """The addresses a note's subject stands for: None = every device (sig:<name>); a set of IPs / CIDRs otherwise.
    A domain / artifact / pod subject covers no source address."""
    k, _, v = str(subject or "").partition(":")
    v = v.strip().lower()
    if k in ("sig", "dom"):
        return None
    if k in ("ip", "net"):
        return {v}
    if k == "mac":
        d = reg.get(v) or next((x for x in reg.values() if str(x.get("mac") or "").lower() == v), {})
        return set(d.get("ips") or [])
    if k == "host":
        return {ip for d in reg.values() if str(d.get("name") or "").lower().split(".")[0] == v for ip in d.get("ips") or []}
    return set()


_CACHE = {}
COL = {"sig": "benign_sig", "beacon": "benign_beacon", "dns": "benign_dns"}  # fixed column names only
_RULES_SQL = {  # one fixed statement per COL column
    "sig": "SELECT id, benign_sig, subject, label, text FROM host_notes WHERE benign_sig != '' AND pinned IS NOT NULL "
           "AND COALESCE(status,'') != 'rejected' ORDER BY id",
    "beacon": "SELECT id, benign_beacon, subject, label, text FROM host_notes WHERE benign_beacon != '' AND pinned IS NOT NULL "
              "AND COALESCE(status,'') != 'rejected' ORDER BY id",
    "dns": "SELECT id, benign_dns, subject, label, text FROM host_notes WHERE benign_dns != '' AND pinned IS NOT NULL "
           "AND COALESCE(status,'') != 'rejected' ORDER BY id"}


def _ro(sql, args=()):
    p = kb_path()
    if not os.path.exists(p):
        return None
    try:
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10)
        try:
            cols = {r[1] for r in c.execute("PRAGMA table_info(host_notes)")}
            if not {"benign_sig", "benign_beacon", "flag", "pinned"} <= cols:
                return None
            return c.execute(sql, args).fetchall()
        finally:
            c.close()
    except sqlite3.Error:
        return None


def rules(reg=None, ttl=60, kind="sig"):
    """Every benign rule of one kind (sig / beacon / dns). Cached for ttl seconds (the registry and notes change slowly)."""
    hit = _CACHE.get(kind)
    if reg is None and hit and time.time() - hit[0] < ttl:
        return hit[1]
    rows = _ro(_RULES_SQL[kind])
    if rows is None:
        return []
    own = reg is None
    if own:
        import store
        reg = store.registry_load()
    out = [Rule(i, v, subj, label, subject_ips(subj, reg), text) for i, v, subj, label, text in rows]
    if own:
        _CACHE[kind] = (time.time(), out)
    return out


LABEL_MAX = 60


def labels(reg=None):
    """{ip: name} from pinned notes flagged label (replaced Known benign > names): the note text names the address."""
    rows = _ro("SELECT subject, text FROM host_notes WHERE flag='label' AND pinned IS NOT NULL AND COALESCE(status,'') != 'rejected' ORDER BY id") or []
    if rows and reg is None:
        import store
        reg = store.registry_load()
    out = {}
    for s, t in rows:
        t = " ".join(str(t or "").split())[:LABEL_MAX]
        for ip in subject_ips(s, reg or {}) or ():
            if "/" not in ip and t:
                out[ip] = t
    return out


def benign(sig, src_ip, rs):
    s = str(sig or "").lower()
    return next((r for r in rs if r.sig.lower() in s and r.covers(src_ip)), None)


def all_benign(sig, ips, rs):
    ips = [i for i in ips or [] if i]
    if not ips:
        return any(r.ips is None and r.sig.lower() in str(sig or "").lower() for r in rs)
    return all(benign(sig, i, rs) for i in ips)


def _dom_match(name, d):
    name = str(name or "").lower().rstrip(".")
    return bool(name) and (name == d or name.endswith("." + d))


def dom_benign(name, src_ip, rs):
    """The rule that clears this domain / DNS name (or a parent domain) from this source, or None."""
    return next((r for r in rs if _dom_match(name, r.sig.lower()) and r.covers(src_ip)), None)


def dom_all_benign(name, ips, rs):
    ips = [i for i in ips or [] if i]
    if not ips:
        return any(r.ips is None and _dom_match(name, r.sig.lower()) for r in rs)
    return all(dom_benign(name, i, rs) for i in ips)


def flags(flag, reg=None):
    """Pinned notes flagged honeypot / crown_jewel (-> {ip: note text}) or game (-> {"<port>/<proto>": note text})."""
    rows = _ro("SELECT subject, text FROM host_notes WHERE flag=? AND pinned IS NOT NULL AND COALESCE(status,'') != 'rejected' ORDER BY id", (flag,)) or []
    if flag == "game":
        return {s[5:]: t for s, t in rows if s.startswith("port:")}
    if reg is None and rows:
        import store
        reg = store.registry_load()
    out = {}
    for s, t in rows:
        for ip in subject_ips(s, reg or {}) or ():
            if "/" not in ip:
                out.setdefault(ip, t)
    return out


def policy_list(name, default=None):
    """Endpoint findings rule list from pinned notes flagged <name> (replaced the host_policy list of the same name):
    exe:/path:/cmd: subjects give their text, port: subjects their number. default (a list) when no note is pinned or
    kb.db cannot be read, so a missing store never switches a detection off."""
    rows = _ro("SELECT subject FROM host_notes WHERE flag=? AND pinned IS NOT NULL AND COALESCE(status,'') != 'rejected' ORDER BY id", (name,))
    if not rows:
        return list(default or [])
    out = []
    for (s,) in rows:
        k, _, v = s.partition(":")
        if k == "port":
            try:
                v = int(v.split("/")[0])
            except ValueError:
                continue
        if v not in out:
            out.append(v)
    return out
