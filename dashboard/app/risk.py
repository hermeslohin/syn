"""Risk ranking for vulnerabilities (fix-list issues) and hosts.

Model (transparent, deterministic, tunable at the top of this file):

  Vulnerability risk (0-100) = severity base x kind factor x exposure of the
      affected host x recurrence, capped at 100.

  Host risk (0-100) = likelihood (0-100) x impact (1-5) / 5
      likelihood = exposure (<=25) + weaknesses (<=30) + threat activity (<=25)
                   + lateral reach (<=10) + visibility gaps (<=10)
      impact     = how bad a compromise of this host would be for the network
                   (security sensor / gateway / AI box / servers highest, IoT lowest)

Every score carries a list of "drivers" so the dashboard can explain it.
"""
import re
import os as _os, sys as _sys
for _p in (_os.environ.get("NETMON_DIR", "/netmon"), _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))):
    if _os.path.isdir(_p) and _p not in _sys.path:
        _sys.path.append(_p)
import site_cfg as SITE  # noqa: E402  network-specific values live in the site settings
import classdefs  # noqa: E402  device class definitions (behaves like)

SEV_BASE = {"high": 45, "medium": 28, "low": 14, "info": 5}
# issue-key prefix -> (factor, why)
KIND_FACTOR = {
    "seg-dmz": (1.5, "DMZ host reaching internal zones (pivot path)"),
    "ti-in": (1.5, "internet-exposed service under active probing"),
    "defend": (1.4, "EDR protections off"),
    "unifi|ips-mode": (1.3, "network-wide: attacks are logged, not blocked"),
    "unifi|admin-src": (1.4, "admin access to the gateway"),
    "sensor": (1.25, "network-wide: monitoring blind spot"),
    "agent": (1.1, "reduced endpoint visibility"),
    "sshpw": (1.1, "password-guessable admin access"),
    "plain": (1.2, "credentials in cleartext"),
    "scan": (1.0, ""), "seg": (1.0, ""), "syslog": (0.7, "stability, not directly exploitable"),
    "sw": (1.0, ""), "tls-legacy": (0.8, ""), "dns-ext": (0.8, "bypasses DNS filtering/logging"),
    "doh": (0.5, "visibility only"), "ja3": (0.5, "likely fingerprint collision"),
    "inv": (0.4, "hygiene"), "authfail": (0.8, ""), "unifi": (0.8, ""),
}
IMPACT_BY_CLASS = {"infra": 5, "server": 5, "k8s": 4, "work": 4, "personal": 3, "camera": 2,
                   "media": 2, "game": 2, "iot": 2}
IMPACT_BY_ROLE = {"protected": 5, "mgmt": 4, "dmz": 3, "user": 3, "iot": 2}
_LEGACY_ROLE = {"dmz": "dmz", "servers": "protected", "k8s": "protected", "ai": "protected"}  # zone names used before zone_roles existed
IMPACT_OVERRIDE = {"UniFi gateway": (5, "gateway/firewall for every network")}  # + crown jewels: pinned notes flagged crown_jewel (compute())
HOST_IP = dict(SITE.get("host_ips") or {})  # endpoint host name -> IP (the site settings (More → Settings))
EPHEMERAL = 32768
ICMP_PORTS = {"0", "3", "4", "8", "11"}


# ---------- cleared segmentation flows ----------
# A person can check off a segmentation finding ("this flow is expected"). It is stored as ack type "seg" with a
# stable flow key "<src MAC or IP>|<dst IP>|<port>" (the same key whether it was cleared from Posture, the Fix list
# or Lateral movement). Cleared flows stop counting toward risk, lateral risk and correlation.
SEG_RE = re.compile(r"\s*(.*?)\s*\((\d+\.\d+\.\d+\.\d+)\)\s*(\d+)/(\w+)")


def seg_key(src, dst, port, devices=None):
    """Flow key; src may be a MAC or an IP (IPs are mapped to the device MAC when known, so DHCP changes follow)."""
    s = str(src or "").lower()
    if devices and s.count(".") == 3:
        s = str((devices.get(s) or {}).get("mac") or s).lower()
    return f"{s}|{dst}|{port}"


def seg_key_issue(key):
    p = key.split("|")
    return f"{p[1].lower()}|{p[2]}|{p[3]}" if len(p) >= 4 and p[0] == "seg" else None


def seg_key_finding(f):
    m = SEG_RE.search(str(f.get("detail") or "").rsplit("->", 1)[-1])
    return f"{str(f.get('device') or '').lower()}|{m.group(2)}|{m.group(3)}" if m and f.get("kind") == "segmentation" else None


def seg_is_cleared(cleared, src, dst, port, devices=None):
    """True when the flow was cleared under either its IP form or its MAC form (analysis keys a device by MAC when
    Zeek saw one, else by IP, so both can occur)."""
    if not cleared:
        return False
    s = str(src or "").lower()
    return f"{s}|{dst}|{port}" in cleared or seg_key(s, dst, port, devices) in cleared


def seg_cleared(policy):
    return (policy or {}).get("_cleared_seg") or set()


def _ip2n(ip):
    try:
        a = [int(x) for x in ip.split(".")]
        return (a[0] << 24) + (a[1] << 16) + (a[2] << 8) + a[3] if len(a) == 4 else None
    except Exception:
        return None


def zone_of(ip, zones):
    n = _ip2n(ip or "")
    if n is None:
        return ""
    for z, cidr in (zones or {}).items():
        base, bits = cidr.split("/")
        b, bits = _ip2n(base), int(bits)
        m = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
        if b is not None and (n & m) == (b & m):
            return z
    return "internet"


def _host_ip(host, devices):
    if not host:
        return ""
    h = host.lower()
    if h in HOST_IP:
        return HOST_IP[h]
    short = h.split(".")[0]
    for ip, d in devices.items():
        for nm in (d.get("name"), d.get("hostname")):
            if nm and str(nm).lower().split(" ")[0].split(".")[0] == short and len(short) > 3:
                return ip
    return ""


def exposed_services(d):
    out = []
    for p, v in (d.get("served_ports") or {}).items():
        port, _, proto = p.partition("/")
        if not v.get("ext_conns") or proto == "icmp" or port in ICMP_PORTS:
            continue
        if proto == "tcp" and port.isdigit() and int(port) < EPHEMERAL:
            out.append((p, v["ext_conns"]))
    return out


def _benign_rules(kb, kind="sig"):
    """Benign rules from pinned notes (benignsig.rules); tests pass their own as known_benign["_benign_rules"] /
    ["_beacon_rules"]."""
    k = "_benign_rules" if kind == "sig" else f"_{kind}_rules"
    if k in kb:
        return kb[k]
    try:
        import benignsig
        return benignsig.rules(kind=kind)
    except Exception as e:  # noqa: BLE001 - no notes store: nothing is muted
        print(f"(benign {kind} notes: {e})", file=_sys.stderr)
        return []


def _dom_benign(b, src, rs):
    import benignsig
    return bool(benignsig.dom_benign(b.get("name") or b.get("domain"), src, rs) or benignsig.dom_benign(b.get("domain"), src, rs))


def _labels():
    try:
        import benignsig
        return benignsig.labels()
    except Exception as e:  # noqa: BLE001 - names are decoration
        print(f"(ip labels: {e})", file=_sys.stderr)
        return {}


def _flags(flag):
    try:
        import benignsig
        return benignsig.flags(flag)
    except Exception as e:  # noqa: BLE001 - no notes store: no flagged devices
        print(f"(flagged notes: {e})", file=_sys.stderr)
        return {}


def _benign(sig, ip, rs):
    """A person pinned a note saying this signature is benign on this source (or on every device)."""
    import benignsig
    return benignsig.benign(sig, ip, rs) is not None


def compute(raw, analysis, tracker, policy, known_benign):
    devices = raw.get("devices") or {}
    zones = (policy or {}).get("zones") or {}
    classes = (policy or {}).get("device_classes") or {}
    kb = known_benign or {}
    brules = _benign_rules(kb)
    bdrules = _benign_rules(kb, "beacon")
    labels = kb["_labels"] if "_labels" in kb else _labels()
    jewels = kb["_crown_jewels"] if "_crown_jewels" in kb else _flags("crown_jewel")
    overrides = {**{ip: (5, why) for ip, why in jewels.items()}, **IMPACT_OVERRIDE}  # crown jewels: pinned notes flagged crown_jewel
    cleared = seg_cleared(policy)
    open_issues = [i for i in (tracker or {}).get("open") or [] if seg_key_issue(i["key"]) not in cleared or not cleared]

    zroles = (policy or {}).get("zone_roles") or {}

    def role(z):  # zone -> dmz | protected | mgmt | user | iot ("" when the IP is in no configured zone)
        return zroles.get(z) or _LEGACY_ROLE.get(z) or ("user" if z in zones else "")

    # ---------- per-host context ----------
    def ctx(ip):
        d = devices.get(ip) or {}
        z = zone_of(ip, zones)
        cls = classes.get(d.get("mac", "")) or classes.get(ip) or ""
        exp = exposed_services(d)
        return d, z, cls, exp

    def exposure_factor(ip):
        if not ip:
            return 1.0, ""
        d, z, cls, exp = ctx(ip)
        if exp:
            return 1.4, "host exposes services to the internet"
        if role(z) == "dmz":
            return 1.3, "host is in the DMZ"
        if role(z) == "protected":
            return 1.15, "host is a server"
        return 1.0, ""

    # ---------- vulnerability scores ----------
    vulns = []
    for i in open_issues:
        key = i["key"]
        ip = i.get("ip") or _host_ip(i.get("host"), devices)
        pre = key.split("|")[0]
        if pre == "seg" and role(zone_of(ip, zones)) == "dmz":
            pre = "seg-dmz"
        fk = next((k for k in (key.rsplit("|", 1)[0], "|".join(key.split("|")[:2]), pre) if k in KIND_FACTOR), pre)
        kf, kwhy = KIND_FACTOR.get(fk, (1.0, ""))
        ef, ewhy = exposure_factor(ip)
        rec = 1 + 0.08 * min(max(i.get("occurrences", 1) - 1, 0), 5)
        score = min(100.0, SEV_BASE.get(i["severity"], 10) * kf * ef * rec)
        drivers = [f"{i['severity']} severity ({SEV_BASE.get(i['severity'], 10)})"]
        if kf != 1:
            drivers.append(f"×{kf} {kwhy}".strip())
        if ef != 1:
            drivers.append(f"×{ef} {ewhy}")
        if rec > 1:
            drivers.append(f"×{rec:.2f} recurring in {i['occurrences']} reports")
        vulns.append({**{k: i.get(k) for k in ("key", "title", "severity", "category", "target", "host", "fix",
                                                "evidence", "occurrences", "first_seen", "status", "recurring")},
                      "ip": ip, "score": round(score, 1), "drivers": drivers})
    vulns.sort(key=lambda v: -v["score"])

    # ---------- host scores ----------
    findings = (analysis or {}).get("findings") or []
    macip = {d.get("mac"): ip for ip, d in devices.items() if d.get("mac")}
    f_by_ip = {}
    for f in findings:
        ip = macip.get(f.get("device"), f.get("device"))
        f_by_ip.setdefault(ip, []).append(f)
    v_by_t = {}
    for v in vulns:
        v_by_t.setdefault(v["ip"] or v["target"], []).append(v)
    sigs = (raw.get("alerts") or {}).get("signatures") or []
    beacons = (raw.get("beacons") or {}).get("candidates") or []
    ti = raw.get("threat_intel") or {}
    ja3 = (raw.get("tls") or {}).get("malicious_ja3") or []
    flows = (raw.get("internal") or {}).get("flows") or []
    try:
        import lateral as _lat
        admin = _lat.admin_sessions(raw, policy)
    except Exception:  # noqa: BLE001 - risk must still compute without admin data
        admin = []
    viol = [v for v in (analysis or {}).get("violations") or []
            if not seg_is_cleared(seg_cleared(policy), v.get("src"), v.get("dst"), v.get("port"), raw.get("devices") or {})]
    hosts_raw = raw.get("hosts") or {}
    agent_ips = {_host_ip(f["host"], devices): f for f in hosts_raw.get("fleet") or []}

    def infra_addr(ip):  # gateway / broadcast addresses belong to the UniFi gateway entity
        return ip.endswith(".1") or ip.endswith(".255") or ip.endswith(".0")

    for ip in [k for k in v_by_t if k in devices and infra_addr(k)]:
        v_by_t.setdefault("UniFi gateway", []).extend(v_by_t.pop(ip))
    # merge case-variants of endpoint host names
    for k in list(v_by_t):
        if k and k not in devices and k != k.lower() and k not in overrides:
            v_by_t.setdefault(k.lower(), []).extend(v_by_t.pop(k))
    targets = {ip for ip in devices if not infra_addr(ip)} | {k for k in v_by_t if k}
    rows = []
    for t in targets:
        is_ip = t in devices
        d, z, cls, exp = ctx(t) if is_ip else ({}, "", "", [])
        comp, drivers = {}, []

        # exposure
        e = 0
        if exp:
            e += min(18, 8 + 2 * len(exp))
            drivers.append(("exposure", f"internet-exposed: {', '.join(p for p, _ in exp[:4])}"))
        tin = [h for h in ti.get("ip_hits_in") or [] if t in (h.get("targets") or {})]
        if tin:
            e += 7
            drivers.append(("exposure", f"probed by {len(tin)} threat-listed IPs"))
        if role(z) == "dmz":
            e += 5
        comp["exposure"] = min(25, e)

        # weaknesses (from fix list)
        vs = v_by_t.get(t, [])
        rem = 1.0
        for v in vs:
            rem *= 1 - v["score"] / 100 * 0.6
        comp["weaknesses"] = round(30 * (1 - rem), 1)
        for v in vs[:3]:
            drivers.append(("weakness", f"{v['title']} ({v['score']:.0f})"))

        # threat activity
        th = 0
        hf = [f for f in f_by_ip.get(t, []) if f.get("kind") not in ("segmentation", "outdated-software", "legacy-tls")]
        th += sum({"high": 6, "medium": 3, "low": 1}.get(f.get("severity"), 0) for f in hf)
        if hf:
            drivers.append(("threat", f"{len(hf)} behaviour anomalies ({', '.join(sorted({f['kind'] for f in hf})[:3])})"))
        ids = [(s["name"], s["src"].get(t, 0)) for s in sigs if t in (s.get("src") or {}) and not _benign(s["name"], t, brules)]
        if ids:
            th += min(10, 3 * len(ids))
            drivers.append(("threat", f"IDS: {ids[0][0][:60]}" + (f" +{len(ids) - 1}" if len(ids) > 1 else "")))
        bc = [b for b in beacons if b.get("src") == t and not _dom_benign(b, t, bdrules)]
        if bc:
            th += min(8, 3 * len(bc))
            drivers.append(("threat", f"{len(bc)} beacon-like pattern(s), e.g. {bc[0].get('name') or bc[0].get('dst')}"))
        tout = [h for h in (ti.get("ip_hits_out") or []) + (ti.get("domain_hits") or []) if t in str(h)]
        if tout:
            th += 15
            drivers.append(("threat", f"contacted {len(tout)} threat-listed destination(s)"))
        if any(t in (m.get("sources") or {}) for m in ja3):
            th += 2
        comp["threat"] = min(25, th)

        # lateral reach
        out_zones = {zone_of(f["dst"], zones) for f in flows if f.get("src") == t and f.get("answered")}
        out_zones.discard(z)
        out_zones.discard("internet")
        sv = [x for x in viol if x.get("src") == t]
        lr = min(6, 2 * len(out_zones)) + min(4, len(sv))
        if out_zones:
            drivers.append(("reach", f"reaches {len(out_zones)} other zone(s): {', '.join(sorted(out_zones))}"))
        # admin access (SSH/RDP/PsExec/WinRM...): failed logins raise the risk of both ends
        adm_in = [a for a in admin if a["dst"] == t and a["level"] in ("high", "medium")]
        adm_out = [a for a in admin if a["src"] == t and a["level"] in ("high", "medium")]
        if adm_in:
            nf = sum(a["auth_fail"] + a["conn_failed"] for a in adm_in)
            th_add = min(10, 3 * len(adm_in) + (4 if any(a["level"] == "high" for a in adm_in) else 0))
            comp["threat"] = min(25, comp["threat"] + th_add)
            drivers.append(("threat", f"{nf} failed admin login/connection attempt(s) against it ({', '.join(sorted({a['protocol'] for a in adm_in}))})"))
        if adm_out:
            lr += min(4, 2 * len(adm_out))
            drivers.append(("reach", f"failing admin logins from it to {len({a['dst'] for a in adm_out})} host(s)"))
        comp["reach"] = min(10, lr)

        # visibility gaps
        vg = 0
        if is_ip and not d.get("known"):
            vg += 4
            drivers.append(("visibility", "not in inventory"))
        rcls = classdefs.like(policy, cls) if cls else ""  # built-in rules follow the class's 'behaves like'
        if is_ip and (rcls in ("server", "infra", "work") or role(z) in ("protected", "dmz")) and t not in agent_ips and rcls != "infra":
            vg += 4
            drivers.append(("visibility", "no Elastic agent on a server/workstation"))
        ag = agent_ips.get(t)
        if ag and str(ag.get("status", "")).lower() not in ("online", "healthy"):
            vg += 3
        if any(v["key"].startswith(("doh|", "dns-ext|")) for v in vs):
            vg += 2
        comp["visibility"] = min(10, vg)

        likelihood = min(100, sum(comp.values()))
        if t in overrides:
            impact, iwhy = overrides[t]
        elif role(z) == "dmz":
            impact, iwhy = 3, "DMZ host - isolated by design, but a pivot point if segmentation leaks"
        elif not is_ip:
            impact, iwhy = 4, "endpoint with Elastic agent"
        else:
            impact = max(IMPACT_BY_CLASS.get(rcls, 0), IMPACT_BY_ROLE.get(role(z), 2) if not cls else 0) or 2
            iwhy = f"class {cls}" if cls else f"zone {z or '?'}"
        score = round(likelihood * impact / 5, 1)
        if score <= 0 and not vs:
            continue
        name = (d.get("name") or (raw.get("inventory_ips") or {}).get(t) or labels.get(t) or t) if is_ip else t
        rows.append({"id": t, "ip": t if is_ip else "", "name": name, "zone": z, "class": cls, "score": score,
                     "likelihood": round(likelihood, 1), "impact": impact, "impact_why": iwhy,
                     "components": comp, "drivers": [{"type": a, "text": b} for a, b in drivers],
                     "vulns": len(vs), "top_vuln": vs[0]["title"] if vs else ""})
    try:  # Kubernetes workloads rank in the same list (risk must still compute without them)
        krows, kvulns = k8s_rows(raw, (policy or {}).get("k8s") or {}, kb)
    except Exception as e:  # noqa: BLE001
        print(f"risk: kubernetes workloads skipped: {e}")
        krows, kvulns = [], []
    rows += krows
    rows.sort(key=lambda r: -r["score"])
    for n, r in enumerate(rows, 1):
        r["rank"] = n
    for n, v in enumerate(kvulns, 1):
        v["rank"] = n
    for n, v in enumerate(vulns, 1):
        v["rank"] = n
    return {"hosts": rows, "vulns": vulns, "k8s_vulns": kvulns,
            "model": {"sev_base": SEV_BASE, "impact_by_class": IMPACT_BY_CLASS,
                      "components_max": {"exposure": 25, "weaknesses": 30, "threat": 25, "reach": 10, "visibility": 10}}}


# ---------------------------------------------------------------- Kubernetes workloads (containers)
K8S_INFRA_NS = re.compile(r"^(kube-.*|calico-.*|tigera-.*|longhorn-.*|cert-manager|cattle-.*|ingress-.*|metallb-.*|"
                          r"local-path-storage|flux-system|argocd|gatekeeper-.*|kyverno|monitoring|netmon-readonly)$")


def _img_key(image):
    return (image or "").split("@")[0]


def k8s_rows(raw, kpol=None, kb=None):
    """Kubernetes workloads (Deployment / StatefulSet / DaemonSet / Job / bare pod) scored with the same model as hosts,
    so containers rank next to them. Input: raw["k8s"] from the snapshot (k8s.collect): workloads (read-only Kubernetes
    API), images_scan (Trivy), signals / events / alerts (Security Onion). Returns (rows, vulns)."""
    k = raw.get("k8s") or {}
    W = k.get("workloads") or []
    if not W:
        return [], []
    kpol, kb = kpol or {}, kb or {}
    brules = _benign_rules(kb)  # IDS signatures a pinned note marks benign (same rule as for hosts)
    imp_over = kpol.get("impact") or {}  # host_policy k8s.impact {"ns" or "ns/name": [1-5, "why"]}
    scans = {}
    for r in (k.get("images_scan") or {}).get("images") or []:
        scans.setdefault(_img_key(r.get("image")), r)
    sigs = [x for x in k.get("signals") or [] if not x.get("exempt")]
    evs = [e for e in k.get("events") or [] if e.get("security")]
    alerts = k.get("alerts") or []
    ids = (raw.get("alerts") or {}).get("signatures") or []
    so_nodes = k.get("so_nodes") or {}
    rows, vulns = [], []
    for w in W:
        comp, drivers, weak = {}, [], []
        label = f"{w['ns']}/{w['name']}"
        pods = set(w.get("pods") or [])
        # hostNetwork pods use their node's IP: alerts on it belong to the node (scored as a host), not to the pod
        ips = set() if "hostNetwork" in (w.get("host") or []) else set(w.get("ips") or [])
        mine = lambda x: x.get("ns") == w["ns"] and (x.get("pod") in pods or x.get("object") in pods)  # noqa: E731
        # exposure
        e = 0
        if w.get("ingress_hosts"):
            e += 10 + 2 * min(3, len(w["ingress_hosts"]))
            drivers.append(("exposure", f"published by ingress: {', '.join(w['ingress_hosts'][:3])}"))
        if w.get("no_tls"):
            e += 4
            drivers.append(("exposure", f"ingress without TLS: {', '.join(w['no_tls'][:2])}"))
        if w.get("exposed"):
            e += 8
            drivers.append(("exposure", f"reachable outside the cluster: {', '.join(w['exposed'][:2])}"))
        if "hostNetwork" in (w.get("host") or []):
            e += 3
        comp["exposure"] = min(25, e)
        # weaknesses: image CVEs + risky pod settings, each scored 0-100 and combined like fix-list items on a host
        unscanned = 0
        for img in w.get("images") or []:
            r = scans.get(_img_key(img))
            cur = ((r or {}).get("current") or {}).get("counts") or {}
            if not r or not r.get("current"):
                unscanned += 1
                continue
            c, h = cur.get("CRITICAL", 0), cur.get("HIGH", 0)
            if not (c or h):
                continue
            fx = ((r.get("fixed_by_update") or {}).get("counts") or {})
            sc = min(90, 45 + 4 * c) if c else min(60, 28 + 2 * h)
            fix = (f"update to {r['update']} (fixes {fx.get('CRITICAL', 0)} critical / {fx.get('HIGH', 0)} high)" if r.get("update") and (fx.get("CRITICAL") or fx.get("HIGH"))
                   else f"rebuild: {r.get('fixable_in_place', 0)} critical/high have a fixed package" if r.get("fixable_in_place") else "no fix published yet")
            weak.append((sc, "high" if c else "medium", "Image CVEs", (f"{c} critical / {h} high" if c else f"{h} high") + f" CVEs in {img.rsplit('/', 1)[-1][:60]}", fix,
                         f"k8s-imgcve|{r.get('repo', '')}"))
        if w.get("privileged"):
            weak.append((60, "high", "Container config", "privileged container (full access to its node)", "drop privileged: true", ""))
        hs = [x for x in w.get("host") or [] if x != "hostNetwork"] + (["hostNetwork"] if "hostNetwork" in (w.get("host") or []) else [])
        if hs:
            weak.append((45, "medium", "Container config", f"host access: {', '.join(hs)}", "remove host namespaces / hostPath mounts", ""))
        if w.get("secrets_env"):
            weak.append((25, "medium", "Container config", f"secrets in environment variables ({len(w['secrets_env'])})", "mount secrets as files (CIS 5.4.1)", ""))
        if w.get("root"):
            weak.append((20, "low", "Container config", "runs as root", "set runAsNonRoot / a non-zero runAsUser", ""))
        if w.get("cis"):
            weak.append((min(30, 6 * len(w["cis"])), "low", "CIS", f"{len(w['cis'])} failed CIS pod checks", "; ".join(c.split(" ", 1)[0] for c in w["cis"][:6]), ""))
        weak.sort(key=lambda x: -x[0])
        rem = 1.0
        for x in weak:
            rem *= 1 - x[0] / 100 * 0.6
        comp["weaknesses"] = round(30 * (1 - rem), 1)
        for x in weak[:3]:
            drivers.append(("weakness", f"{x[3]} ({x[0]:.0f})"))
        # threat activity (Security Onion: container logs, security events, IDS alerts on the pod IPs)
        th = 0
        ms = [x for x in sigs if mine(x)]
        if ms:
            th += min(15, sum(10 if x.get("severity") == "high" else 5 if x.get("severity") == "medium" else 1 for x in ms))
            drivers.append(("threat", f"container logs: {', '.join(sorted({x.get('label') or x.get('kind') for x in ms})[:3])}"))
        me = [x for x in evs if mine(x)]
        if me:
            th += min(8, 4 * len(me))
            drivers.append(("threat", f"Kubernetes security events: {', '.join(sorted({x['reason'] for x in me})[:3])}"))
        ma = [a for a in alerts if ips & set((a.get("src") or []) + (a.get("dst") or []))]
        mi = [sg["name"] for sg in ids if ips & set(sg.get("src") or {}) and not all(_benign(sg["name"], i, brules) for i in ips & set(sg.get("src") or {}))]
        if ma or mi:
            th += min(10, 3 * (len(ma) + len(mi)))
            drivers.append(("threat", f"IDS: {((ma and ma[0]['rule']) or mi[0])[:60]}"))
        comp["threat"] = min(25, th)
        # reach: escape to the node / the rest of the cluster
        lr = 0
        if w.get("privileged") or set(w.get("host") or []) & {"hostNetwork", "hostPID", "hostPath"}:
            lr += 5
            drivers.append(("reach", "can reach its node (privileged / host access)"))
        if not w.get("netpol"):
            lr += 3
            drivers.append(("reach", f"no NetworkPolicy in namespace {w['ns']}: can reach every pod"))
        if w.get("token"):
            lr += 2
        comp["reach"] = min(10, lr)
        # visibility
        vg = 0
        if not so_nodes.get(w["cluster"]):
            vg += 6
            drivers.append(("visibility", "cluster sends no container logs to Security Onion"))
        if unscanned:
            vg += 2
            drivers.append(("visibility", f"{unscanned} image(s) not scanned for CVEs"))
        comp["visibility"] = min(10, vg)
        likelihood = min(100, sum(comp.values()))
        ov = imp_over.get(label) or imp_over.get(w["ns"])
        if ov:
            impact, iwhy = int(ov[0]), str(ov[1] if len(ov) > 1 else "set in host_policy k8s.impact")
        elif w.get("privileged") or set(w.get("host") or []) & {"hostNetwork", "hostPID", "hostPath"}:
            impact, iwhy = 5, "can take over its node"
        elif K8S_INFRA_NS.match(w["ns"]):
            impact, iwhy = 5, "cluster infrastructure"
        elif w.get("secrets_env") or w.get("ingress_hosts") or w.get("exposed"):
            impact, iwhy = 4, "holds secrets or serves users"
        else:
            impact, iwhy = 3, "application workload"
        score = round(likelihood * impact / 5, 1)
        rid = w["id"]
        for x in weak:
            vulns.append({"key": x[5] or f"k8s-wl|{w['cluster']}|{label}|{x[2]}|{x[3][:40]}", "title": x[3], "severity": x[1], "category": x[2],
                          "target": f"{w['cluster']}/{label}", "fix": x[4], "score": round(min(100.0, x[0] * (1.4 if w.get("ingress_hosts") or w.get("exposed") else 1.0)), 1),
                          "workload": rid, "kind": w["kind"], "pod": (w.get("pods") or [""])[0], "ns": w["ns"], "cluster": w["cluster"]})
        rows.append({"id": rid, "ip": "", "name": label, "zone": w["cluster"], "class": "container", "type": "container", "score": score,
                     "likelihood": round(likelihood, 1), "impact": impact, "impact_why": iwhy, "components": comp,
                     "drivers": [{"type": a, "text": b} for a, b in drivers], "vulns": len(weak), "top_vuln": weak[0][3] if weak else "",
                     "k8s": {"cluster": w["cluster"], "ns": w["ns"], "kind": w["kind"], "name": w["name"], "pod": (w.get("pods") or [""])[0],
                             "pods": len(w.get("pods") or []), "images": w.get("images") or [], "nodes": w.get("nodes") or []}})
    vulns.sort(key=lambda v: -v["score"])
    return rows, vulns
