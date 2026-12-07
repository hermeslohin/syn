"""Plain-English meaning of each event kind (AI pipeline configuration > Event review > Event kinds: shown on hover).

Keys are "type:kind" as built by corr_llm.ekind() (correlate.kind_of). describe() falls back to the alarm labels of
classdefs.ALARMS (finding kinds and "host-<kind>"), then to a per-type sentence, so a kind never shows without text.
"""

TYPE = {
    "finding": "Behaviour finding from the network analysis (Zeek / Suricata baseline, per device)",
    "host": "Endpoint finding from the Elastic Agent / osquery on a host",
    "alert": "Watcher alert (the 15-minute watcher or the live stream)",
    "vuln": "Open fix-list issue (vulnerability or misconfiguration; has no time)",
    "ti": "Threat-intel hit: traffic to or from an IP / domain on a blocklist",
    "ids": "Suricata IDS rule family (the first two words of the rule name)",
    "gw": "UniFi gateway event",
    "admin": "Admin session between hosts, by protocol",
    "alarm": "AI triage alarm",
    "seg": "Segmentation: cross-zone traffic",
}

_H = {  # endpoint findings (hosts.py, k8s.py); the same text is used for host alerts ("alert:host-<kind>")
    "net-new": "A program on the host connected to an internet address / port it had never used before.",
    "hnet-in": "The host accepted connections from the internet (or another zone) on a listening port: which program, which port, from where.",
    "hnet-newlisten": "A program on the host started accepting connections on a port it had not listened on before.",
    "hnet-proc": "A shell, interpreter or netcat, or a binary in a temp / hidden path, made network connections.",
    "hnet-interp": "A script interpreter (python, perl, node, bash...) made HTTP/HTTPS connections out.",
    "hnet-ti": "A program on the host connected to a threat-listed IP.",
    "hnet-dns-ti": "A program on the host looked up a threat-listed domain.",
    "hnet-dns-long": "A program looked up unusually long DNS names (possible DNS tunnelling / data in DNS).",
    "exec-new": "A program ran on the host that had never run there before.",
    "exec-sha": "A known program's file hash changed (updated, replaced or tampered with).",
    "exec-mhr": "A program's hash is in the Malware Hash Registry.",
    "proc": "Suspicious process behaviour (e.g. memfd_create / in-memory execution, odd parent).",
    "file": "A sensitive file changed (passwd, sudoers, SSH keys, cron, systemd units...).",
    "acct": "A local account was added, removed or changed.",
    "login-new": "First-seen login: this user logged in to this host for the first time.",
    "login-src": "Login from an unexpected source address.",
    "authfail": "Repeated authentication failures.",
    "sudo-err": "sudo was refused (wrong password or not allowed).",
    "sudo-susp": "Suspicious sudo command.",
    "syslog": "Notable system-log entries (errors, kernel / security messages).",
    "silent": "The host stopped sending system logs.",
    "agent-off": "The Elastic Agent stopped checking in.",
    "agent-deg": "The Elastic Agent reports degraded / unhealthy.",
    "defend": "Elastic Defend alert on the host.",
    "defend-pol": "Elastic Defend is not protecting the host (policy off or failing).",
    "detect": "Security Onion detection rule fired for this host.",
    "k8s-ev": "Kubernetes event (pod crash, failed mount, scheduling or security-related event).",
    "k8s-img": "A new container image started running in Kubernetes.",
    "k8s-log": "Notable container log lines in Kubernetes (errors, auth failures).",
    "k8s-agent": "The Elastic Agent on a Kubernetes node stopped checking in.",
    "k8s-api": "Kubernetes API server: pod exec / attach / port-forward requests or 401/403 denials.",
    "k8s-cov": "A Kubernetes data stream is not reaching Security Onion (visibility gap).",
}

DESC = {
    # ---- behaviour findings (analyze.py)
    "finding:port-spike": "A device used many more destination ports than its baseline (scanning or a chatty app).",
    "finding:volume-spike": "A device moved much more data than its baseline.",
    "finding:upload-spike": "A device sent (uploaded) much more data out than its baseline - possible exfiltration or a backup.",
    "finding:signature-spike": "An IDS signature fired far more often than usual.",
    "finding:new-signature": "An IDS signature fired that had never fired here before.",
    "finding:dns-volume": "A device made many more DNS queries than its baseline.",
    "finding:nxdomain-spike": "A device got many 'no such domain' (NXDOMAIN) answers - typos, broken config or malware domain generation.",
    "finding:failed-conns": "A device had many failed / rejected connection attempts.",
    "finding:service-mix": "The mix of services (protocols) a device uses changed from its baseline.",
    "finding:dns-long-names": "A device looked up unusually long DNS names (possible DNS tunnelling).",
    "finding:dns-unique-names": "A device looked up very many different DNS names.",
    "finding:dns-qtype-mix": "The mix of DNS query types (A, AAAA, TXT...) a device uses changed.",
    "finding:dns-new-qtype": "A device used a DNS query type it had never used (e.g. TXT, NULL).",
    "finding:dns-new-tld": "A device looked up a top-level domain it had never used (.xyz, .icu...).",
    "finding:dns-new-heavy-domain": "A new domain suddenly got a large share of a device's DNS queries.",
    "finding:dns-new-resolver": "A device used a DNS server other than the usual one (bypassing local DNS).",
    "finding:dns-doh": "A device used DNS-over-HTTPS (hidden from DNS logging).",
    "finding:dns-dot": "A device used DNS-over-TLS (hidden from DNS logging).",
    "finding:dns-tunnel": "DNS traffic that looks like a tunnel.",
    "finding:dns-tunnel-watch": "DNS traffic with some tunnel traits, being watched.",
    "finding:dns-subdomain-explosion": "Very many sub-domains of one domain looked up.",
    "finding:new-port": "A device connected to a destination port it had never used.",
    "finding:new-service": "A device used a service / protocol it had never used.",
    "finding:new-asn": "A device talked to a network (ASN / provider) it had never talked to.",
    "finding:new-country": "A device talked to a country it had never talked to.",
    "finding:new-tls-server": "A device connected to a TLS server name (certificate) it had never used.",
    "finding:new-tls-client": "A device used a new TLS client fingerprint (JA4) - new software or a new library.",
    "finding:new-internal-peer": "A device talked to an internal device it had never talked to.",
    "finding:new-listening-port": "A device started answering on a new port.",
    "finding:new-device": "A device appeared on the network that is not in the inventory or baseline.",
    "finding:new-device-dhcp": "A new device joined the network through DHCP.",
    "finding:new-software": "New software seen on a device (user agents / banners).",
    "finding:outdated-software": "A device runs outdated software with known issues.",
    "finding:fan-out": "A device talked to many more peers than usual.",
    "finding:odd-hours": "A device was active at hours it normally is not.",
    "finding:silent": "A device that is normally active went silent.",
    "finding:beacon-new": "A new regular, timer-like connection pattern (beaconing) from a device.",
    "finding:beacon-suspicious": "Beaconing to a suspicious destination.",
    "finding:iot-new-domain": "An IoT device looked up a domain outside its learned list.",
    "finding:iot-new-network": "An IoT device sent data to a network (ASN) it had never used.",
    "finding:iot-raw-ip": "An IoT device connected to an IP with no ASN / geo data.",
    "finding:inbound-exposure": "A device has a service reachable from the internet.",
    "finding:legacy-tls": "A device used deprecated TLS (1.0 / 1.1).",
    "finding:expired-cert": "A device connected to a server with an expired certificate.",
    "finding:malicious-ja3": "A TLS fingerprint on a known-malware JA3 list.",
    "finding:newly-registered-domain": "A device looked up a domain registered only days ago.",
    "finding:segmentation": "Cross-zone traffic the network policy does not allow.",
    # ---- watcher alerts (watch.py, streamchecks.py, secfindings.py)
    "alert:newmac": "New device joined: a MAC address got an IP and is not in the inventory or baseline.",
    "alert:newip": "New device active: an IP never seen before made connections.",
    "alert:inport": "New internet-facing port: a device answered internet connections on a port it had not exposed before.",
    "alert:tidom": "A device looked up a threat-intel listed domain.",
    "alert:tifile": "A host wrote a file whose name is on a threat-intel list (often a false positive in package / container caches).",
    "alert:ids": "Live IDS alert from the stream (a Suricata rule fired).",
    "alert:admin": "Admin protocol session (SSH, RDP, Kubernetes API...) between hosts.",
    "alert:secscan": "The security code / config scan found new issues.",
    "alert:account": "Dashboard account change (password changed, login settings).",
    "alert:alert": "Other watcher alert.",
    "alert:k8s-api": _H["k8s-api"], "alert:k8s-cov": _H["k8s-cov"], "alert:k8s-ev": _H["k8s-ev"], "alert:k8s-img": _H["k8s-img"],
    # ---- threat intel
    "ti:in": "A threat-listed IP probed / connected to one of our devices from the internet.",
    "ti:out": "A device connected out to a threat-listed IP (IP-only hits are weak: shared CDN / hosting addresses).",
    "ti:dom": "A device looked up a threat-listed domain.",
    # ---- fix-list issues (issues.py)
    "vuln:sec": "Security code / configuration scan finding (Syn's own code and config).",
    "vuln:k8s-imgcve": "A container image in Kubernetes has high / critical CVEs with a fix available.",
    "vuln:k8s-cis": "CIS Kubernetes benchmark finding (or the benchmark cannot run).",
    "vuln:inv": "A device is not in the DHCP inventory.",
    "vuln:dns-ext": "A device sends DNS to an outside resolver instead of the local one.",
    "vuln:doh": "A device uses DNS-over-HTTPS (invisible to DNS logging).",
    "vuln:agent": "The Elastic Agent on a host is unhealthy / offline.",
    "vuln:defend": "Elastic Defend protections are not running on a host.",
    "vuln:sw": "Outdated software on a device.",
    "vuln:tls-legacy": "Deprecated TLS (1.0 / 1.1) in use.",
    "vuln:syslog": "Recurring system errors on a host.",
    "vuln:sshpw": "SSH password logins are allowed / used on a host.",
    "vuln:ja3": "A device uses a TLS fingerprint on a malware JA3 list.",
    "vuln:ti-in": "An internet-exposed service is being probed by listed attackers.",
    "vuln:unifi": "UniFi gateway configuration issue (e.g. IPS in detect-only mode).",
    "vuln:sensor": "Security Onion sensor problem (e.g. packet capture loss).",
    "vuln:scan": "Scan exposure issue.",
    # ---- gateway (UniFi event keys)
    "gw:THREAT_BLOCKED_V3": "The UniFi gateway's IPS blocked a threat (traffic matching a threat signature).",
    "gw:CLIENT_IP_CONFLICT": "Two devices claimed the same IP address.",
    "gw:ISP_HIGH_LATENCY_2": "Internet (ISP) latency was high.",
    "gw:ISP_PACKET_LOSS_2": "Internet (ISP) packet loss.",
    "gw:TELEPORT_CLIENT_CONNECTED": "A UniFi Teleport VPN client connected.",
    "gw:TELEPORT_CLIENT_DISCONNECTED": "A UniFi Teleport VPN client disconnected.",
    # ---- IDS rule families
    "ids:ET CINS": "Traffic with an IP on the CINS Army bad-reputation list.",
    "ids:ET DROP": "Traffic with an IP on the Spamhaus DROP list (hijacked / criminal networks).",
    "ids:ET INFO": "Informational rules: notable but usually not malicious (cloud services, IP lookups, tunnelling domains...).",
    "ids:ET SCAN": "Scanning activity (port / SSH / web scanners).",
    "ids:ET EXPLOIT": "Exploit attempts against known vulnerabilities (e.g. log4j).",
    "ids:ET DNS": "Suspicious DNS traffic.",
    "ids:ET DOS": "Denial-of-service patterns.",
    "ids:ET P2P": "Peer-to-peer traffic.",
    "ids:ET GAMES": "Online game traffic.",
    "ids:ET FILE_SHARING": "File-sharing services.",
    "ids:ET REMOTE_ACCESS": "Remote-access tools (TeamViewer, AnyDesk, RMM...).",
    "ids:ET TA_ABUSED_SERVICES": "Services commonly abused by threat actors (tunnels, free hosting, paste sites).",
    "ids:ET USER_AGENTS": "Unusual HTTP user agents (scripts, tools).",
    "ids:ET MALWARE": "Known malware traffic.",
    "ids:ET POLICY": "Policy rules (things many networks do not allow).",
    "ids:GPL ICMP": "ICMP (ping) patterns.",
    "ids:GPL SNMP": "SNMP requests.",
    # ---- admin protocols, alarms, segmentation
    "admin:SSH": "SSH sessions between hosts.",
    "admin:RDP": "Remote Desktop sessions between hosts.",
    "admin:Kubernetes API": "Connections to the Kubernetes API server.",
    "admin:Cockpit": "Cockpit web-console sessions.",
    "alarm:alarm": "AI triage alarm: a roll-up the triage model raised over other events.",
    "seg:segmentation": "Cross-zone traffic (e.g. DMZ or server zone reaching into another zone), one per port.",
}
for _k, _v in _H.items():
    DESC.setdefault(f"host:{_k}", _v)
    DESC.setdefault(f"alert:host-{_k}", "Live alert: " + _v[0].lower() + _v[1:])


def describe(key):
    """Meaning of one "type:kind" (never empty)."""
    if key in DESC:
        return DESC[key]
    t, _, k = str(key).partition(":")
    try:
        import classdefs  # /netmon (alarm labels of finding kinds and host-<kind>)
        lab = {a[0]: a[1] for a in classdefs.ALARMS}
        x = lab.get(k) or lab.get("host-" + k) or (lab.get(k[5:]) if k.startswith("host-") else None)
        if x:
            return x + "."
    except Exception as e:  # noqa: BLE001 - classdefs missing: fall back to the generic descriptions below
        print(f"kinddesc: alarm labels unavailable: {type(e).__name__}: {e}", file=__import__("sys").stderr)
    if t == "ids":
        return f"Suricata rules whose name starts with '{k}'."
    if t == "gw":
        return f"UniFi gateway event {k}."
    if t == "admin":
        return f"{k} admin sessions between hosts."
    return TYPE.get(t, "Event") + f" of kind {k}."
