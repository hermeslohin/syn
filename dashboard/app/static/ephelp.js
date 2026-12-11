// "?" help bubbles for Endpoint policy (#/eppolicy) and Device groups (#/devgroups): what each switch / alarm is, what
// generates the underlying event, how it travels to Elasticsearch and how Syn picks it up. Hover, focus or tap a "?".
// window.epQ(key) returns the icon's HTML; texts live in window.EP_HELP (keys: switch names, "a:<alarm id>", "g:<alarm group>").
(() => {
  // ---- shared pipeline pieces (one place, so every bubble tells the same story)
  const SO = "Security Onion's Elastic Agent on the sensor forwards the log through Logstash into Elasticsearch";
  const zeek = (ds) => `Zeek on the Security Onion sensor watches the mirrored LAN traffic and writes a ${ds} record for it. ${SO} (logs-zeek-so, event.dataset ${ds}).`;
  const SURI = `Suricata on the Security Onion sensor matches the mirrored traffic against its IDS rules and writes an EVE alert. ${SO} (logs-suricata.alerts-so).`;
  const agent = (what, ix) => `Elastic Agent on the endpoint (enrolled in Fleet on the Security Onion manager) ${what}. Fleet's output sends it through Security Onion's Logstash into Elasticsearch (${ix}).`;
  const JOB = "The Correlation review job (review.py, on the AI pipeline schedule) runs collect.py: read-only Elasticsearch queries over everything that arrived since its last run plus one event window (24 h on the 05:00 UTC daily run).";
  const BASE = "analyze.py compares the run with this device's baseline (its last 30 daily records, folded in once a day); it needs 3 days of history before it raises this.";
  const WATCH = "The watcher (watch.py) also runs this check every event window (default 5 min). It reads by arrival time (event.ingested), so events that reach Elasticsearch late are still checked, exactly once.";
  const STREAM = "The event stream (stream.py) polls Elasticsearch every 15 s by arrival time, so it reaches Syn within about a minute; the watcher repeats the check every event window as a fallback.";
  const HOSTS = "hosts.py reads it (read-only) each run of the Correlation review job; the Investigate-level ones are also checked live by the watcher every event window.";
  const TAIL = "The finding becomes an event on Open events. The correlation worker's decision model links it to other events at most one event window apart; once the group settles, the event reviewer labels it suspicious, benign or expected (only when the policy has Review events on).";
  const LIVE = "Live alerts land in the alerts table (Web Push to subscribed browsers, never chat) and join the same correlation and event review.";
  const INTEL = "Syn's threat-intel lists (the feeds on Configuration > Integrations, refreshed every 12 h, plus OpenCTI indicators every 15 min) are matched by Syn itself.";
  const SENS = "The group's Sensitivity changes this alarm's thresholds.";
  const syn = (...x) => x.join(" ");

  const H = {
    // ---------------------------------------------------------------- endpoint policy switches
    review: { t: "Review events", what: "Whether events from these groups' devices go to the event reviewer (the AI that labels each settled event group suspicious, benign or expected and writes the Why it fired / Verdict note).",
      gen: "Nothing new is generated: this decides what happens to events Syn already has (network findings from Zeek / Suricata, endpoint findings from Elastic Agent, live alerts).",
      path: "Events reach Syn through the Correlation review job, the watcher and the event stream (see each alarm's ?).",
      syn: "Off: an event whose every internal device is in a group with Review off is never sent to the reviewer and shows 'Not reviewed: endpoint policy'. If an event names devices from several groups, one group that reviews is enough. The event still shows on Open events and still correlates." },
    es: { t: "Search Elasticsearch", what: "Whether the event reviewer may run its own Elasticsearch look-ups (Zeek, Suricata, firewall and host logs) about these devices while deciding an event.",
      gen: "The data is already in Security Onion's Elasticsearch: Zeek and Suricata from the sensor, host logs from Elastic Agent via Fleet.",
      path: "The reviewer's Elasticsearch planner asks the host broker (netmon-broker, loopback, POST /esquery). The broker builds and bounds the query itself (es_context.py, no raw DSL, at most 600 per hour) with the read-only API key; the dashboard never holds that key.",
      syn: "Off: the reviewer decides from the event, notes and intel hits only, and the event shows why no search ran. Also needs Elasticsearch searches on in AI pipeline configuration." },
    vr: { t: "Ask Velociraptor", what: "Whether Syn may collect live host state (processes, connections, logged-in users, services, autoruns, files) from the device's Velociraptor agent.",
      gen: "The Velociraptor client on the device runs a read-only artifact (from a fixed list) when asked and returns the rows.",
      path: "The event reviewer's Velociraptor planner (and Ask AI) asks the host broker (POST /velociraptor), which runs the Velociraptor CLI with Syn's API client config (gRPC to the Velociraptor server, at most 120 collections per hour); the server sends the collection to the device's agent. Filters (regexes, RowMatch) narrow the rows; every query is audit-logged.",
      syn: "Runs before the Elasticsearch planner; the reviewer may ask up to 3 follow-up look-ups. Off: never asked for these devices. Needs the Velociraptor integration and Velociraptor look-ups on in AI pipeline configuration, and an agent that is online." },
    alarms: { t: "Alarms", what: "Which alarm kinds the devices of every group using this policy can raise. 74 kinds, grouped by where they come from; open the window and hover a ? for each one's source.",
      gen: "Each kind is a check Syn runs on Zeek, Suricata or Elastic Agent data (see each alarm's ?).",
      path: "Unticked kinds are dropped where they are raised (analyze.py findings, watcher and stream live alerts, hosts.py endpoint findings), before they become events.",
      syn: "Saved with the policy; it becomes the device-class alarm switches of every group using it and applies from the next job run / watcher pull." },
    // ---------------------------------------------------------------- device groups
    policy: { t: "Endpoint policy", what: "The reusable policy this group follows: Review events, Search Elasticsearch, Ask Velociraptor and the alarm switches.",
      gen: "Picked here; edit the policies on Settings > Endpoint policy.", path: "Stored in netmon.db (ep_policies / ep_groups), read by the correlation worker and every alarm raiser.",
      syn: "Changing it applies to every device in the group at once: the reviewer sees it on the next event, the alarm switches from the next job run or watcher pull." },
    sens: { t: "Sensitivity", what: "How tight this group's thresholds are: high alarms sooner, low later, medium uses the all-devices numbers; custom = tuned with Suggest thresholds.",
      gen: "Applies to the baseline checks that have thresholds: upload spike, volume spike, internal scan and beaconing (all from Zeek conn records).",
      path: "Written as per-class overrides in the network rules (by_class), derived from the all-devices numbers so later edits there carry through.",
      syn: "Used by analyze.py in the next Correlation review job. Open Thresholds to see the numbers each level gives." },
    like: { t: "Behaves like", what: "A new group is also a new device class; it follows this built-in class's rules: protected-zone and admin-port segmentation rules (iot, camera), executable downloads and new TLS clients (iot, camera, media, game) and risk impact.",
      gen: "No data of its own.", path: "Stored with the class definitions in netmon.db.", syn: "Used by analyze.py and risk scoring from the next job run." },
    thresholds: { t: "Thresholds", what: "Read-only view of the numbers this group uses for each threshold section, and what high, medium and low would give it.",
      gen: "Numbers come from the network rules (all-devices values plus this group's overrides).", path: "GET /api/eppolicy/baseline.", syn: "Nothing changes until you change Sensitivity or apply suggested thresholds." },
    tune: { t: "Suggest thresholds", what: "Replays this group's recent traffic history and proposes thresholds that would have alarmed only on real outliers, for this group's devices only.",
      gen: "History is the per-device daily records analyze.py built from Zeek conn / DNS data.", path: "Runs in the dashboard (tuning.py) over netmon.db; no new Elasticsearch queries.",
      syn: "Applying sets the group's sensitivity to custom; the next Correlation review job uses the new numbers." },
    rules: { t: "Auto-add rules", what: "Put devices that are not placed yet into this group: by host name (* and ? wildcards, case-insensitive, matched against every name the device has) or by private IPv4 subnet.",
      gen: "Device names and addresses come from Syn's device registry (Zeek traffic, DHCP, UniFi and the endpoint agents' host names).",
      path: "Evaluated whenever the policy state is rebuilt (about every minute).",
      syn: "A host-name rule beats a subnet rule; the narrowest subnet wins; devices placed by hand never move; removing a rule hands its devices back to the rules." },
    agents: { t: "Agents", what: "Which endpoint agents Syn found for the device.",
      gen: "Elastic = an Elastic Agent enrolled in Fleet whose host name matches the device (so its host logs are searchable). Velociraptor = a Velociraptor client matched by address or short host name that is online now. A 'no …' badge means none was found.",
      path: "Fleet's agent list (.fleet-agents, read by hosts.py in the Correlation review job and kept in the latest snapshot) and the Velociraptor server's client list (via the host broker).",
      syn: "No Elastic Agent: only network data (Zeek / Suricata) exists for the device and the Endpoint alarms cannot fire. No Velociraptor: Ask Velociraptor has nothing to ask." },
    placed: { t: "Placed", what: "How the device got into this group: ✋ by hand, ⚙ by an auto-add rule or by its device class, or not placed (still in Unassigned by default).",
      gen: "Set when a device is moved or a rule / class places it.", path: "netmon.db ep_members.via.", syn: "Hand placements win over rules." },

    // ---------------------------------------------------------------- alarm groups
    "g:Threat intel": { t: "Threat intel alarms", what: "Matches of your traffic against threat-intelligence lists and IDS rules.", gen: "Zeek (connections, DNS, TLS, files) and Suricata on the Security Onion sensor.", path: `${SO}. ${INTEL}`, syn: "Mostly checked by the Correlation review job; threat-intel IP / domain hits and IDS alerts are also raised live." },
    "g:Beaconing": { t: "Beaconing alarms", what: "Regular, machine-like call-home patterns (RITA-style): same destination and port at steady intervals with steady sizes over many hours.", gen: zeek("zeek.conn"), path: JOB, syn: `extras.beacons scores every (device, destination, port) pair from the conn records. ${SENS}` },
    "g:New destinations": { t: "New destinations alarms", what: "A device talking to places it has not talked to before, compared with its own history.", gen: "Zeek conn, DNS and TLS records from the sensor.", path: `${SO}. ${JOB}`, syn: BASE },
    "g:Traffic": { t: "Traffic alarms", what: "Changes in how much and how a device talks, compared with its own history.", gen: zeek("zeek.conn"), path: JOB, syn: BASE },
    "g:Lateral & exposure": { t: "Lateral & exposure alarms", what: "Traffic between your zones, scans inside the LAN, admin logins and services reachable from the Internet.", gen: "Zeek conn records plus Zeek ssh / rdp / ntlm / kerberos / dce_rpc / smb records from the sensor.", path: `${SO}. ${JOB}`, syn: "Zones, roles and allow rules come from Endpoint policy > Network rules." },
    "g:Devices": { t: "Device alarms", what: "Devices Syn has never seen before.", gen: "Zeek conn and DHCP records from the sensor.", path: `${SO}. Checked live by the watcher and again by the Correlation review job.`, syn: "Compared with Syn's device registry and the UniFi DHCP export." },
    "g:DNS": { t: "DNS alarms", what: "Changes in a device's DNS habits and signs of DNS tunnelling or DNS that bypasses your resolver.", gen: zeek("zeek.dns") + " DoH / DoT use is seen in zeek.conn and zeek.ssl.", path: JOB, syn: BASE },
    "g:TLS & software": { t: "TLS & software alarms", what: "TLS fingerprints, old TLS versions, bad certificates and software seen on the wire.", gen: "Zeek ssl, x509, software and file records from the sensor.", path: `${SO}. ${JOB}`, syn: "analyze.py checks them; the 'new' ones need 3 days of the device's history." },
    "g:Endpoint": { t: "Endpoint alarms", what: "Findings from the hosts themselves. They need an Elastic Agent on the device (see the Agents column on Device groups).",
      gen: "Elastic Agent on the host, managed by Fleet: the System integration (auth.log / syslog), Elastic Defend (process, file and network events, malware alerts) and the agent's own health.",
      path: `Fleet's output sends everything through Security Onion's Logstash into Elasticsearch. ${HOSTS} Elastic Defend alerts also come through the event stream every 15 s.`,
      syn: "Security Onion detections (Sigma rules, including the 'Syn auditd' rules on auditd events shipped by Fleet's Auditd Manager integration) and Elastic Security rule alerts are separate host events (host|detect|...) and are not switched here." },

    // ---------------------------------------------------------------- alarms: threat intel
    "a:ti-ip-out": { what: "An internal device connected out to an IP on a serious threat-intel list. Medium when the connection was answered and the IP is not a shared CDN / hosting address, else low.", gen: zeek("zeek.conn"), path: syn(INTEL, WATCH), syn: syn("The Correlation review job (review.py) repeats the match with the site names seen for the IP (zeek.ssl SNI, zeek.dns answers), so shared hosting can be told apart.", TAIL) },
    "a:ti-ip-out-reputation": { what: "A device had a real exchange (answered, over 50 KB) with an IP on a scanner / reputation list (weaker than the serious lists). Low.", gen: zeek("zeek.conn"), path: syn(INTEL, JOB), syn: TAIL },
    "a:ti-ip-in": { what: "An internal device answered inbound connections from IPs on threat-intel lists. High, or low for an Internet-facing (DMZ) service probed only by CINS / ET compromised scanners.", gen: zeek("zeek.conn") + " (inbound connections to an internal address).", path: syn(INTEL, JOB), syn: TAIL },
    "a:ti-domain": { what: "A device looked up (or connected by TLS name to) a domain on a threat-intel list. High.", gen: `${zeek("zeek.dns")} TLS server names come from zeek.ssl.`, path: syn(INTEL, WATCH), syn: syn("Also matched by the Correlation review job.", TAIL) },
    "a:newly-registered-domain": { what: "A device looked up a domain registered in the last 30 days. High for iot / camera classes, else medium.", gen: zeek("zeek.dns"), path: JOB, syn: syn("Syn asks RDAP (the registries' public whois service) for the registration date of the domains seen, cached.", TAIL) },
    "a:malware-hash": { what: "A device received a file whose hash is a known malware sample. High.", gen: `Zeek's file analysis on the sensor hashes files carried over HTTP, SMB, FTP and the like and writes a zeek.file record. ${SO} (logs-zeek-so).`, path: JOB, syn: syn("Syn looks the hashes of risky file types up in Team Cymru's Malware Hash Registry (a DNS look-up, cached in intel/); any antivirus detection rate raises it.", TAIL) },
    "a:malicious-ja3": { what: "A device's TLS client fingerprint (JA3) matches malware on the abuse.ch SSLBL list. High only when the destination is also on a threat list; medium otherwise, because common TLS stacks collide with old malware entries.", gen: zeek("zeek.ssl") + " Zeek computes the JA3 hash of each client hello.", path: JOB, syn: TAIL },
    "a:ids": { what: "Live Suricata IDS alert: severity 1, or a malware / C2 / exploit category, on a signature not on the known-benign list.", gen: SURI, path: STREAM, syn: syn("Stored as a held live alert (source stream): it feeds the correlation and the event reviewer, and is not an alarm by itself.", TAIL) },
    "a:new-signature": { what: "A Suricata signature fired that has never fired before on this network. High for severity 1-2, else low.", gen: SURI, path: JOB, syn: syn("analyze.py compares the run's signatures with the signature history.", TAIL) },
    "a:signature-spike": { what: "A Suricata signature fired far more often than its normal count (by default at least 50 hits, spike_thresholds).", gen: SURI, path: JOB, syn: syn("Compared with the signature's median over the history.", TAIL) },
    // beaconing
    "a:beacon-new": { what: "A new beacon: a regular call-home pattern from this device to a destination / port it has not beaconed to before. High for iot / camera with a red flag (raw IP, odd port), else medium.", gen: zeek("zeek.conn"), path: JOB, syn: syn("extras.beacons scores timing regularity, size regularity and how many hours it covers; well-known benign beacon domains and NTP are skipped.", SENS, TAIL) },
    "a:beacon-suspicious": { what: "A beacon to a destination on a threat list or to a newly registered domain. High.", gen: zeek("zeek.conn") + " Names come from zeek.dns / zeek.ssl.", path: JOB, syn: syn("Beacon score as for New beaconing, crossed with the threat-intel and domain-age checks.", SENS, TAIL) },
    "a:beacon-unlabelled": { what: "A strong beacon to a raw IP (no DNS name or TLS name) while the device has too little history to judge it as new. Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn("Raised only above the class's unlabelled_min_score.", SENS, TAIL) },
    // new destinations
    "a:iot-new-domain": { what: "The device looked up domains outside its learned list (on by default for iot only).", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:iot-new-network": { what: "The device sent over 200 KB to a network (ASN) it never used before.", gen: zeek("zeek.conn") + " Security Onion adds the ASN / geo of each address.", path: JOB, syn: syn(BASE, TAIL) },
    "a:iot-raw-ip": { what: "The device connected to Internet addresses with no ASN or geo information (often hard-coded IPs). Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:new-tls-server": { what: "The device made TLS connections to server names (certificate / SNI) outside its learned list.", gen: zeek("zeek.ssl"), path: JOB, syn: syn(BASE, TAIL) },
    "a:new-asn": { what: "Data sent to a network (ASN) this device never used before. Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:new-country": { what: "Data sent to a country this device never talked to before. Medium.", gen: zeek("zeek.conn") + " Security Onion adds geo-IP to each address.", path: JOB, syn: syn(BASE, TAIL) },
    "a:new-port": { what: "Connections to an external destination port this device never used before. Medium.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:new-service": { what: "The device started using a protocol / service (as Zeek identifies it) it never used before. Medium.", gen: zeek("zeek.conn") + " Zeek's protocol detection fills the service field.", path: JOB, syn: syn(BASE, TAIL) },
    "a:new-internal-peer": { what: "The device talked to internal addresses / ports it never talked to before (gateways skipped). Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    // traffic
    "a:upload-spike": { what: "The device sent much more data than normal (possible exfiltration or a big backup).", gen: zeek("zeek.conn") + " (bytes sent per connection).", path: JOB, syn: syn(BASE, "Thresholds: minimum MB, times normal and a robust-spread factor.", SENS, TAIL) },
    "a:volume-spike": { what: "The device moved much more data in total than normal.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, SENS, TAIL) },
    "a:port-spike": { what: "Many more connections than normal on one destination port. Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:fan-out": { what: "The device talked to far more external peers than normal (by default at least 50; floor and severity in spike_thresholds).", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:failed-conns": { what: "Far more rejected or unanswered connections than normal (by default at least 500, spike_thresholds): scanning, or a broken service.", gen: zeek("zeek.conn") + " Zeek's connection state (S0, REJ...) shows the failures.", path: JOB, syn: syn(BASE, TAIL) },
    "a:odd-hours": { what: "The device was active in UTC hours it is never active in. Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:service-mix": { what: "One service makes up a very different share of the device's connections than normal. Low.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:silent": { what: "A device present on at least 80% of days sent no traffic in this run (off, unplugged or moved). Low.", gen: "The absence of zeek.conn records for the device from the sensor.", path: JOB, syn: syn(BASE, TAIL) },
    // lateral & exposure
    "a:segmentation": { what: "A connection between zones that your network rules do not allow (e.g. IoT to a protected zone, anything out of the DMZ, admin ports). High on admin ports.", gen: zeek("zeek.conn") + " (internal to internal connections).", path: JOB, syn: syn("extras.policy_violations checks each flow against the zones, zone roles, sensitive ports and allow rules on Endpoint policy > Network rules.", TAIL) },
    "a:internal-scan": { what: "An internal device failed to reach many internal hosts or ports: a sweep or port scan. High.", gen: zeek("zeek.conn") + " Failed = Zeek states S0, REJ, RSTOS0, SH, OTH.", path: JOB, syn: syn("Counts each source's failed internal connections against the hosts / ports thresholds.", SENS, TAIL) },
    "a:admin-access": { what: "Live: failed logins, password guessing or refused connections on admin protocols (SSH, RDP, SMB / PsExec, WMI, WinRM, VNC...) inside the LAN.", gen: "Zeek on the sensor writes zeek.conn plus protocol records with the login outcome (zeek.ssh, zeek.rdp, zeek.ntlm, zeek.kerberos, zeek.dce_rpc, zeek.smb_files); endpoints with Elastic Agent add auth.log (logs-system.auth).", path: syn(`${SO}.`, WATCH.replace("also runs", "runs")), syn: syn("High = guessing or 3+ failures then success; medium = any failed login or 5+ refused.", LIVE) },
    "a:inbound-exposure": { what: "Many more Internet sources connected in to the device than normal. High.", gen: zeek("zeek.conn") + " (inbound from public addresses).", path: JOB, syn: syn(BASE, TAIL) },
    "a:inbound-port": { what: "Live: the device answered connections from the Internet on a port it has never served.", gen: zeek("zeek.conn"), path: WATCH.replace("also runs", "runs"), syn: syn("Compared with the served-ports table in netmon.db.", LIVE) },
    "a:new-listening-port": { what: "The device started answering on a port it never served (at least 3 connections). High when Internet sources reached it.", gen: zeek("zeek.conn") + " (answered connections to the device).", path: JOB, syn: syn(BASE, TAIL) },
    // devices
    "a:new-device": { what: "An internal address / MAC Syn has never seen made connections. High when it is not in the inventory either.", gen: zeek("zeek.conn"), path: syn(WATCH, "The Correlation review job checks again against the device registry."), syn: syn("Compared with the device registry (netmon.db) and the UniFi DHCP export.", TAIL) },
    "a:new-device-dhcp": { what: "A new MAC address got a DHCP lease and is in neither the inventory nor the baseline.", gen: "The gateway hands out the lease; Zeek on the sensor sees the DHCP exchange and writes a zeek.dhcp record. " + SO + " (logs-zeek-so).", path: syn(WATCH, "The Correlation review job turns the watcher's hits in its window into findings."), syn: syn(LIVE, TAIL) },
    // DNS
    "a:dns-tunnel": { what: "A domain received many distinct, high-entropy subdomains: data hidden in DNS. High.", gen: zeek("zeek.dns"), path: syn(JOB, "The watcher also checks the last hour every event window."), syn: TAIL },
    "a:dns-tunnel-watch": { what: "Same as DNS tunnel but below the tunnel thresholds: worth watching. Medium.", gen: zeek("zeek.dns"), path: JOB, syn: TAIL },
    "a:dns-doh": { what: "The device started using DNS over HTTPS through a known DoH server, hiding its look-ups from DNS logging. Medium.", gen: "Zeek on the sensor writes zeek.conn and zeek.ssl records for the HTTPS connections to known DoH servers. " + SO + " (logs-zeek-so).", path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-dot": { what: "The device started using DNS over TLS (port 853, at least 5 connections), hiding its look-ups. Medium.", gen: zeek("zeek.conn"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-new-resolver": { what: "The device started using a DNS resolver it never used. High when the resolver is external (bypasses your DNS).", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-volume": { what: "Far more DNS queries than normal (by default at least 2,000, spike_thresholds).", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-unique-names": { what: "Far more distinct names looked up than normal (at least 300). Medium.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-long-names": { what: "Many queries of 60+ characters (by default at least 100, spike_thresholds): typical of tunnelling or tracking.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-subdomain-explosion": { what: "One domain got a burst of distinct subdomains (below the tunnel score). Medium.", gen: zeek("zeek.dns"), path: JOB, syn: TAIL },
    "a:dns-new-heavy-domain": { what: "Many queries to a domain this device never looked up before. Medium.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-new-tld": { what: "Queries in a top-level domain (.xyz, .top...) the device never used. Low.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-new-qtype": { what: "A DNS query type (TXT, NULL, ANY...) the device never used. Medium for risky types, else low.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:dns-qtype-mix": { what: "The share of a query type changed sharply. Medium for risky types, else low.", gen: zeek("zeek.dns"), path: JOB, syn: syn(BASE, TAIL) },
    "a:nxdomain-spike": { what: "Far more 'no such domain' answers than normal (at least 200): domain-generation malware or a misconfiguration. Medium.", gen: zeek("zeek.dns") + " (the answer code).", path: JOB, syn: syn(BASE, TAIL) },
    // TLS & software
    "a:new-tls-client": { what: "The device used TLS client fingerprints (JA4) it never used: new software or tampering. Medium for iot / camera / media / game, low (3+ new) for others.", gen: zeek("zeek.ssl") + " Zeek computes the JA4 fingerprint of each client hello.", path: JOB, syn: syn(BASE, TAIL) },
    "a:legacy-tls": { what: "The device used SSLv2 / SSLv3 / TLS 1.0 / 1.1. Low.", gen: zeek("zeek.ssl"), path: JOB, syn: TAIL },
    "a:expired-cert": { what: "An external server the device used presented an expired certificate. Low.", gen: "Zeek on the sensor writes zeek.ssl and zeek.x509 (certificate) records. " + SO + " (logs-zeek-so).", path: JOB, syn: TAIL },
    "a:iot-executable": { what: "An iot / camera / media / game device downloaded an executable file. High.", gen: "Zeek's file analysis on the sensor writes a zeek.file record with the MIME type (zeek.http gives the URL). " + SO + " (logs-zeek-so).", path: JOB, syn: syn("The device class's 'Behaves like' decides whether the rule applies.", TAIL) },
    "a:outdated-software": { what: "Software versions seen on the wire that are out of date. Low.", gen: "Zeek's software detection on the sensor writes zeek.software records from banners and user agents. " + SO + " (logs-zeek-so).", path: JOB, syn: "Matched against Syn's list of current versions; an inventory item (no Open events firing)." },
    "a:new-software": { what: "Software seen on the wire for this device that was never seen before. Low.", gen: "Zeek's software detection (zeek.software). " + SO + " (logs-zeek-so).", path: JOB, syn: syn(BASE, "An inventory item (no Open events firing).") },
    // endpoint
    "a:host-defend": { what: "Elastic Defend raised an alert on the host (malware, ransomware, memory threat, behaviour rule). Investigate.", gen: agent("with the Elastic Defend integration detects it on the host and writes an alert", "logs-endpoint.alerts-*"), path: syn(STREAM, "The Correlation review job reads them too."), syn: syn(LIVE, TAIL) },
    "a:host-login-src": { what: "A successful SSH or Cockpit login from a source that is not in admin_sources (Endpoint findings tab). Investigate; flagged 'Internet!' when public.", gen: agent("with the System integration reads the host's auth log (sshd, cockpit-session)", "logs-system.auth-default"), path: HOSTS, syn: syn(LIVE, TAIL) },
    "a:host-login-new": { what: "A user / source / method login combination never seen on this host. Review.", gen: agent("with the System integration reads the host's auth log", "logs-system.auth-default"), path: syn(HOSTS, "The watcher raises this one live too."), syn: syn("Compared with the host baseline (netmon.db).", TAIL) },
    "a:host-authfail": { what: "Authentication failures (PAM: ssh, sudo, su, console) at or above failure_threshold (default 8) from one source, or any from the Internet.", gen: agent("with the System integration reads the host's auth log", "logs-system.auth-default"), path: HOSTS, syn: TAIL },
    "a:host-sudo-err": { what: "sudo refused a command (wrong password, not in sudoers). Review.", gen: agent("with the System integration reads the host's auth log (sudo lines)", "logs-system.auth-default"), path: HOSTS, syn: TAIL },
    "a:host-sudo-susp": { what: "A sudo command matched suspicious_cmdline (Endpoint findings tab). Investigate.", gen: agent("with the System integration reads the host's auth log (sudo lines)", "logs-system.auth-default"), path: HOSTS, syn: syn(LIVE, TAIL) },
    "a:host-proc": { what: "A process started from a temp / hidden path, root running a binary from a user-writable path, a command line matching suspicious_cmdline, memfd (fileless) execution, or a shell / download tool started by a network or AI service. Investigate.", gen: agent("with Elastic Defend records every process start", "logs-endpoint.events.process-default"), path: HOSTS, syn: syn("Trusted tool paths and package managers on the Endpoint findings tab are skipped.", LIVE, TAIL) },
    "a:host-exec-new": { what: "An executable outside package-managed paths ran for the first time on this host. Review.", gen: agent("with Elastic Defend records every process start with its sha256", "logs-endpoint.events.process-default"), path: "hosts.py reads it in the Correlation review job only (too noisy for the live watcher).", syn: syn("Compared with the host's executable baseline once it is seeded.", TAIL) },
    "a:host-exec-sha": { what: "A known executable outside package-managed paths changed its sha256. Expected after a tool update. Review.", gen: agent("with Elastic Defend records every process start with its sha256", "logs-endpoint.events.process-default"), path: "hosts.py reads it in the Correlation review job.", syn: syn("Compared with the hash in the host baseline.", TAIL) },
    "a:host-exec-mhr": { what: "An executed binary's hash is in Team Cymru's Malware Hash Registry. Investigate.", gen: agent("with Elastic Defend records every process start with its sha256", "logs-endpoint.events.process-default"), path: "hosts.py reads it in the Correlation review job and looks up every binary outside package-managed paths in the MHR (DNS look-up, cached).", syn: TAIL },
    "a:host-file": { what: "A sensitive file (sensitive_paths: authorized_keys, sudoers, shadow, ld.so.preload, cron...) was changed by something other than a package manager. Investigate for credential / persistence files, else review.", gen: agent("with Elastic Defend records file creates / changes / deletes", "logs-endpoint.events.file-default"), path: HOSTS, syn: syn(LIVE, TAIL) },
    "a:host-syslog": { what: "A watched syslog pattern matched: OOM killer, disk or filesystem errors, hardware errors, unsigned kernel modules, segfaults, NIC flapping, SELinux denials, Elastic Agent or auditd stopped...", gen: agent("with the System integration reads the host's syslog / journal", "logs-system.syslog-default"), path: syn("Patterns marked watch come through the event stream every 15 s; the rest are checked by the Correlation review job.", "Patterns are set under syslog_patterns on the Endpoint findings tab."), syn: TAIL },
    "a:host-agent-off": { what: "The host's Elastic Agent has not checked in with Fleet for agent_stale_minutes (default 30) or is offline / in error: host down, network cut or agent killed. Investigate.", gen: "Each Elastic Agent checks in with Fleet Server on the Security Onion manager; Fleet records its status and last check-in in Elasticsearch (.fleet-agents).", path: HOSTS, syn: syn(LIVE, TAIL) },
    "a:host-agent-deg": { what: "The host's Elastic Agent reports itself unhealthy (a component failing). Review.", gen: "Elastic Agent reports component health on each Fleet check-in; Fleet stores it in .fleet-agents.", path: "hosts.py reads it in the Correlation review job only.", syn: TAIL },
    "a:host-defend-pol": { what: "Elastic Defend's policy did not apply on the host, so some protections are off. Review.", gen: agent("with Elastic Defend reports how its policy applied", "metrics-endpoint.policy-default"), path: "hosts.py reads it in the Correlation review job only.", syn: TAIL },
    "a:host-silent": { what: "The host sent no syslog this window after at least 50 lines the window before: logging stopped, agent tampered with, or host down. Investigate.", gen: agent("with the System integration ships the host's syslog", "logs-system.syslog-default"), path: HOSTS, syn: syn("Detected as an absence: Syn compares this window's count with the previous one.", LIVE, TAIL) },
  };
  window.EP_HELP = H;

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  window.epQ = (key) => (H[key] ? `<span class="ep-hq" role="button" tabindex="0" data-h="${esc(key)}" aria-label="How this works">?</span>` : "");

  let pop = null, owner = null, hideT = 0;
  const close = () => { clearTimeout(hideT); pop?.remove(); pop = null; owner?.setAttribute("aria-expanded", "false"); owner = null; };
  const later = () => { clearTimeout(hideT); hideT = setTimeout(close, 220); };
  function place() {
    if (!pop || !owner) return;
    if (!owner.isConnected) return close();
    const r = owner.getBoundingClientRect(), w = Math.min(440, innerWidth - 16);
    pop.style.width = w + "px";
    pop.style.left = Math.max(8, Math.min(r.left - 12, innerWidth - w - 8)) + "px";
    const h = pop.offsetHeight, below = r.bottom + 6;
    pop.style.top = (below + h > innerHeight - 8 && r.top - h - 6 > 8 ? r.top - h - 6 : Math.max(8, Math.min(below, innerHeight - h - 8))) + "px";
  }
  function open(el) {
    if (owner === el) return clearTimeout(hideT);
    close();
    const k = el.dataset.h, x = H[k];
    if (!x) return;
    const lab = el.previousElementSibling?.tagName === "LABEL" ? el.previousElementSibling : el.closest("label");
    const title = x.t || lab?.textContent.trim() || k;
    pop = document.createElement("div"); pop.className = "ci-pop ep-qpop"; pop.setAttribute("role", "tooltip");
    pop.innerHTML = `<div class="ci-head"><b>${esc(title)}</b>${k.startsWith("a:") ? `<span class="mono small muted">${esc(k.slice(2))}</span>` : ""}</div>`
      + [["what", "What it is"], ["gen", "What generates the event"], ["path", "How it gets to Syn"], ["syn", "What Syn does with it"]]
        .filter(([f]) => x[f]).map(([f, l]) => `<div class="ci-sec"><div class="ci-l">${l}</div><div>${esc(x[f])}</div></div>`).join("");
    pop.addEventListener("mouseenter", () => clearTimeout(hideT));
    pop.addEventListener("mouseleave", later);
    document.body.appendChild(pop);
    owner = el; el.setAttribute("aria-expanded", "true"); pop.style.maxHeight = (innerHeight - 16) + "px";
    place();
  }
  const qOf = (e) => e.target.closest?.(".ep-hq");
  document.addEventListener("mouseover", (e) => { const q = qOf(e); if (q) open(q); });
  document.addEventListener("mouseout", (e) => { const q = qOf(e); if (q && q === owner && !q.contains(e.relatedTarget)) later(); });
  document.addEventListener("focusin", (e) => { const q = qOf(e); if (q) open(q); });
  document.addEventListener("focusout", (e) => { if (qOf(e) && !pop?.contains(e.relatedTarget)) later(); });
  // a ? inside a <label> must not tick the checkbox; a tap opens / closes it on touch screens
  document.addEventListener("click", (e) => {
    const q = qOf(e);
    if (q) { e.preventDefault(); e.stopPropagation(); return owner === q && pop ? close() : open(q); }
    if (pop && !pop.contains(e.target)) close();
  }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); else if ((e.key === "Enter" || e.key === " ") && qOf(e)) { e.preventDefault(); open(qOf(e)); } });
  addEventListener("scroll", place, { passive: true, capture: true }); addEventListener("resize", place);
  addEventListener("hashchange", close);
})();
