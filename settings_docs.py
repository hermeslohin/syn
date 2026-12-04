#!/usr/bin/python3
"""Plain-language definitions for every Settings section. They are stored in each settings document as `_doc_<key>`
and shown by the Settings page as an (i) bubble next to the section / setting. `python3 settings_docs.py` writes them
into the live settings (existing text is replaced) and into the *.example.json templates."""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

DOCS = {
    "policy": {
        "zones": "Your network segments: zone name -> subnet (CIDR). Every internal IP is placed in the most specific matching zone; "
                 "traffic between zones is what segmentation checks, the zone matrix and the lateral-movement graph are built on. "
                 "An internal IP in no zone is 'internal-other'. 'Discover from UniFi' fills this from your UniFi networks.",
        "zone_roles": "What each zone is for, which drives the rules: dmz = internet-exposed (any flow from it into another zone is a high-severity violation; risk x1.3), "
                      "protected = servers/clusters/AI (IoT or camera access and unexpected cross-zone access are flagged; impact 5; risk x1.15), "
                      "mgmt = IPMI / infrastructure (impact 4), user = PCs and phones (impact 3), iot = IoT, cameras, guests (impact 2, and not allowed to reach protected zones). "
                      "Zone names are free-form; the role is what counts.",
        "device_classes": "What kind of device each one is: MAC address (preferred, survives DHCP changes) or IP -> class. Classes: the ones in Device class definitions (built in: iot, camera, media, game, personal, work, server, k8s, infra). "
                          "The class sets a device's risk impact (infra/server 5, k8s/work 4, personal 3, camera/media/game/iot 2) and drives rules: iot and camera devices must not reach protected zones or use admin ports. "
                          "A device with no class is 'unclassified' and takes its zone's impact. 'Discover from UniFi' guesses classes from UniFi fingerprints; review them.",
        "class_defs": "Device class definitions (the 'Device class definitions' card): the classes device_classes can use, and per class "
                      "which alarms it can raise. Add, rename or remove classes there; a rename updates device_classes and allow rules that "
                      "use the class, and a class still in use can only be removed by moving its devices to another class (or unclassified). "
                      "'Behaves like' picks the built-in class (iot, camera, media, game, personal, work, server, k8s, infra) whose built-in rules a "
                      "class follows: protected-zone and admin-port rules (iot, camera), executable downloads and new TLS clients (iot, camera, media, game) "
                      "and risk impact. Each class has an on/off switch per alarm (findings, live alerts, endpoint findings); off = devices of that class "
                      "never raise it. The 'unclassified' row holds the switches for devices with no class. Defaults keep the earlier behaviour: "
                      "new domain / new network / IP without ASN / new TLS server name are on for iot only, everything else is on. "
                      "Replaces new_domain_classes / new_tls_classes (read until the first edit here, then migrated). Applies from the next job run.",
        "sensitive_ports": "Admin / remote-control / lateral-movement ports (SSH 22, SMB 445, RDP 3389, databases, Docker and Kubernetes APIs...). "
                           "A successful internal connection to one of these that is not covered by an allow rule is a segmentation violation, and its severity is HIGH. "
                           "Add a port here to treat it as administrative; Syn also has a built-in list of admin ports that is always included.",
        "discovery_ports": "Ports used by normal network discovery and housekeeping (DNS 53, DHCP 67/68, NTP 123, NetBIOS 137/138, mDNS 5353, SSDP 1900, UPnP...). "
                           "Connections on these are treated as ordinary (LOW severity) and traffic from a device to its gateway (.1) on them is ignored. Add noisy discovery protocols to cut false positives.",
        "gateway_ports": "Ports clients are expected to use towards the gateway (the .1 address of a subnet): DNS, DHCP, NTP, the web UI, Tailscale/STUN. "
                         "Flows to a gateway on these ports are skipped by the segmentation check. Remove a port to start checking it.",
        "scan_thresholds": "Flags an internal device as a scanner. Within the time range being analysed (24 h for the nightly analysis), Syn counts each internal source's FAILED connections to other internal hosts "
                           "(Zeek states S0 = no reply, REJ = refused, RSTOS0, SH, OTH). A source is reported as scanning when EITHER number is reached: "
                           "hosts = distinct destination IPs it failed to reach (a sweep across many machines), or ports = distinct destination ports it failed on (a port scan of few machines). "
                           "Defaults hosts 20, ports 40. Lower = more sensitive and more false positives (discovery apps such as Sonos/Cast/printers probe many hosts); raise it if known devices keep appearing. "
                           "Gateway addresses ending in .1 are ignored. Successful connections do not count. Findings show under Posture > Scans and Network > Lateral movement."
                           " Device classes: 'classes' (a drop-down of device classes) limits the rule to devices of the ticked classes (none ticked = every device; 'unclassified' = devices with no class), and 'by_class' gives a class its own numbers (blank = the value above). Auto-tune proposes values per class override too.",
        "spike_thresholds": "Sensitivity of the 'jump above normal' findings, one row each: dns_long_names (queries with names of 60+ characters), dns_volume (DNS queries per device), signature_spike (IDS rule hit counts), fan_out (distinct internet hosts contacted) and failed_conns (rejected / unanswered connections). "
                            "Columns: min = absolute floor (the value must reach it); times_normal = it must also exceed this multiple of the device's own normal; mad_factor = and exceed normal plus this many times its usual day-to-day variation; min_days = days of history required; severity = high, medium, low or off. "
                            "Lower the numbers for more findings, raise them for fewer. Applies at the next analysis run.",
        "beacon": "How strict beacon (C2-style periodic connection) detection is. For each internal-to-internet pair (source, destination, port) Syn scores how regular the timing and sizes of its connections are (0 = random, 1 = clockwork) and how many hours of the range it covers. A pair is reported when it has at least min_conns connections, at least min_intervals gaps between them, a score of at least min_score, and activity in at least min_coverage of the hours (0.4 = 40 %). "
                  "Lower min_score / min_coverage / min_conns = more sensitive (catches slower or sloppier beacons, more false positives from update checks and chat apps); raise them to see only strong, steady beacons. unlabelled_min_score = score at which a beacon to a bare IP (no DNS name or SNI) is reported even in the first days before a baseline exists. "
                  "ignore_ports = destination ports never examined (default 3478 and 19302, STUN/WebRTC, which are periodic by design). Domains in Known benign > beacon_domains and NTP (123) are excluded afterwards. Applies at the next analysis run."
                  " Device classes: 'classes' (a drop-down of device classes) limits the rule to devices of the ticked classes (none ticked = every device; 'unclassified' = devices with no class), and 'by_class' gives a class its own numbers (blank = the value above); ignore_ports always applies to every class. Auto-tune proposes values per class override too.",
        "upload_spike": "How sensitive the 'upload-spike' finding is (a device sent unusually much data out; possible exfiltration or a backup). A device is flagged when the data it sent in the analysed range is ALL of: "
                        "at least min_mb megabytes (default 25; raise it to ignore small uploads), more than times_normal x its own normal (median of its history, default 3), and more than its normal plus mad_factor x its typical day-to-day variation (default 6; this keeps devices with naturally uneven uploads quiet). "
                        "min_days = days of history needed before judging a device (default 3). severity = high, medium, low, or off to disable the finding. "
                        "More sensitive: lower min_mb, times_normal and mad_factor. Less sensitive: raise them. Applies at the next analysis run. Hosts that legitimately back up to the cloud are better handled by raising min_mb than by turning it off."
                        " Device classes: 'classes' (a drop-down of device classes) limits the rule to devices of the ticked classes (none ticked = every device; 'unclassified' = devices with no class), and 'by_class' gives a class its own numbers (blank = the value above). Auto-tune proposes values per class override too.",
        "volume_spike": "How sensitive the 'volume-spike' finding is (a device moved unusually much data in total, sent + received, compared with its own normal; a big download, an update, a backup, a new streaming habit or a misbehaving device). A device is flagged when its total traffic in the analysed range is ALL of: at least min_mb megabytes (default 50; raise it to ignore small jumps), more than times_normal x its own normal (median of its history, default 3), and more than its normal plus mad_factor x its typical day-to-day variation (default 6; keeps devices with naturally uneven traffic quiet). min_days = days of history needed before judging a device (default 3). severity = high, medium, low, or off to disable the finding (default medium). More sensitive: lower min_mb, times_normal and mad_factor. Less sensitive: raise them. Applies at the next analysis run. Device classes: 'classes' (a drop-down of device classes) limits the rule to devices of the ticked classes (none ticked = every device; 'unclassified' = devices with no class), and 'by_class' gives a class its own numbers (blank = the value above). Auto-tune proposes values per class override too.",
        "allow": "Expected internal flows that are NOT violations, checked top to bottom. Each rule has src and dst (an IP, a zone name, a device class, or * for any), "
                 "optional ports (numbers or 'port/proto' such as 41641/udp; empty = any port) and a 'why'. "
                 "Anything on a sensitive port, from a dmz zone, from IoT/camera to a protected zone, or across zones into a protected zone that no rule allows is reported. "
                 "Add a rule when a flagged flow is legitimate; keep rules narrow (specific host and ports).",
    },
    "host_policy": {
        "admin_sources": "Machines (IP or IP prefix -> label) that are expected to log in to your hosts and administer them. "
                         "A first-seen login or failed login from a source in this list is Review; from an unlisted internal or external source it is Investigate. Put your admin workstations and jump hosts here.",
        "failure_threshold": "Number of failed logins from one internal source on one host, within the analysed window, before it is reported (default 8). "
                             "Failures from an internet address are always reported regardless of this number. Lower = more sensitive.",
        "agent_stale_minutes": "Minutes without a check-in before an Elastic Agent is reported as not checking in (default 30). "
                               "Raise it for laptops that sleep; lower it for servers you want to know about quickly.",
        "silent_min_prev": "A host is reported as 'stopped sending syslog' when it sent 0 events in this window but at least this many in the previous one (default 50). "
                           "The minimum stops hosts that are normally quiet from alerting.",
        "ack_days": "How many days an acknowledged host finding stays quiet (default 14). After that the finding comes back if the condition still exists, so accepted risks are re-reviewed.",
        "package_processes": "Process names of package managers and system updaters (apt, dnf, buildah, podman...). Executables or file changes they cause are treated as expected software installs, not suspicious activity.",
        "exec_allow_prefixes": "Path prefixes of programs that may run for the first time without a 'new executable' finding (for example your own deploy directory). Empty by default.",
        "memfd_allow": "Programs allowed to run code from anonymous memory (memfd_create), which malware uses to avoid touching disk. Browsers and some runtimes do it legitimately; list their path prefixes here.",
        "suspicious_exec_dirs": "Directories where a running program is suspicious because normal software is not installed there (/tmp, /var/tmp, /dev/shm...). Executing from one is reported as Investigate.",
        "suspicious_cmdline": "Regular expressions (case-insensitive) matched against process command lines to catch reverse shells and download-and-run one-liners (/dev/tcp/, bash -i, nc -e, base64 -d | sh...). A match is Investigate. Invalid regexes are rejected when saving.",
        "sensitive_paths": "Files whose modification should be reported (SSH authorized_keys, sudoers, passwd/shadow, cron...). Wildcard patterns, case-insensitive; * matches any characters. Changes by package managers are marked as such.",
        "syslog_patterns": "Kernel and system log messages worth alerting on. Each entry: name -> q (an Elasticsearch wildcard matched against the message, * = anything), sev (Investigate or Review) and watch (true = also checked by the 15-minute watcher, not only the nightly run). Add a pattern to catch a message you care about.",
        "net_suspicious_ports": "Outbound connections to the internet on these ports (common backdoor, IRC, Tor and C2 ports such as 4444, 6667, 9001, 31337) are reported as Investigate.",
        "net_quiet_procs": "Programs whose connections to new destinations are not reported (browsers and updaters talk to constantly changing CDN addresses). Path prefixes. Shells, interpreters and temp-path binaries reaching the internet are still always reported.",
        "net_interpreter_ok": "Per host: interpreter programs (python, node...) whose internet web traffic is expected on that host, so 'interpreter opened an internet connection' is not raised. Format: host -> list of executable path prefixes. Empty = none expected.",
        "trusted_tool_paths": "Glob patterns for known tools installed in hidden directories (Hermes, LM Studio...). They skip the temp/hidden-path and interpreter-to-internet rules but are still covered by command-line, new-executable, hash-change and threat-feed rules.",
        "trusted_script_dirs": "Glob patterns for working directories / script paths of your own automation. Network events from processes running there are dropped from host network analysis, so Syn's own collectors do not raise alerts.",
        "service_parents": "Regular expressions for executables of network or AI services (web servers, databases, inference APIs). If such a program starts a shell or downloader (see service_child_suspicious), that is Investigate: the main sign of an exploited service.",
        "service_child_suspicious": "One regular expression naming child programs that a service should never start: shells, curl/wget, netcat, socat, telnet, base64... Used with service_parents.",
        "package_managed_prefixes": "Directories whose contents are owned by the OS package manager (/usr/bin, /usr/sbin, /lib...). An executable outside them is 'unmanaged'; a changed file inside them without a package update is suspicious.",
        "osquery": "Rules for the osquery host-posture pack: package_managed_prefixes, max_uptime_days (flag hosts that have not rebooted for kernel updates, default 45), risky_exposed_ports (port -> why it is risky when listening on the LAN), sysctl_expect (kernel setting -> accepted values, severity and reason), host_exceptions (host -> {posture item: reason} to accept a known risk) and the ld_preload_allow / nopasswd_allow / deleted_allow lists of accepted items.",
        "k8s": "Kubernetes checks (Devices > Kubernetes, nightly report and 15-minute watcher; data from Security Onion only). "
               "signal_exempt: namespace -> {kinds, reason} for apps whose container logs legitimately contain attack or malware text "
               "(threat-intel platforms, scanners); kinds are cmd, miner, webattack, secret, authfail, denied, tls, crash or * for all. "
               "Exempt hits stay visible on the page but raise no finding. exec_alert: pod exec/attach/port-forward requests to the API "
               "server in one window that raise a finding (default 1). deny_alert: 401/403 API server responses in one window (default 20). "
               "cis_accept: CIS benchmark id -> reason, for a failed check you accept (shown as accepted, no finding). "
               "cis_skip_namespaces: namespaces left out of the CIS workload checks (default kube-system, kube-public, kube-node-lease).",
        "endpoint_ips": "Maps an endpoint (Elastic Agent) host name to its LAN IP so host findings are tied to the right device for per-device alert subscriptions, risk scoring and the network map.",
    },
    "known_benign": {
        "signatures": "Suricata alert names (substring match) you have judged harmless in your network, with the reason. They are shown as noise, not signal, in reports and the AI review. Only add a signature after you know exactly what generates it.",
        "names": "Labels for IP addresses that are not in your DHCP inventory (gateways, VIPs, appliances), so they show a name instead of a bare address.",
        "dns_domains": "Registered domains cleared of DNS-tunnelling suspicion (high-volume, high-entropy lookups that are legitimate, such as security products and reverse DNS). They are excluded from tunnel alarms.",
        "beacon_domains": "Registered domains whose regular check-ins are expected (NTP, Apple, cloud IoT vendors, DNS-over-HTTPS). They are excluded from beaconing / C2 alarms. Subdomains match.",
    },
    "site": {
        "site_name": "Display name for this network, used in titles and reports.",
        "own_domains": "Domains you own (home.lan, example.com). Used to recognise your own names in DNS and certificates and by the push guard that blocks publishing them.",
        "internal_cidr": "Your whole internal address range (a CIDR such as a /16 or /8 private range). Used in Elasticsearch queries to select internal-to-internal traffic. It must contain every zone.",
        "internal_prefixes": "Address prefixes that count as internal (for example the first two octets plus a dot). Any IP starting with one is internal; others are internet. 'Discover from UniFi' fills them from your subnets. Wrong prefixes make internal traffic look external.",
        "es_url": "Elasticsearch (Security Onion) URL that Syn queries, for example https://sensor.example.lan:9200. Credentials are set under More > Configuration.",
        "sensor_ip": "IP of the Security Onion / network sensor. It sees all traffic, so it is treated as infrastructure and excluded from some detections.",
        "self_ip": "IP of the machine running netmon. Its own traffic (feeds, API calls) is expected and not reported.",
        "self_host": "Host name of the machine running netmon. Used to recognise its own events.",
        "gateway_name": "Display name of your router/firewall gateway.",
        "gateway_dns_ip": "The gateway's DNS address. DNS that bypasses it (clients using a public resolver directly) is flagged, and the fix text names this address.",
        "unifi_console_ip": "LAN IP of the UniFi console. Syn reaches UniFi through the cloud API; this is for display and pivot links.",
        "home_wan": "Your home public IP. UniFi admin access from it, from internal addresses and from the VPN is expected; any other source is an alert.",
        "vpn_prefixes": "Address prefixes handed to VPN clients (for example '192.168.2.'). Admin access from them counts as expected.",
        "honeypot_ips": "IPs of decoy hosts. Any connection to one is suspicious because nothing legitimate uses it.",
        "admin_workstations": "Free text naming your admin machines. It is inserted into advice such as 'restrict SSH to <these> with a firewall rule'.",
        "host_ips": "Endpoint host name -> IP, so Elastic Agent hosts without a device IP are tied to the right address for risk scoring. Changes need a dashboard restart.",
        "display_names": "IP -> friendly name shown instead of the DHCP name or the bare address (IP -> kube-1).",
        "crown_jewels": "IP -> reason for your most important systems. They get the maximum impact (5) in risk scoring, so any weakness on them ranks highest. Changes need a dashboard restart.",
        "game_ports": "Port -> name of game servers you run (25565 -> minecraft). Used to label that traffic as expected rather than unknown.",
        "vapid_contact": "Contact (mailto:you@example.com) sent to browser push services with web-push notifications. Not shown to anyone else.",
        "github_user": "GitHub user that ship.sh pushes to, and that the push guard refuses to leak into other places. Only needed if you publish a fork.",
        "github_repo": "GitHub repository (user/name) that ship.sh pushes to. Only needed if you publish a fork.",
        "image_repo": "Container registry path for the dashboard image (ghcr.io/user/netmon-dashboard). Only needed if you publish images.",
        "sensitive_terms": "Words that must never appear in the public repository (your names, hosts, domains). repo_guard.py blocks a commit or push that contains one.",
        "kibana_url": "Kibana base URL. When set, the dashboard shows a magnifier button that opens the matching search in Kibana. Empty hides the buttons.",
        "kibana_data_view": "Kibana Discover data view id used by those links (default logs-*).",
        "unifi_web_url": "Base URL of the UniFi Network web app, for pivot links from a client or event straight into UniFi.",
        "unifi_paths": "Label -> page path under unifi_web_url for the UniFi pivot links (for example 'Flows' -> 'insights/flows').",
        "event_window_minutes": "Event window in minutes (2-120, default 5). One setting for three things: (1) correlation - two events only "
                                "become a candidate link when they happened at most this far apart; (2) review coverage - each review job run "
                                "collects everything that arrived since the previous run plus one window before it, so nothing falls between "
                                "runs; (3) settle wait - the event reviewer labels a correlated group once, when its newest event is this old "
                                "(plus 5 min for late log arrivals) and none of its links is still undecided. Until then the group's events "
                                "show 'Pending review' with the time it settles. Applies within seconds, no restart.",
        "push_wait_for_ai": "Wait for AI verdict before phone alerts (default on). An urgent alarm reaches phones only once the event "
                            "reviewer has labelled its correlated group, and the notification carries the verdict, its reason and the "
                            "group size. Expected or benign alarms that pass every auto-close guard rail are not pushed at all (still on "
                            "the dashboard, logged as 'push suppressed'). Suspicious, malicious and unknown verdicts always push. Off = "
                            "every alarm is pushed at once, as before.",
        "push_hold_max_minutes": "Longest an urgent alarm waits for the AI verdict before it is pushed anyway, marked 'AI review "
                                 "unavailable' (0 = auto: event window + 5 min; 1-240). It is also pushed at once when the event "
                                 "reviewer is off or failing, or the event is Not reviewed.",
        "min_indicators": "Who is told what: indicators needed for high confidence (1-5, default 2). The event reviewer lists each "
                          "independent piece of evidence behind its label; a suspicious label with fewer than this many, all "
                          "pointing to the same issue, keeps at most few_indicators_max_confidence. Users also need this many "
                          "before an alarm reaches them, and 'stop using this device' needs it too. Defenders see every event.",
        "few_indicators_max_confidence": "Who is told what: highest confidence a suspicious label may have with fewer than "
                                         "min_indicators indicators (0-1, default 0.7). Defenders and admins still see it.",
        "user_alert_min_confidence": "Who is told what: a User (family member) gets an alarm on the Alerts page or phone only "
                                     "when the final verdict is suspicious with at least this confidence (0-1, default 0.8) "
                                     "and min_indicators indicators, or a person marked it suspicious. Lower ones stay with "
                                     "admins and defenders.",
        "stop_device_min_confidence": "Who is told what: the advice says 'stop using this device' only when the verdict is "
                                      "suspicious with at least this confidence and min_indicators indicators (0.5-1, default "
                                      "1.0 = 100% sure); otherwise it picks a milder action. Changing it rewrites the advice.",
        "baseline_alerts_to_users": "Who is told what: send baseline-finding alarms (a device's last 24 h against its "
                                    "~30-day history) to Users (default off = admins and defenders only).",
    },
}


def write_all():
    import store
    out = {}
    for doc, m in DOCS.items():
        d = store.cfg_load(doc)
        n = 0
        for k, t in m.items():
            if k in d:  # only document settings that exist, so the page never shows an orphan note
                d["_doc_" + k] = t
                n += 1
        store.cfg_save(doc, d)
        out[doc] = n
        ex = os.path.join(HERE, {"policy": "policy.example.json", "host_policy": "host_policy.example.json",
                                 "known_benign": "known_benign.example.json", "site": "site.example.json"}[doc])
        if os.path.exists(ex):
            e = json.load(open(ex))
            for k, t in m.items():
                if k in e:
                    e["_doc_" + k] = t
            json.dump(e, open(ex, "w"), indent=1)
    return out


if __name__ == "__main__":
    print(write_all())
