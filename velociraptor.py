#!/usr/bin/python3
"""Velociraptor host look-ups for the event reviewer (host_broker.py POST /velociraptor; stdlib only, runs on the host).

Velociraptor (an endpoint agent with a server) can tell what is going on on a host right now: running processes, open
sockets with the program behind them, accounts, logins, services, scheduled jobs. When Configuration > Integrations >
Velociraptor is enabled and AI pipeline configuration > Event reviewer look-ups > "Velociraptor host look-ups" is on, the
Velociraptor planner model picks, for the hosts an event names, which of the ALLOWED artifacts below to collect; this
module runs them through the Velociraptor API and turns the rows into short text for the planner and the reviewer.

Safety:
- Only the read-only artifacts in ARTIFACTS can be collected. The model names an artifact and may set only the
  parameters in PARAMS (a path / registry glob, a time window, a filter regex), each validated by _param(); FORCED
  values always win (no uploads, no YARA, hashes on). It never writes VQL (no shell, no file contents, no uploads).
  Autoruns runs the Sysinternals autoruns tool that Velociraptor ships (read-only listing).
- Client ids are checked against the server's own client list; values reach VQL only as --env variables.
- The API client certificate (Configuration > Integrations > Velociraptor) is written to a 0600 temp file for each
  call and deleted afterwards. The Velociraptor binary runs with a timeout.
"""
import ipaddress
import json
import os
import pwd
import re
import subprocess  # noqa: S404 - runs the Velociraptor binary with an argument list (no shell)
import tempfile
import threading
import time

def _bin():
    """Fixed binary path (never from the environment): ~/.local/lib/syn/velociraptor of the user running the host broker.
    Resolved on use, so importing this module works where the uid has no passwd entry (the dashboard container)."""
    return os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".local", "lib", "syn", "velociraptor")
CLIENT_ID = re.compile(r"^C\.[0-9a-f]{16}$")
FLOW_ID = re.compile(r"^F\.[0-9A-Z]{8,20}$")
CLIENTS_TTL = 600        # client list (host names, addresses) cached 10 min
RESULT_TTL = 600         # the same host + artifact within 10 min is answered from the cache
TTL_SHORT = {"Custom.Syn.Linux.LoggedInUsers": 60, "Custom.Syn.Windows.LoggedInUsers": 60}  # "right now" answers: at most a minute old
WAIT_S = 140             # longest wait for one collection (the client gives up at 120 s)
TEXT_CAP = 3000          # characters of text per artifact handed to the models
MAX_ARTS = 4             # artifacts per host per event
ONLINE_S = 600           # a client not seen for longer is not running Velociraptor (stopped / uninstalled): never collected from

# name -> (what it shows, operating system, sources to read (None = the artifact itself), preferred columns)
ARTIFACTS = {
    "Generic.Client.Info": ("host identity: OS, version, kernel, uptime", "any", ["BasicInformation"],
                            ["Hostname", "Platform", "PlatformVersion", "KernelVersion", "Architecture", "Fqdn"]),
    "Generic.Network.InterfaceAddresses": ("network interfaces and addresses", "any", None, ["Name", "IP", "Flags"]),
    # ---- Linux
    "Linux.Sys.Pslist": ("running processes: pid, parent pid, user, command line", "linux", None,
                         ["Pid", "Ppid", "Username", "Name", "CommandLine", "CreateTime"]),
    "Linux.Network.NetstatEnriched": ("open sockets (listening and connected) with the owning process and its command line", "linux", None,
                                      ["Laddr", "Lport", "Raddr", "Rport", "Status", "Pid", "ProcInfo.Name", "ProcInfo.Username", "ProcInfo.CommandLine"]),
    "Linux.Network.Netstat": ("listening ports only (TCP / UDP, IPv4 / IPv6) with the owning process", "linux", ["TCP4", "TCP6", "UDP4", "UDP6"],
                              ["LocalAddr", "LocalPort", "State", "ProcessInfo.Pid", "ProcessInfo.CommandLine", "uid"]),
    "Custom.Syn.Linux.LoggedInUsers": ("who is logged in right now: live sessions (utmp + SSH processes) with user, terminal, "
                                       "from where, since when", "linux", None, ["User", "Terminal", "FromHost", "FromIP", "Since", "Pid", "Source"]),
    "Linux.Sys.Users": ("local accounts (passwd): user, uid, home, shell", "linux", None, ["User", "Uid", "Gid", "Homedir", "Shell"]),
    "Linux.Users.InteractiveUsers": ("accounts that can log in interactively", "linux", None, ["User", "Uid", "Homedir", "Shell"]),
    "Linux.Sys.LastUserLogin": ("logins recorded in wtmp: user, from where, terminal (newest first)", "linux", None,
                                ["login_User", "login_Host", "login_Terminal", "login_Type", "login_time", "logout_time"]),
    "Linux.Syslog.SSHLogin": ("SSH logins from the auth logs: user, source address, result (newest first)", "linux", None, None),
    "Linux.Sys.Services": ("systemd services and their state", "linux", None, ["Unit", "Active", "Sub", "Description"]),
    "Linux.Sys.Crontab": ("scheduled jobs (crontab entries)", "linux", ["CronTabs"],
                          ["User", "Minute", "Hour", "DayOfMonth", "Month", "DayOfWeek", "Command", "Path"]),
    "Linux.Sysinternals.Autoruns": ("autoruns: everything that starts automatically (boot, logon, services, timers, cron, hijacks) "
                                    "with file timestamps and SHA256", "linux", None,
                                    ["Category", "Status", "Name", "Command", "ImagePath", "Location", "Timestamp", "SHA256", "Principal"]),
    "Linux.Forensics.Journal": ("system journal (event log) entries in a time window, optionally only one program or matching a pattern",
                                "linux", None, ["System.Timestamp", "System._SYSTEMD_UNIT", "System._COMM", "System._PID", "System._UID",
                                                "EventData.SYSLOG_IDENTIFIER", "EventData.MESSAGE"]),
    "Linux.Search.FileFinder": ("files matching a path glob: size, mode, modified / accessed / changed / born times and MD5 / SHA1 / SHA256",
                                "linux", None, ["OSPath", "Size", "Mode", "MTime", "ATime", "CTime", "BTime", "Hash.SHA256", "Hash.MD5"]),
    "Linux.Mounts": ("mounted file systems", "linux", None, ["Device", "Mount", "FSType", "Options"]),
    "Linux.Proc.Arp": ("ARP table: neighbours this host talked to", "linux", None, ["IP_address", "HW_address", "Device"]),
    # ---- Windows
    "Windows.System.Pslist": ("running processes", "windows", None, ["Pid", "Ppid", "Username", "Name", "CommandLine", "CreateTime"]),
    "Windows.Network.Netstat": ("open sockets (listening and connected) with the owning process", "windows", None,
                                ["Pid", "Name", "Family", "Type", "Status", "Laddr.IP", "Laddr.Port", "Raddr.IP", "Raddr.Port", "Timestamp"]),
    "Windows.Network.ListeningPorts": ("listening ports with the owning process", "windows", None, None),
    "Windows.System.DNSCache": ("the Windows DNS client cache: names this host resolved recently and their answers", "windows", None, None),
    "Custom.Syn.Windows.LoggedInUsers": ("who is logged in right now: interactive desktop sessions (console / RDP) with user and since when",
                                         "windows", None, ["User", "Since", "Pid", "Source"]),
    "Windows.Sys.Users": ("local accounts", "windows", None, None),
    "Windows.System.Services": ("services", "windows", None, ["Name", "DisplayName", "State", "StartMode", "PathName", "UserAccount"]),
    "Windows.Sys.StartupItems": ("programs started at boot / logon (Run keys, startup folders)", "windows", None, None),
    "Windows.System.TaskScheduler": ("scheduled tasks: name, command, arguments, user, triggers", "windows", ["Analysis"], None),
    "Windows.Sysinternals.Autoruns": ("Sysinternals autoruns: every autostart location (services, drivers, Run keys, tasks, WMI, "
                                      "Winlogon, LSA ...) with signer, file time and hashes", "windows", None,
                                      ["Category", "Entry", "Enabled", "Image Path", "Launch String", "Signer", "Time", "SHA-256", "Profile"]),
    "Windows.EventLogs.EvtxHunter": ("Windows event logs in a time window, filtered by channel, event id, provider or a pattern",
                                     "windows", None, ["EventTime", "Channel", "EventID", "Provider", "Computer", "UserSID", "Username", "Message"]),
    "Windows.Search.FileFinder": ("files matching a path glob: size, modified / accessed / changed / born times and hashes", "windows", None,
                                  ["OSPath", "Size", "Mode", "MTime", "ATime", "CTime", "BTime", "Hash.SHA256", "Hash.MD5"]),
    "Custom.Syn.Windows.RegistryKey": ("registry keys and values matching a key glob (read-only): type, data, last write time", "windows", None,
                                       ["Key", "Name", "IsKey", "Type", "Value", "LastWrite"]),
    # ---- macOS
    "MacOS.Sys.Pslist": ("running processes", "darwin", None, None),
    "MacOS.Network.Netstat": ("open sockets", "darwin", None, None),
    "MacOS.System.Users": ("local accounts", "darwin", None, None),
    "MacOS.Search.FileFinder": ("files matching a path glob: size, times and hashes", "darwin", None,
                                ["OSPath", "Size", "Mode", "MTime", "ATime", "CTime", "BTime", "Hash.SHA256", "Hash.MD5"]),
}
# Parameters a caller may set: artifact -> {parameter: kind}. Anything else is refused. Kinds are validated in _param().
# The *Regex filters are the artifacts' own: the host only returns matching rows, so a big list is not cut down to its first rows.
_NET_FILTERS = {"IPRegex": "regex", "PortRegex": "regex", "ProcessNameRegex": "regex", "UsernameRegex": "regex",
                "ConnectionStatusRegex": "regex", "ProcessPathRegex": "regex", "CommandLineRegex": "regex"}
PARAMS = {
    "Linux.Sys.Pslist": {"processRegex": "regex"},
    "MacOS.Sys.Pslist": {"processRegex": "regex"},
    "Windows.System.Pslist": {"ProcessRegex": "regex", "PidRegex": "regex", "ExePathRegex": "regex", "CommandLineRegex": "regex",
                              "UsernameRegex": "regex"},
    "Linux.Network.NetstatEnriched": _NET_FILTERS,
    "MacOS.Network.Netstat": _NET_FILTERS,
    "Windows.System.Services": {"NameRegex": "regex", "DisplayNameRegex": "regex", "PathNameRegex": "regex"},
    "Linux.Search.FileFinder": {"SearchFilesGlob": "path", "MoreRecentThan": "ftime", "ModifiedBefore": "ftime", "ExcludePathRegex": "regex"},
    "MacOS.Search.FileFinder": {"SearchFilesGlob": "path", "MoreRecentThan": "ftime", "ModifiedBefore": "ftime"},
    "Windows.Search.FileFinder": {"Glob": "winpath", "MoreRecentThan": "ftime", "ModifiedBefore": "ftime"},
    "Custom.Syn.Windows.RegistryKey": {"KeyGlob": "regkey"},
    "Linux.Forensics.Journal": {"DateAfter": "time", "DateBefore": "time", "IdentifierRegex": "regex", "IocRegex": "regex"},
    "Windows.EventLogs.EvtxHunter": {"DateAfter": "time", "DateBefore": "time", "ChannelRegex": "regex", "IdRegex": "regex",
                                     "ProviderRegex": "regex", "IocRegex": "regex", "WhitelistRegex": "regex"},
    "Windows.System.TaskScheduler": {"Username": "regex"},
    "Linux.Sysinternals.Autoruns": {"Categories": "autoruns_cats"},
}
AUTORUNS_CATS = ("Logon", "Services", "ScheduledTasks", "Boot", "Hijacks", "Loader", "Network", "Browser", "DeviceMount", "Applications")
REQUIRED = {"Linux.Search.FileFinder": "SearchFilesGlob", "MacOS.Search.FileFinder": "SearchFilesGlob",
            "Windows.Search.FileFinder": "Glob", "Custom.Syn.Windows.RegistryKey": "KeyGlob"}
# Always set, whatever the caller asks: nothing is uploaded, no YARA, hashes on, listening sockets only, logs bounded in time.
FORCED = {
    "Linux.Search.FileFinder": {"Calculate_Hash": "Y", "Upload_File": "N", "YaraRule": "", "LocalFilesystemOnly": "Y", "DoNotFollowSymlinks": "Y"},
    "MacOS.Search.FileFinder": {"Calculate_Hash": "Y", "Upload_File": "N", "YaraRule": "", "Fetch_Xattr": "N", "DoNotFollowSymlinks": "Y"},
    "Windows.Search.FileFinder": {"Calculate_Hash": "Y", "Upload_File": "N", "YaraRule": "", "MaxFileSize": "268435456"},
    "Linux.Network.Netstat": {"StateRegex": "LISTEN|^07$|Listening"},
    "Linux.Forensics.Journal": {"AlsoUpload": "N"},
    "Linux.Sysinternals.Autoruns": {"CalculateHashes": "Y"},
    "Windows.System.TaskScheduler": {"AlsoUpload": "N", "UploadCommands": "N"},
    "Windows.Sys.StartupItems": {"AlsoUpload": "N"},
}
# Row filters every artifact takes, applied by Syn to the collected rows (all columns, case-insensitive) before they are
# summarised: RowMatch keeps only matching rows, RowExclude drops matching rows. Never sent to the host.
ROW_FILTERS = {"RowMatch": "regex", "RowExclude": "regex"}
TIME_DEFAULT = {"Linux.Forensics.Journal": "DateAfter", "Windows.EventLogs.EvtxHunter": "DateAfter"}  # unset -> the last 24 h
LOG_MAX_DAYS = 30        # a time parameter may reach back at most this far
PARAM_HELP = {"path": "absolute path glob, first folder literal (e.g. /etc/ssh/*, /home/*/.ssh/authorized_keys, /tmp/**)",
              "winpath": "absolute Windows path glob, first folder literal (e.g. C:\\Users\\*\\Downloads\\*.exe)",
              "regkey": "registry key glob under HKEY_LOCAL_MACHINE or HKEY_USERS (e.g. HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\*)",
              "ftime": "time: ISO 8601 (2026-12-07T15:00:00Z) or relative (30m, 24h, 7d, 365d)",
              "time": f"time: ISO 8601 (2026-12-07T15:00:00Z) or relative (30m, 24h, 7d), at most {LOG_MAX_DAYS} days back",
              "regex": "regular expression, at most 200 characters",
              "autoruns_cats": "comma list of categories to read instead of all of them (all can pass 5000 rows and be cancelled): "
                               + ", ".join(AUTORUNS_CATS)}
# noisy columns never sent to a model (unless an artifact asks for them in its preferred columns)
_DROP = re.compile(r"(?i)^(hash|md5|sha1|sha256|times|memoryinfo|childrentree|callchain|_.*|fqdn_?|osp?ath_?|endtime|hwm|.*Mask)$")
_GLOB_META = re.compile(r"[*?\[{]")
_CTRL = re.compile(r"[\x00-\x1f\x7f`]")
_REL = re.compile(r"^(\d{1,5})\s*([mhd])$", re.I)
_LINUX_DENY = ("/proc", "/sys", "/dev", "/run/user")


def _time(v, max_days=LOG_MAX_DAYS):
    """ISO 8601 or relative (30m / 24h / 7d) -> ISO UTC, at most max_days back (log windows), not in the future."""
    import datetime as dt
    v = str(v).strip()
    now = dt.datetime.now(dt.timezone.utc)
    m = _REL.match(v)
    if m:
        t = now - dt.timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[m.group(2).lower()]: int(m.group(1))})
    else:
        try:
            t = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"bad time {v[:40]!r}: use ISO 8601 or 30m / 24h / 7d") from None
        if t.tzinfo is None:
            t = t.replace(tzinfo=dt.timezone.utc)
    if max_days and t < now - dt.timedelta(days=max_days):
        raise ValueError(f"time {v[:40]!r} is more than {max_days} days back (log windows are capped)")
    return min(t, now).strftime("%Y-%m-%dT%H:%M:%SZ")


def _first_literal(parts, what):
    if not parts or not parts[0] or _GLOB_META.search(parts[0]):
        raise ValueError(f"{what}: the first folder must be literal (no wildcard), so a look-up cannot walk the whole disk")
    if any(p == ".." for p in parts):
        raise ValueError(f"{what}: '..' is not allowed")


def _param(kind, v):
    """Validate one caller-supplied parameter value -> the value to send."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        v = str(v)
    if not isinstance(v, str):
        raise ValueError("parameter values must be strings")
    v = v.strip()
    if not v or len(v) > 300 or _CTRL.search(v):
        raise ValueError("parameter value empty, too long or with control characters")
    if kind == "time":
        return _time(v)
    if kind == "autoruns_cats":
        cats = {c.strip().lower() for c in v.split(",") if c.strip()}
        bad = cats - {c.lower() for c in AUTORUNS_CATS}
        if not cats or bad:
            raise ValueError(f"unknown autoruns categories {sorted(bad)} (allowed: {', '.join(AUTORUNS_CATS)})")
        return ",".join(c for c in AUTORUNS_CATS if c.lower() in cats)
    if kind == "ftime":
        return _time(v, max_days=0)
    if kind == "regex":
        if len(v) > 200:
            raise ValueError("regex longer than 200 characters")
        try:
            re.compile(v)
        except re.error as e:
            raise ValueError(f"bad regex: {e}") from None
        return v
    if kind == "path":
        if not v.startswith("/") or v.count("**") > 1:
            raise ValueError("path glob must be absolute (start with /) with at most one **")
        if any(v == d or v.startswith(d + "/") for d in _LINUX_DENY):
            raise ValueError("/proc, /sys, /dev and /run/user are not searched")
        _first_literal(v.strip("/").split("/"), "path glob")
        return v
    if kind == "winpath":
        if not re.match(r"^[A-Za-z]:[\\/]", v) or v.count("**") > 1:
            raise ValueError("Windows path glob must start with a drive (C:\\...) with at most one **")
        _first_literal(re.split(r"[\\/]+", v[3:]), "path glob")
        return v
    if kind == "regkey":
        v = re.sub(r"^HKLM(?=\\)", "HKEY_LOCAL_MACHINE", re.sub(r"^HKU(?=\\)", "HKEY_USERS", v))
        parts = v.split("\\")
        if parts[0] not in ("HKEY_LOCAL_MACHINE", "HKEY_USERS") or v.count("**") > 1:
            raise ValueError("registry glob must start with HKEY_LOCAL_MACHINE\\ or HKEY_USERS\\ with at most one **")
        _first_literal(parts[1:], "registry glob")
        return v
    raise ValueError("unknown parameter kind")


def normalize(item):
    """One requested artifact -> (name, {param: value}) with caller values validated, defaults and forced values applied.
    item: "Name" | {"name"|"artifact": "Name", "params": {..} | [{"name":, "value":}, ..]}"""
    if isinstance(item, str):
        name, raw = item, {}
    elif isinstance(item, dict):
        name, raw = str(item.get("name") or item.get("artifact") or ""), item.get("params") or {}
        if isinstance(raw, list):
            raw = {str(x.get("name")): x.get("value") for x in raw if isinstance(x, dict)}
        if not isinstance(raw, dict):
            raise ValueError("params must be an object")
    else:
        raise ValueError("bad artifact request")
    if name not in ARTIFACTS:
        raise ValueError(f"artifact {name[:80]!r} is not on the allowed list")
    if name in disabled():
        raise ValueError(f"{name} is switched off (Configuration > Integrations > Velociraptor)")
    allowed = {**PARAMS.get(name, {}), **ROW_FILTERS}
    out = {}
    for k, v in raw.items():
        if v in (None, ""):
            continue
        if k not in allowed:
            raise ValueError(f"{name}: parameter {k[:40]!r} cannot be set" + (f" (allowed: {', '.join(allowed)})" if allowed else " (no parameters)"))
        out[k] = _param(allowed[k], v)
    if name in REQUIRED and REQUIRED[name] not in out:
        raise ValueError(f"{name} needs {REQUIRED[name]} ({PARAM_HELP[allowed[REQUIRED[name]]]})")
    if name in TIME_DEFAULT and TIME_DEFAULT[name] not in out:
        out[TIME_DEFAULT[name]] = _time("24h")
    out.update(FORCED.get(name, {}))
    if "Categories" in out:  # the artifact takes one switch per category, and All overrides them
        out.update({"All": "N", **{c: "Y" for c in out.pop("Categories").split(",")}})
    return name, out


_lock = threading.Lock()
_clients = {"t": 0, "v": None}
_results = {}  # (client_id, artifact) -> (time, entry)


def disabled():
    """Queries an admin switched off (Configuration > Integrations > Velociraptor, per-query switches)."""
    try:
        import integrations
        return set(integrations.velociraptor().get("disabled") or [])
    except Exception:  # noqa: BLE001 - no settings store: nothing switched off
        return set()


def artifacts_for(os_name):
    """Allowed, switched-on artifact names for one operating system (linux / windows / darwin)."""
    os_name = (os_name or "").lower()
    off = disabled()
    return [n for n, a in ARTIFACTS.items() if a[1] in ("any", os_name) and n not in off]


def catalog(os_name=None):
    """[{name, what, params}] for the planner prompt and the chat tool."""
    names = artifacts_for(os_name) if os_name else [n for n in ARTIFACTS if n not in disabled()]
    out = []
    for n in names:
        ps = {**PARAMS.get(n, {}), **ROW_FILTERS}
        out.append({"name": n, "what": ARTIFACTS[n][0],
                    "params": {k: ("REQUIRED " if REQUIRED.get(n) == k else "") + PARAM_HELP[t] for k, t in ps.items()}})
    return out


_SHORT = {"regex": "regex", "path": "path glob", "winpath": "path glob", "regkey": "key glob", "ftime": "time", "time": "time", "autoruns_cats": "categories"}
# Artifacts that return long lists: the planner must narrow them (host-side *Regex / glob / categories, else RowMatch)
LONG = {"Linux.Sys.Pslist", "Linux.Network.NetstatEnriched", "Linux.Network.Netstat", "Linux.Sys.Services", "Linux.Sys.Crontab",
        "Linux.Sysinternals.Autoruns", "Linux.Forensics.Journal", "Linux.Sys.LastUserLogin", "Linux.Syslog.SSHLogin", "Linux.Sys.Users",
        "Windows.System.Pslist", "Windows.Network.Netstat", "Windows.Network.ListeningPorts", "Windows.System.DNSCache",
        "Windows.System.Services", "Windows.Sys.StartupItems", "Windows.System.TaskScheduler", "Windows.Sysinternals.Autoruns",
        "Windows.EventLogs.EvtxHunter", "MacOS.Sys.Pslist", "MacOS.Network.Netstat", "MacOS.System.Users"}


def catalog_brief(os_name):
    """Compact catalog for the planner prompt: one short line per artifact, host-side params with a one-word type
    (RowMatch / RowExclude, which every artifact takes, are explained once in the prompt). LONG ones are marked."""
    lines = []
    for n in artifacts_for(os_name):
        ps = PARAMS.get(n, {})
        p = " [" + ", ".join(("*" if REQUIRED.get(n) == k else "") + f"{k}:{_SHORT.get(t, t)}" for k, t in ps.items()) + "]" if ps else ""
        lines.append(f'{n}{" (LONG)" if n in LONG else ""} - {ARTIFACTS[n][0]}{p}')
    return lines


def catalog_text(os_name):
    """One line per artifact for a model prompt, with its parameters."""
    lines = []
    for a in catalog(os_name):
        p = "; params: " + ", ".join(f"{k} = {h}" for k, h in a["params"].items()) if a["params"] else ""
        lines.append(f'{a["name"]} = {a["what"]}{p}')
    return lines


def _api_config():
    import integrations
    v = integrations.velociraptor()
    if not v["usable"]:
        raise ValueError("Velociraptor is not enabled (Configuration > Integrations > Velociraptor)")
    return v["api_config"]


def query(vql, env=None, api_config=None, timeout=60):
    """Run one VQL query through the Velociraptor API -> list of rows. env values are passed as VQL variables."""
    exe = _bin()
    if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
        raise RuntimeError(f"Velociraptor binary not found at {exe}")
    cfg = api_config if api_config is not None else _api_config()
    d = f"/run/user/{os.getuid()}"  # per-user tmpfs (0700); never a path taken from the environment
    d = d if os.path.isdir(d) else None
    fd, path = tempfile.mkstemp(prefix="syn-vr-", suffix=".yaml", dir=d)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(cfg)
        cmd = [exe, "--nobanner", "--api_config", path, "query", "--format", "json"]
        for k, v in (env or {}).items():
            cmd += ["--env", f"{k}={v}"]
        cmd.append(vql)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603 - fixed binary, argument list
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    out = (p.stdout or "").strip()
    if p.returncode != 0 or not out.startswith("["):
        err = " ".join(l for l in (p.stderr or "").splitlines() if "error" in l.lower() or "rpc" in l.lower())[-300:]
        raise RuntimeError(f"Velociraptor query failed: {err or (p.stderr or out)[-300:] or 'no output'}")
    return _arrays(out)


def _arrays(out):
    """`velociraptor query --format json` prints one JSON array per result batch: concatenate them."""
    rows, dec, i = [], json.JSONDecoder(), 0
    while i < len(out):
        while i < len(out) and out[i] in " \t\r\n":
            i += 1
        if i >= len(out):
            break
        part, i = dec.raw_decode(out, i)
        rows.extend(part if isinstance(part, list) else [part])
    return rows


def _usable_ips(ips):
    """Interface addresses that can name a host: no loopback / link-local."""
    out = []
    for x in ips:
        try:
            a = ipaddress.ip_address(str(x).split("/")[0])
        except ValueError:
            continue
        if not (a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast):
            out.append(str(a))
    return out


def clients(force=False, api_config=None):
    """Enrolled clients [{client_id, hostname, short, os, last_ip, ips, last_seen}] (cached 10 min). An address that sits on
    more than one client (docker / pod bridges) is dropped, so it can never point at the wrong host."""
    with _lock:
        if not force and api_config is None and _clients["v"] is not None and time.time() - _clients["t"] < CLIENTS_TTL:
            return _clients["v"]
    rows = query("SELECT client_id, os_info.hostname AS hostname, os_info.fqdn AS fqdn, os_info.system AS os, last_ip, "
                 "last_seen_at, { SELECT * FROM source(client_id=client_id, flow_id=last_interrogate_flow_id, "
                 "artifact='Generic.Client.Info/LinuxInfo') } AS li FROM clients()", api_config=api_config)
    out, seen = [], {}
    for r in rows:
        li = r.get("li") or {}
        ifs = [ip for n in (li.get("Network Info") or []) if isinstance(n, dict) for ip in (n.get("IPAddresses") or [])]
        ips = sorted(set(_usable_ips([r.get("last_ip") or "", *ifs])))
        for ip in ips:
            seen[ip] = seen.get(ip, 0) + 1
        host = str(r.get("hostname") or r.get("fqdn") or "")
        seen_at = (r.get("last_seen_at") or 0) / 1e6
        out.append({"client_id": r.get("client_id"), "hostname": host, "short": host.lower().split(".")[0],
                    "os": str(r.get("os") or "").lower(), "last_ip": r.get("last_ip") or "", "ips": ips,
                    "last_seen": seen_at, "online": time.time() - seen_at < ONLINE_S})  # online when the list was read
    for c in out:
        c["ips"] = [ip for ip in c["ips"] if seen.get(ip) == 1]
    if api_config is None:
        with _lock:
            _clients.update(t=time.time(), v=out)
    return out


def running(cl):
    """Only the clients that run Velociraptor now (seen by the server within ONLINE_S when the list was read). An enrolled
    client that stopped or was uninstalled stays on the server's list for good; it must never be planned or collected from."""
    return [c for c in cl or [] if c.get("online") is True]


def match(text, ips, cl=None):
    """Running clients an event names: one of its addresses is on the client, or its short host name appears as a word."""
    cl = running(clients() if cl is None else cl)
    ips = {str(x) for x in ips or []}
    low = str(text or "").lower()
    out = []
    for c in cl:
        if ips & set(c["ips"]) or (len(c["short"]) >= 3 and re.search(r"(?<![\w-])" + re.escape(c["short"]) + r"(?![\w-])", low)):
            out.append(c)
    return out


def _flat(row, prefix="", keep=()):
    out = {}
    for k, v in (row or {}).items():
        if _DROP.match(str(k)) and not any(c == prefix + str(k) or c.startswith(prefix + str(k) + ".") for c in keep):
            continue
        if isinstance(v, dict) and not prefix:
            out.update(_flat(v, f"{k}.", keep))
        else:
            out[prefix + str(k)] = v
    return out


def _val(v):
    if isinstance(v, list):
        v = ",".join(str(x) for x in v[:12])
    elif isinstance(v, dict):
        v = json.dumps(v, default=str)
    return re.sub(r"\s+", " ", str(v).replace("\x00", " ")).strip()[:240]


def summarize(artifact, rows, focus=None, cap=TEXT_CAP, filters=None):
    """Rows -> short text: preferred columns only, rows naming a focus term (event address, port, program) first.
    filters: {RowMatch, RowExclude} regexes over every column of a row (case-insensitive)."""
    filters = filters or {}
    keep_rx = re.compile(filters["RowMatch"], re.I) if filters.get("RowMatch") else None
    drop_rx = re.compile(filters["RowExclude"], re.I) if filters.get("RowExclude") else None
    total, filtered = len(rows), 0
    if keep_rx or drop_rx:
        def _txt(r):
            return json.dumps(r, default=str, ensure_ascii=False)
        kept = [r for r in rows if (not keep_rx or keep_rx.search(_txt(r))) and not (drop_rx and drop_rx.search(_txt(r)))]
        filtered, rows = total - len(kept), kept
    cols = ARTIFACTS.get(artifact.split("/")[0], (None, None, None, None))[3]
    focus = [str(f).lower() for f in (focus or []) if f and len(str(f)) >= 2]
    if artifact.split("/")[0] in ("Linux.Sys.LastUserLogin", "Linux.Syslog.SSHLogin", "Linux.Forensics.Journal", "Windows.EventLogs.EvtxHunter"):
        rows = list(reversed(rows))  # logs are oldest first: the newest logins matter
    lines = []
    kthreads = 0
    for r in rows:
        f = _flat(r, keep=cols or ())
        if artifact.endswith("Autoruns") and str(f.get("Status") or "").lower() in ("unsupported", "not applicable"):
            continue  # Linux autoruns lists the places it cannot inspect: not host state
        if "Pslist" in artifact and not f.get("CommandLine"):  # kernel threads: no command line, never what an event is about
            kthreads += 1
            continue
        keys = [k for k in (cols or list(f)) if k in f and f[k] not in (None, "", [], {})]
        line = "; ".join(f"{k}={_val(f[k])}" for k in keys[:12])
        if line:
            hit = any(t in line.lower() for t in focus)
            lines.append((0 if hit else 1, line))
    lines.sort(key=lambda x: x[0])
    out, used, hits = [], 0, sum(1 for h, _ in lines if h == 0)
    for _, line in lines:
        if used + len(line) + 1 > cap:
            break
        out.append(line)
        used += len(line) + 1
    head = f"{total} rows" + (f", {len(rows)} left after the row filter" if filtered or keep_rx or drop_rx else "") + (f", {hits} naming the event's addresses / ports / programs (shown first)" if focus else "") + \
        (f"; first {len(out)} of {len(lines)} shown - set a filter param (the artifact's *Regex, or RowMatch / RowExclude) to see "
         "the rest" if len(out) < len(lines) else "") + (f"; {kthreads} kernel threads left out" if kthreads else "")
    return head + "\n" + "\n".join(out)


def collect(client_id, artifacts, focus=None, wait=WAIT_S):
    """Collect allowed artifacts (names or {name, params}) from one client in one flow -> {client_id, host, results:
    [{artifact, params, rows, text, cached}], seconds, flow_id, error, skipped}. Results younger than RESULT_TTL are reused."""
    if not CLIENT_ID.match(str(client_id or "")):
        raise ValueError("bad client id")
    cl = {c["client_id"]: c for c in clients()}
    c = cl.get(client_id)
    if not c:
        raise ValueError("unknown Velociraptor client")
    if not c.get("online") or time.time() - (c.get("last_seen") or 0) >= ONLINE_S:  # cached list: re-read before refusing / trusting
        c = {x["client_id"]: x for x in clients(force=True)}.get(client_id) or c
        if not c.get("online"):
            raise ValueError(f"Velociraptor is not running on {c.get('hostname') or client_id} (not seen for "
                             f"{int((time.time() - (c.get('last_seen') or 0)) // 60)} min): no collection")
    allowed = set(artifacts_for(c["os"]))
    reqs, skipped = [], []
    for a in artifacts or []:
        try:
            name, params = normalize(a)
        except ValueError as e:
            skipped.append(str(e)[:200])
            continue
        if name not in allowed:
            skipped.append(f"{name} does not run on {c['os'] or 'this OS'}")
            continue
        if (name, params) not in reqs:
            reqs.append((name, params))
    reqs = reqs[:MAX_ARTS]
    if not reqs:
        raise ValueError("no allowed artifacts for this host" + (": " + "; ".join(skipped) if skipped else ""))
    if len({n for n, _ in reqs}) < len(reqs):  # one flow holds one parameter set per artifact
        seen, keep = set(), []
        for n, p in reqs:
            if n in seen:
                skipped.append(f"{n}: one parameter set per look-up")
            else:
                seen.add(n)
                keep.append((n, p))
        reqs = keep
    caller = {n: {k: v for k, v in p.items() if k in PARAMS.get(n, {}) or k in ROW_FILTERS} for n, p in reqs}  # what the caller set (forced values left out)
    filt = {n: {k: v for k, v in p.items() if k in ROW_FILTERS} for n, p in reqs}
    reqs = [(n, {k: v for k, v in p.items() if k not in ROW_FILTERS}) for n, p in reqs]  # the host never sees the row filters
    t0, results, todo = time.time(), [], []
    with _lock:
        for n, p in reqs:
            hit = _results.get((client_id, n, json.dumps(p, sort_keys=True)))
            if hit and time.time() - hit[0] < TTL_SHORT.get(n, RESULT_TTL):  # cached rows, filtered for this request
                e = hit[1]
                results.append({"artifact": n, "params": caller.get(n) or {}, "rows": len(e["_rows"]),
                                "text": summarize(n, e["_rows"], focus, filters=filt.get(n)), "cached": True})
            else:
                todo.append((n, p))
    flow, err = None, None
    if todo:
        spec = {n: p for n, p in todo if p}
        r = query("SELECT collect_client(client_id=cid, artifacts=parse_json_array(data=arts), spec=parse_json(data=spec), "
                  "timeout=120, max_rows=5000, cpu_limit=50).flow_id AS f FROM scope()",
                  {"cid": client_id, "arts": json.dumps([n for n, _ in todo]), "spec": json.dumps(spec)})
        flow = (r[0] if r else {}).get("f")
        if not flow or not FLOW_ID.match(str(flow)):
            raise RuntimeError("Velociraptor did not start the collection")
        state = "RUNNING"
        while time.time() - t0 < wait:
            st = query("SELECT state, status FROM flows(client_id=cid, flow_id=fid)", {"cid": client_id, "fid": flow})
            state = (st[0] if st else {}).get("state") or "RUNNING"
            if state in ("FINISHED", "ERROR"):
                err = ((st[0] or {}).get("status") or None) if state == "ERROR" else None
                break
            time.sleep(1)
        if state not in ("FINISHED", "ERROR"):
            err = f"the host did not answer within {wait} s (offline?)"
        for n, p in todo:
            rows = []
            for s_ in ARTIFACTS[n][2] or [None]:
                try:
                    rows += query("SELECT * FROM source(client_id=cid, flow_id=fid, artifact=art) LIMIT 5000",
                                  {"cid": client_id, "fid": flow, "art": f"{n}/{s_}" if s_ else n})
                except RuntimeError as e:
                    if s_ is None or not rows:
                        err = err or str(e)[:200]
            entry = {"artifact": n, "params": caller.get(n) or {}, "rows": len(rows), "text": summarize(n, rows, focus, filters=filt.get(n))}
            if rows or not err:
                with _lock:
                    _results[(client_id, n, json.dumps(p, sort_keys=True))] = (time.time(), {"_rows": rows})
            results.append({**entry, "cached": False})
    with _lock:
        for k in [k for k, v in _results.items() if time.time() - v[0] > RESULT_TTL]:
            _results.pop(k, None)
    return {"client_id": client_id, "host": c["hostname"], "os": c["os"], "results": results, "flow_id": flow,
            "seconds": round(time.time() - t0, 2), "error": err, "skipped": skipped}


def test(api_config):
    """Configuration > Integrations > Velociraptor > Test: reach the API with this certificate and list the clients."""
    t = time.time()
    cl = clients(force=True, api_config=api_config)
    now = time.time()
    return {"ok": True, "clients": len(cl), "online": sum(1 for c in cl if now - c["last_seen"] < 300),
            "hosts": sorted(c["hostname"] for c in cl)[:50], "seconds": round(time.time() - t, 2)}
