# Recommended Security Onion settings

These are the settings on the Security Onion grid that Syn relies on, or that let Security Onion and Elastic detect
attacks Syn would otherwise have to look for itself. Syn only reads Elasticsearch, so it cannot change any of them.
Make the changes on the manager. Check them again after every Security Onion upgrade (`soup`), because an upgrade can
put some of them back to Security Onion's defaults.

Tested with Security Onion 3.4 / Elastic 9.4 on the free **Basic** Elastic license. Nothing below needs a paid license.

## 1. Elastic Defend on every Linux, macOS and Windows endpoint

Elastic Defend's file and process events (`logs-endpoint.events.file-*`, `logs-endpoint.events.process-*`) are what
the Elastic rules in section 2 search. A host without Defend sends no file events, so changes to its credential and
persistence files go unseen. See [SETUP.md](SETUP.md) step 4.

## 2. Elastic Security detection rules (Kibana)

Security Onion installs Elastic's prebuilt rule package (`security_detection_engine`) but leaves every rule off. It
also **disables the Security "Rules" and "Alerts" features in Kibana's Default space**. With those features off,
Kibana refuses to enable a rule, even for a superuser (`USER_INSUFFICIENT_RULE_PRIVILEGES`).

### 2a. Turn Security Rules and Alerts back on in the Default space

Kibana → Stack Management → Spaces → Default → Features. Enable **Security → Rules** and **Security → Alerts**. Leave the
rest as Security Onion set it. API equivalent, run on the manager:

```bash
C="sudo curl -s -K /opt/so/conf/elasticsearch/curl.config -H kbn-xsrf:1 -H content-type:application/json"
$C http://localhost:5601/api/spaces/space/default > /tmp/sp.json
python3 - <<'EOF'
import json; d = json.load(open("/tmp/sp.json")); d.pop("_reserved", None)
d["disabledFeatures"] = [f for f in d["disabledFeatures"] if f not in ("securitySolutionRulesV4", "securitySolutionAlertsV1")]
json.dump(d, open("/tmp/sp.json", "w"))
EOF
$C -X PUT http://localhost:5601/api/spaces/space/default -d @/tmp/sp.json; rm /tmp/sp.json
```

> **After every Security Onion upgrade**, check that these two features are still on. Security Onion's
> `so-kibana-space-defaults` script rewrites the Default space's feature list, which turns them off again. If that
> happens the rules stay installed but stop alerting.

### 2b. Install and enable these rules

All 24 are Linux rules on Elastic Defend data. Their types are EQL, KQL query and new terms, which all run on the
Basic license (machine-learning rules would need a paid license; none are used). Install them from Kibana → Security
→ Rules → Add Elastic rules, or through the prebuilt-rules API (`/internal/detection_engine/prebuilt_rules/installation/_perform`,
mode `SPECIFIC_RULES`), then enable them.

| What it watches | Rules |
|---|---|
| SSH `authorized_keys` | SSH Authorized Keys File Activity · SSH Authorized Keys File Deletion |
| `sudoers`, `sudoers.d` | Sudoers File Activity |
| `/etc/shadow`, `/etc/passwd` | Shadow File Modification by Unusual Process · Potential Shadow File Read via Command Line Utilities · Suspicious Passwd File Event Action · Linux User Account Credential Modification |
| `ld.so.preload`, dynamic linker | Modification of Dynamic Linker Preload Shared Object · Dynamic Linker Creation · Dynamic Linker Copy |
| cron | Cron Job Created or Modified |
| systemd | Systemd Service Created · Systemd Timer Created · Systemd Generator Created · Systemd Service Override Configuration File Created |
| rc.local, SysV init | rc.local/rc.common File Creation · Potential Execution of rc.local Script · System V Init Script Created |
| shell profiles (`/etc/profile.d`, `.bashrc`) | Shell Configuration Creation · Bash Shell Profile Modification |
| PAM | Pluggable Authentication Module or Configuration Creation · Pluggable Authentication Module (PAM) Creation in Unusual Directory |
| other persistence | Message-of-the-Day (MOTD) File Creation · Systemd-udevd Rule File Creation |

Also keep **Endpoint Security (Elastic Defend)** enabled. It copies Defend's own alerts into the Security alerts.

These rules already ignore package managers (dpkg, rpm, apt, dnf, yum and others), so a routine update does not alert.

**How Syn uses them:** alerts land in `.alerts-security.alerts-default`. Syn's stream and watcher read that index
every few seconds, next to Elastic Defend and Security Onion detections. Each open alert becomes a host alert with the
key `host|detect|<host>|<rule>` (high and critical alerts are ALERTs, lower ones notices). Alerts you close in Kibana
are skipped. Syn's read-only Elasticsearch key needs `read` on `.alerts-security.alerts-default` as well as `logs-*`.

**Effect on Syn's own check:** with these rules on, the Linux entries were taken out of Syn's **Endpoint findings →
`sensitive_paths`** setting, so a change is reported once (by Elastic) instead of twice. Only the macOS LaunchDaemons
and LaunchAgents paths remain, because no Elastic rule above covers macOS. If you do not run these rules, put the Linux
paths back:
`*/.ssh/authorized_keys*`, `/etc/sudoers*`, `/etc/shadow`, `/etc/passwd`, `/etc/ld.so.preload`, `/etc/cron*`,
`/var/spool/cron/*`, `/etc/systemd/system/*`, `/etc/rc.local`, `/etc/profile.d/*`, `/root/.bashrc`, `/etc/pam.d/*`.

## 3. Sigma rules (Security Onion Detections)

Sigma rules run in Security Onion's ElastAlert and appear in SOC Alerts and in `logs-detections.alerts-so`, which
Syn already reads.

### 3a. Rule package: `core+`

SOC → Administration → Configuration → soc → config → server → modules → elastalertengine → **sigmaRulePackages** =
`core+` and `emerging_threats_addon`. Security Onion's default `core` package holds only high and critical rules,
so medium-severity Linux rules such as *Persistence Via Sudoers.d Files* are never even imported. `core+` contains
everything in `core`, so no existing rule or override is lost.

Pillar equivalent, in `/opt/so/saltstack/local/pillar/soc/soc_soc.sls`:

```yaml
soc:
  config:
    server:
      modules:
        elastalertengine:
          sigmaRulePackages:
          - core+
          - emerging_threats_addon
```

Then apply it with `sudo salt-call state.apply soc`. Then either wait for the daily rule update or run Detections →
Options → ElastAlert → **Full Update**. Changing the package only imports the new rules. It enables only those matching
`enabledSigmaRules` (critical `core` rules by default), so the change causes no flood of alerts.

### 3b. Enable these Linux rules

Detections → search each title → turn it on (or select them all and use Bulk Enable):

- Access of Sudoers File Content
- User Added To Root/Sudoers Group Using Usermod
- Copy Passwd Or Shadow From TMP Path
- Potential Suspicious Change To Sensitive/Critical Files
- Scheduled Cron Task/Job - Linux
- Remove Scheduled Cron Task/Job
- Linux Webshell Indicators

These are process-creation rules. They catch command lines such as `usermod -aG sudo`, `cp /tmp/shadow`, or a
web server starting a shell, which complement the Elastic file rules in section 2. Sigma alerts also appear on SOC's
own Alerts page.

**Do not enable these.** Security Onion 3.4's Sigma-to-EQL converter breaks them, and ElastAlert logs an error on every run
(`elastalert_error` index; SOC → Detections shows the rule as failing):

| Rule | Why it fails |
|---|---|
| Persistence Via Sudoers.d Files · Linux Doas Conf File Creation · Triple Cross eBPF Rootkit Default Persistence | Linux `file_event` rules keep the Sysmon field `TargetFilename`, which is not mapped to ECS `file.path` (`Unknown column [TargetFilename]`) |
| Code Injection by ld.so Preload · Symlink Etc Passwd · Modifying Crontab | keyword-only rules become `any where "text"`, which EQL rejects |

The Elastic rules in section 2 already cover sudoers.d, ld.so.preload and cron. Rules whose log source is `auditd`
are also left off. They need the Auditd Manager integration, which this setup does not run.

### 3c. Broader Sigma set (validated against this site's data)

Every disabled Linux, macOS, DNS and proxy Sigma rule (290) was converted with Security Onion's own pipeline and test-run as EQL against the last 7 days of data. Rules that failed to convert, used fields this data does not have, or matched only known-good local activity were skipped. CUDA builds via nvcc set off 'script in a suspicious directory' 680 times; other examples are Velociraptor's autoruns in /tmp, Minecraft's java children, and stopping services with systemctl. These 122 rules were enabled; rule sources that need data not collected here (auditd, Windows, Zeek SMB/DCE-RPC) are left off.

<details><summary>Linux process: 56 rules</summary>

- Authencesn Crypto Module Load via Modprobe - Copy-Fail Indicator
- Axios NPM Compromise Indicators - Linux
- Capsh Shell Invocation - Linux
- Chmod Targeting Sensitive Directories
- Disabling Security Tools
- Download File To Potentially Suspicious Directory Via Wget
- Flush Iptables Ufw Chain
- Group Has Been Deleted Via Groupdel
- History File Deletion
- Inline Python Execution - Spawn Shell Via OS System Library
- Linux Base64 Encoded Pipe to Shell
- Linux Base64 Encoded Shebang In CLI
- Linux Crypto Mining Indicators
- Linux HackTool Execution
- Linux Logs Clearing Attempts
- Linux Recon Indicators
- Linux Shell Pipe to Shell
- Linux Suspicious Child Process from Node.js - React2Shell
- LiteLLM / TeamPCP Supply Chain Attack Indicators
- Mount Execution With Hidepid Parameter
- Potential Exploitation of CVE-2025-5054 or CVE-2025-4598
- Potential Linux Process Code Injection Via DD Utility
- Potential Netcat Reverse Shell Execution
- Potential PHP Reverse Shell
- Potential Perl Reverse Shell Execution
- Potential Ruby Reverse Shell
- Potential Xterm Reverse Shell
- Potentially Suspicious Named Pipe Created Via Mkfifo
- Print History File Contents
- Python Reverse Shell Execution Via PTY And Socket Modules
- Python Spawning Pretty TTY Via PTY Module
- Remove Immutable File Attribute
- Shai-Hulud 2.0 Malicious NPM Package Installation - Linux
- Shai-Hulud Malicious Bun Execution - Linux
- Shai-Hulud Malware Indicators - Linux
- Shai-Hulud NPM Package Malicious Exfiltration via Curl
- Shell Execution GCC  - Linux
- Shell Execution Of Process Located In Tmp Directory
- Shell Execution via Find - Linux
- Shell Execution via Flock - Linux
- Shell Execution via Git - Linux
- Shell Execution via Nice - Linux
- Shell Invocation Via Ssh - Linux
- Shell Invocation via Apt - Linux
- Shell Invocation via Env Command - Linux
- Sudo Privilege Escalation CVE-2019-14287
- Suspicious Curl Change User Agents - Linux
- Suspicious Curl File Upload - Linux
- Suspicious Invocation of Shell via AWK - Linux
- Suspicious Nohup Execution
- Syslog Clearing or Removal Via System Utilities
- TanStack Supply-Chain Attack Execution Indicators - Linux
- Touch Suspicious Service File
- UFW Disable Attempt
- User Has Been Deleted Via Userdel
- Vim GTFOBin Abuse - Linux

</details>

<details><summary>macOS process: 34 rules</summary>

- Atomic MacOS Stealer - FileGrabber Activity
- Axios NPM Compromise Indicators - macOS
- Binary Padding - MacOS
- Clipboard Access Via OSAScript
- Credentials In Files
- Credentials from Password Stores - Keychain
- Disable Security Tools
- File Time Attribute Change
- Hidden Flag Set On File/Directory Via Chflags - MacOS
- Hidden User Creation
- Indicator Removal on Host - Clear Mac System Logs
- JXA In-memory Execution Via OSAScript
- New File Exclusion Added To Time Machine Via Tmutil - MacOS
- OSACompile Run-Only Execution
- Osacompile Execution By Potentially Suspicious Applet/Osascript
- Payload Decoded and Decrypted via Built-in Utilities
- Potential Base64 Decoded From Images
- Potential In-Memory Download And Compile Of Payloads
- Potential Persistence Via PlistBuddy
- Potential WizardUpdate Malware Infection
- Potential XCSSET Malware Infection
- Root Account Enable Via Dsenableroot
- Suspicious Browser Child Process - MacOS
- Suspicious Execution via macOS Script Editor
- Suspicious History File Operations
- Suspicious Installer Package Child Process
- Suspicious MacOS Firmware Activity
- Suspicious Microsoft Office Child Process - MacOS
- System Integrity Protection (SIP) Disabled
- Time Machine Backup Deletion Attempt Via Tmutil - MacOS
- Time Machine Backup Disabled Via Tmutil - MacOS
- User Added To Admin Group Via Dscl
- User Added To Admin Group Via DseditGroup
- User Added To Admin Group Via Sysadminctl

</details>

<details><summary>Web proxy / HTTP (Zeek http): 22 rules</summary>

- APT User Agent
- Crypto Miner User Agent
- Exploit Framework User Agent
- F5 BIG-IP iControl Rest API Command Execution - Proxy
- HTTP Request With Empty User Agent
- Hack Tool User Agent
- Malware User Agent
- Potential Base64 Encoded User-Agent
- Potential CVE-2023-36884 Exploitation - File Downloads
- Potential CVE-2023-36884 Exploitation - URL Marker
- Potential CVE-2023-36884 Exploitation Pattern
- Potential CVE-2303-36884 URL Request Pattern Traffic
- Potential Compromised 3CXDesktopApp ICO C2 File Download
- Potential Peach Sandstorm APT C2 Communication Activity
- PwnDrp Access
- Raw Paste Service Access
- Rclone Activity via Proxy
- Suspicious Base64 Encoded User-Agent
- Suspicious External WebDAV Execution
- Ursnif Malware C2 URL Pattern
- Windows PowerShell User Agent
- Windows WebDAV User Agent

</details>

<details><summary>DNS: 9 rules</summary>

- Axios NPM Compromise Malicious C2 Domain DNS Query
- Cobalt Strike DNS Beaconing
- DNS Query To Katz Stealer Domains - Network
- DNS Query to External Service Interaction Domains
- Monero Crypto Coin Mining Pool Lookup
- Potential Operation Triangulation C2 Beaconing Activity - DNS
- Suspicious DNS Query with B64 Encoded String
- Telegram Bot API Request
- Wannacry Killswitch Domain

</details>

<details><summary>DNS (Zeek): 1 rules</summary>

- DNS TOR Proxies

</details>

To repeat the check after a rule update, see the procedure in the Hermes `security-onion-elastic` skill (convert with `sigma convert -t eql -p ecs_windows -p sigma_so_pipeline.yml -p sigma_final_pipeline.yml` inside `so-soc`, then run each query with `_eql/search` over 7 days). Pre-existing Windows rules in the default `core` set (Antivirus signatures, AD, Zerologon...) error on every run because there are no Windows logs here; they can be disabled to keep `elastalert_error` clean.

## 4. CIS auditd on Linux endpoints

Elastic Defend records process, file-write and network events. Linux kernel auditing adds what Defend does not see:
refused opens of credential files, kernel module loads, time and hostname changes, user switching outside sudo,
writes to login records, and every use of a setuid program. Configure it with the CIS Linux benchmark rules, ship
the events with Fleet's **Auditd Manager** integration, and alert on them with Sigma rules keyed on the CIS rule keys.

### 4a. Load the CIS audit rules on each Linux endpoint

Run `deploy/cis-auditd/cis-auditd.sh` as root on every Linux host (Ubuntu / Debian / RHEL / Rocky; x86_64 and
aarch64). It is idempotent and backs up what it replaces; `--check` only reports.

- Installs and enables `auditd` (on EL10 also `audit-rules`, which carries `auditctl` and `augenrules`).
- Writes `/etc/audit/rules.d/50-cis.rules` with the CIS rule keys: `scope` (sudoers), `identity` (passwd, shadow,
  group, gshadow, opasswd, nsswitch, PAM), `time-change`, `system-locale` (hostname, hosts, issue, network config),
  `session` / `logins` (utmp, wtmp, btmp, lastlog, faillock), `MAC-policy`, `user_emulation`, `access` (refused
  opens), `perm_mod`, `mounts`, `delete`, `kernel_modules`, `perm_chng`, `usermod` and `sudo_log_file`. Syscalls
  that an architecture does not have (aarch64 has no `open`, `creat`, `chmod` ...) are left out automatically.
- Writes `51-cis-privileged.rules` with one rule per setuid / setgid program on local filesystems. Container image
  layers and snaps (`/var/lib/docker`, `/var/lib/k0s`, `/snap` ...) are excluded: they hold hundreds of copies.
- Writes `10-site-exclusions.rules`, which loads before the CIS rules: refused opens under `/proc` and `/sys` (`ps`
  and monitoring agents reading other processes, about 30 a second on a busy host) and file renames by
  `nvidia-smi`. Keep this list short.
- `auditd.conf` (CIS data retention), with this site's deviations: logs **rotate** (`max_log_file = 32`,
  `num_logs = 10`, `max_log_file_action = rotate`) instead of `keep_logs`, and a low, full or failing disk only
  **logs to syslog** instead of dropping to single-user mode or halting.
- File permissions on the audit logs, configuration and tools (CIS "Configure auditd file access").
- Adds `audit=1 audit_backlog_limit=8192` to the kernel command line. This takes effect at the next reboot.
- **Not locked** yet: CIS wants `-e 2` (rules immutable until reboot). Lock once tuning is finished:
  `LOCK=1 cis-auditd.sh`. From then on every rule change needs a reboot.

### 4b. Ship the events: Fleet Auditd Manager integration

Add the **Auditd Manager** integration to the Linux endpoints' agent policy with **socket type `multicast`** and
no rules of its own. In multicast mode it only listens alongside `auditd`, so `auditd` keeps writing
`/var/log/audit/audit.log` and owns the rules from 4a. Events land in `logs-auditd_manager.auditd-default`; each one
carries its CIS rule key in `tags`.

Fleet API equivalent (run on the manager, `policy_ids` = your Linux agent policy):

```json
POST /api/fleet/package_policies
{"policy_ids": ["endpoints-initial"], "package": {"name": "auditd_manager", "version": "1.21.0"},
 "name": "auditd-cis", "namespace": "default",
 "inputs": {"auditd-audit/auditd": {"enabled": true, "streams": {"auditd_manager.auditd": {"enabled": true,
   "vars": {"socket_type": "multicast", "immutable": false, "resolve_ids": true, "failure_mode": "silent",
            "backlog_limit": "8192", "rate_limit": "0", "include_warnings": false,
            "backpressure_strategy": "auto", "preserve_original_event": false,
            "tags": ["auditd_manager-auditd"]}}}}}}
```

> **Required fix on Security Onion 3.4.** SO's `global@custom` final pipeline sets `event.module` to
> `auditd_manager`, but the package maps `event.module` as a constant `auditd`, so Elasticsearch rejects **every**
> document (Logstash log: `failed to parse field [event.module] of type [constant_keyword]`). Override the mapping,
> then roll the data stream over:
>
> ```
> PUT _component_template/logs-auditd_manager.auditd@custom
> {"template": {"mappings": {"properties": {"event": {"properties": {"module": {"type": "keyword"}}}}}}}
> POST logs-auditd_manager.auditd-default/_rollover
> ```
>
> Check this after every Security Onion upgrade.

### 4c. Alerts on the CIS keys: Syn auditd Sigma rules

`deploy/cis-auditd/sigma/` holds 12 Sigma rules (titles start with **Syn auditd -**). Each matches one or more
CIS keys in `logs-auditd_manager.auditd`, and excludes package managers and the system service that normally makes
that change. Add them to Security Onion's local Sigma repository and commit as `socore`:

```bash
R=/nsm/rules/custom-local-repos/local-sigma
sudo mkdir -p $R/syn-auditd && sudo cp deploy/cis-auditd/sigma/*.yml $R/syn-auditd/ && sudo chown -R socore:socore $R/syn-auditd
cd $R && sudo -u socore git add syn-auditd && sudo -u socore git commit -m "Syn auditd rules"
```

After the next Sigma sync (or Detections → Options → ElastAlert → Full Update), they appear in Detections as ruleset
`local-sigma`, **disabled**. Enable all 12.

| Level | Rule | CIS key |
|---|---|---|
| high | User, group, password or PAM file changed | identity |
| high | sudoers changed | scope |
| high | Kernel module loaded or removed by a user | kernel_modules |
| high | Program switched user without sudo or su | user_emulation |
| high | Login records or sudo log written by an unexpected program | session, logins, sudo_log_file |
| high | Log file deleted or renamed by a user | delete (`/var/log`) |
| medium | System time changed (not by chronyd / timesyncd / ntpd) | time-change |
| medium | AppArmor or SELinux policy changed | MAC-policy |
| medium | Filesystem mounted by a user | mounts |
| medium | usermod, setfacl, chacl or chcon used | usermod, perm_chng |
| medium | Access denied to a sensitive file (shadow, sudoers, `/root`, SSH host keys) | access |
| low | Hostname or network configuration changed | system-locale |

`perm_mod`, `privileged` and most of `delete` are recorded for investigation but not alerted on: ordinary use makes
hundreds of these events an hour.

Also enable these Elastic prebuilt rules in Kibana (section 2), which work on the same data: **User or Group
Creation/Modification**, **Kernel Driver Load** and **Authentication via Unusual PAM Grantor**. The other Elastic
auditd rules need audit rules beyond CIS (all `execve`, `prctl`, `mprotect`, `kill`) and are left off.

Syn has **no account-change check of its own**: user, group, password, PAM and sudoers changes come only from these auditd alerts (and the Elastic rules in section 2). Hosts without auditd shipping to Elasticsearch get no account-change alerts.

Alerts go to `logs-detections.alerts-so` like every Sigma alert, so Syn shows them as Security Onion detections
(`host|detect|<host>|<rule>`; high = ALERT).

**Test:** `sudo touch /etc/sudoers.d/README` gives *Syn auditd - sudoers changed* within about 5 minutes;
`cat /etc/shadow` as a normal user gives *Access denied to a sensitive file*.

## 5. Checking it works

- Kibana → Security → Rules: the 24 rules show **Enabled**, last response **Succeeded**. "Partial failure" on
  *Endpoint Security (Elastic Defend)* only means no Defend alert has ever been raised yet.
- SOC → Detections, filter *Enabled* + *Sigma*: the 7 rules in 3b and the 122 in 3c are listed plus the 12 *Syn auditd* rules from section 4 (212 Sigma rules deployed in total). `elastalert_error` has no new errors for them. On the manager,
  `/opt/so/rules/elastalert/rules/` holds one file per enabled Sigma rule.
- Test on a lab host: `sudo touch /etc/sudoers.d/zz-test && sudo rm /etc/sudoers.d/zz-test`. Within about five minutes
  there should be a *Sudoers File Activity* alert in Kibana and a host notice in Syn. For Sigma:
  `sudo cat /etc/sudoers > /dev/null` gives *Access of Sudoers File Content* in SOC Alerts.
