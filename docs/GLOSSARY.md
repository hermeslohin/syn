# Syn glossary

The common language for talking about Syn: what each word on the dashboard, in the docs and in bug reports means. Details live in [USER_GUIDE.md](USER_GUIDE.md), [CORRELATION.md](CORRELATION.md) and [ACCESS_CONTROL.md](ACCESS_CONTROL.md).

---

## 1. The app and its data sources

- **Syn**: the home network security monitor.
- **Dashboard**: Syn's web app (container `netmon-dashboard`).
- **Scheduler** (`netmon-scheduler`): the background service that runs the watcher and the review job on a timer.
- **Broker** (`netmon-broker`): a small host service that runs Elasticsearch look-ups and data collection for the dashboard.
- **Security Onion / Elasticsearch (ES)**: where the raw network and endpoint logs live. Syn only reads them.
- **Kibana**: the log viewer. The 🔭 query buttons open Kibana with the same search the AI ran.
- **Zeek**: the network sensor that logs every connection, DNS query, TLS handshake and file. It keeps only about 2 days of data.
- **Suricata (IDS)**: intrusion detection rules that match known attack patterns. Severity 1 is the highest.
- **Elastic Agent / Defend / osquery**: software on each computer that reports processes, logins, files and settings.
- **UniFi gateway**: the router and firewall. Its IPS events become *gateway events*.

## 2. Events and where they show up

- **Event**: anything Syn raises for someone to look at, such as an alert, a finding, an IDS hit, a threat-intel match, a gateway event, an admin session or a vulnerability. Each event has an **event id** such as `f|…`, `ids|…`, `ti|…`, `gw|…`, `hf|…`, `adm|…`, `iss|…` or `alert|…`.
- **Finding**: something a rule flagged. A **baseline finding** is about a device's network behaviour. A **host finding** (`hf|`) is about something on the computer itself.
- **Baseline**: what is normal for each device, learned from about one snapshot a day over the last 30 days. Deviation rules start working after 3 days of data.
- **Baseline event / baseline alarm**: an event raised because a device's last 24 h differ from its baseline. By default these never reach Users.
- **Snapshot**: one data collection: a review run's stored picture of the network.
- **Detection**: something the watcher noticed, such as a new device, a severity-1 IDS hit, a threat-intel match, a new internet-facing port, DNS tunnelling or failed admin logins. A detection is **not** pushed on its own. It becomes an alert only if the review finds it suspicious at medium or high severity.
- **Alert / alarm**: a detection that was promoted to **Recent alerts** (the 🔔 bell and a phone push).
- **Gateway event**: a UniFi gateway event (IPS threat, WAN, VPN, device). Every occurrence counts as new, so recurring ones are handled with a suppress rule.
- **Threat intel (TI)**: public lists of known-bad IPs, domains and fingerprints. A TI event is a connection to or from one of them.
- **Vulnerability / Fix-list item**: a misconfiguration or weakness, such as SSH password logins or legacy TLS. These events have no time and are related to other events by host.
- **Segmentation violation**: a connection between zones that the network policy doesn't allow. Its severity depends on the port (admin ports are high, odd ports medium, standard ports low).
- **Zone / segmentation**: the groups the network is split into (main, IoT, servers, guest), with rules for which may talk to which.
- **Lateral movement**: moving from one computer to another inside the network, for example over SSH or RDP. **Admin session** events track this.
- **Beacon**: traffic that repeats on a regular timer. Malware does this, and so do updates and telemetry.
- **Capture loss**: traffic the sensor couldn't record, which leaves parts of the network invisible.
- **JA3 / JA4**: fingerprints of the software that opened a TLS connection.
- **ATT&CK**: MITRE's catalogue of attacker techniques. Events are tagged with technique ids such as T1595.

### Pages

- **Open events**: **the backlog**. It is not time-bound. An event stays until it is accepted (checked off by a person or auto-closed). Repeats are collapsed into one row.
- **Posture** (Security → Posture): **the history**. It shows what happened in the chosen time range, one row per occurrence, including checked items.
- **Fix list**: misconfigurations and suggestions, sorted into Recurring, New/seen once and Fixed.
- **Detections**: the page of watcher detections, with their review status.
- **Overview / Alerts / Event notes / Network notes**: the summary page, the alert feed, people's notes on events, and notes on hosts, internet IPs and DNS names.
- **AI pipeline monitoring / AI pipeline configuration**: the pages that show and set how the AI stages run, including their numbers, token use and KPIs.

## 3. The life of an event (the pipeline)

Every event goes through these stages in order. Each stage resolves some events, so fewer reach the next one.

1. **Suppress list**: suppress rules, checked-off items and known-benign patterns hide matching events. No AI.
2. **Statistical analysis**: each device is compared with its 30-day baseline. No AI.
3. **Correlation review**: the decision model links related events, and then the event reviewer labels them.
4. **Event reviewer**: copies the verdict from an earlier matching note, or leaves the event queued for research.
5. **Researcher (optional)**: runs only when a person clicks **Send to research**.

Terms used in these stages:

- **Watcher**: runs once per event window, records detections and mutes repeats for 12 h.
- **Review job / review run**: one collection run that covers everything since the previous run plus one event window. Scheduled runs make **no AI calls**. They collect, analyse and queue work. **Run now** is the manual trigger.
- **Daily run (24 h)**: the first run after 05:00 UTC. It feeds the device baseline. (This is not a "PDF run": PDF reports, triage and the daily briefing were removed.)
- **Event window**: one setting (`event_window_minutes`, default 5 min) that sets the correlation window, the review job's coverage and how long a group waits to **settle** before it is reviewed.
- **Lookback window**: how far back the review job looks on each run.
- **Correlation**: linking events that are about the same activity.
- **Candidate (link)**: a pair of events that **share an entity** (an internal host, external IP, domain or account) and score at least 1.5. Candidates come from statistics, not AI. Nothing is linked just for being close in time.
- **Entity**: a host, IP, domain or user account that events can share.
- **Correlated group**: an event plus everything linked to it. The event reviewer labels the whole group together.
- **Settled**: the moment a group stops changing (one event window with no new links). Then the event reviewer can label it.
- **Decision model (clef)**: Cloudflare's "System One" model. It writes no text and only answers "related? yes/no" with a probability, once per candidate link. It decides **links only** and never labels events. **clef-flash** is the smaller, faster and less accurate version.
- **System One decision API**: the standard loopback interface (`/v1/systemone`) the decision model is served on.
- **Event reviewer** (the event reviewer model): the AI stage that **labels** each event *suspicious*, *benign* or *expected*, writes the reason, lists artifacts, and may copy an earlier note. Earlier names were "reviewer" and "correlation reviewer".
- **Researcher / event research / Send to research**: a deeper AI investigation of one event. It runs only when a person clicks Send to research, and it writes a **research note**.
- **Ask AI**: the chat page, where you ask questions with Elasticsearch (and optionally web search) tools.
- **Enrich / enrichment**: adding research, notes and artifacts to an event.
- **Indicator hunt**: when the AI reads a threat report, it searches the last 30 days of our logs for the attacker indicators named in that report.
- **Web search (Firecrawl)**: the AI's web look-ups. These carry only public facts and never send a LAN IP, MAC or internal name. Results are cited as [W1], [W2] and so on.
- **Review limits**: switches that keep events out of AI review: event-type pairs to skip, max links per event, and **Never send** rules.
- **Awaiting research**: events queued for research. They never drain on a schedule, only when someone clicks.

## 4. Verdicts, labels and badges

- **AI label / verdict**: the event reviewer's call. **suspicious**, **benign** or **expected**. Research notes may also say *malicious* or *needs-review*.
- **Priority (research notes)**: **Investigate** means look now, **Review** means look when you can, and **Info** means explained and benign.
- **Severity**: **high / medium / low** is how serious the rule considers it.
- **Confidence**: how sure the AI is. High confidence needs **multiple independent indicators** pointing to the same issue (`min_indicators`, default 2).
- **Indicator**: one independent piece of evidence behind a verdict.
- **Person's verdict / owner verdict**: a human's Expected/Benign/Suspicious call. **It always outweighs the AI's label.** A **scoped verdict** closes any event that shows all of the ticked artifacts.
- **⏳ Pending review**: the event's group hasn't settled yet, so it has no label. *queued* means it opened after the reviewer's last pass. *links deciding* means clef is still working on it.
- **⊘ Not reviewed: reason**: the reviewer won't label the event. Possible reasons: a person cleared it, it is excluded by limits or a suppress rule, it failed 3 times, or the reviewer is off. Every open event shows a label, Pending or Not reviewed, never a blank.
- **AI verdict pop-up**: tap any verdict badge to see the label, confidence, reason, cited pages, researched artifacts, the group, and what auto-close did with it.
- **✨ flare (AI provenance flare)**: the purple mark on every piece of AI-written text. Hover over it to see the model and when it was written. Rule-based text (Fix-list "How to fix", risk scores) has no flare.
- **📵 push suppressed (expected)**: the alert was judged expected, so it didn't buzz your phone.

## 5. Artifacts and notes

- **Artifact**: a concrete thing that ties events together: a **file**, **process**, **user**, **IP** or **DNS** name. Each one has a relation and a decision (benign/expected/suspicious).
- **Known artifacts**: artifacts read straight from the event text before any AI review. They are marked *info*.
- **Correlated artifacts**: artifacts the event reviewer lists for a confirmed link.
- **🔬 Researched artifact**: an attacker indicator (domain, URL, IP or hash) the AI found in a threat report and then searched our last 30 days of logs for. It is marked ***seen here N×*** (with the devices) or ***not seen here in 30 days***.
- **🔭 Query artifact**: an Elasticsearch search the AI ran, saved so you can open it in Kibana. **≈** means the Kibana version is an approximation of the search.
- **Research note**: the AI's write-up for one event: verdict, priority, summary, evidence and sources. Notes carry over to later repeats of the same event.
- **Copied note**: a research note the event reviewer reused from an earlier matching event, marked "Copied by the reviewer… Not re-researched."
- **Event note (📝)**: a person's note on an event. Notes written by Users start **pending** and no AI sees them until an admin or defender approves them.
- **Host / Internet / DNS note**: a note about a device, an external IP or a domain. When one is **accepted**, the AI treats it as authoritative and can't edit it. When one is **rejected**, it is never sent to the AI.
- **Profile note**: an automatic count note per IP or account (frequent IPs, users seen). These are counts, not verdicts.

## 6. Closing, hiding and alerting

- **Check off / accept**: tick the box to say "I've looked and I'm satisfied." This is the only way a person removes an event from Open events. It carries over to repeats.
- **Ack**: the stored record of a check-off. It is keyed on the event's identity, so a repeat with the same key stays closed.
- **Group key**: makes repeats that differ only in their numbers count as one row on Open events.
- **🚫 Suppress rule**: hides events like this one from now on. They are still correlated and reviewed in the background.
- **Mute rule**: the old alert-only version of suppress. Existing rules still apply, but new ones can't be created.
- **Clear (segmentation)**: marks a flow as expected everywhere: Posture, Fix list, Lateral movement and Risk.
- **Auto-close**: Syn closes events the event reviewer labels expected or benign, but only if every **guard rail** agrees. Guard rails include protected categories (admin access, threat intel), no suspicious activity on the same host, and enough confidence.
- **Expiry**: an AI closure older than `expire_days` reopens if the event repeats. A person's closure never expires.
- **Host hold**: a suspicious event on a host reopens AI closures of that host's recent events.
- **Reopen**: puts an auto-closed item back, and auto-close then leaves it alone.
- **Advice / What to do**: a second, plain-language verdict written for the person who uses the device. It covers when it happened, what happened, the likely cause, and what to do if it was them and if it wasn't. For Users, this advice **is** the alert. Syn says **"⛔ Stop using this device"** only when it is 100% sure.
- **Wait for AI verdict (push hold)**: phone alerts wait until the group is labelled. Expected verdicts don't buzz. If no verdict arrives within `push_hold_max_minutes`, the alert goes out marked **AI review unavailable**.

## 7. People and roles

- **Admin**: can do everything, including settings, users, AI models, auto-close and schedules.
- **Network defender**: does analyst work (check off, notes, suppress, review limits, Ask AI) but can't change settings.
- **User**: sees only the devices assigned to them, on the **My devices** page. They get alarms only for confident suspicious verdicts (≥ 0.8 with 2+ indicators, or a verdict the owner marked).

## 8. Developing Syn

- **Build**: rebuild and redeploy the dashboard (`dashboard/deploy.sh`) so a change is live for testing. No tests, scans or commit.
- **Ship**: `ship.sh` runs every test and security scan, then commits and pushes. **Any open security finding aborts it**, and there is no bypass.
- **Security finding**: a problem the security scans (semgrep, gitleaks and others) found in Syn's own code. It must be fixed before shipping.
- **Sensitive-data gate**: a ship check that rejects real IPs, host names and device names in docs, examples and code. Site addresses live in the database's `cfg` table, never in git.
- **KPIs**: the numbers on the AI pipeline pages: rates per minute or hour, token use, queue sizes and timings.
