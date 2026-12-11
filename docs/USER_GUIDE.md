# Syn user guide

Syn is the network defender dashboard.

This guide covers everyday use of the Syn dashboard: what each page shows, how to work through alarms and findings, how notifications work, and how to use the AI features. For installation see [SETUP.md](SETUP.md). For how events are linked to each other, see [CORRELATION.md](CORRELATION.md). For who can see and change what, see [ACCESS_CONTROL.md](ACCESS_CONTROL.md). For the record of user actions and AI conversations, see [AUDIT_LOG.md](AUDIT_LOG.md). For step-by-step investigation workflows (troubleshooting, DNS tunnelling, lateral movement, insider threat and more), see [PLAYBOOKS.md](PLAYBOOKS.md).

> Screenshots in this guide come from a real dashboard with every IP address, MAC address, host name and account name replaced by placeholders (`192.0.2.x`, `host-N`, `site-N.example.com`, `alex`). Your dashboard shows your real names.

## Contents

1. [What Syn does](#1-what-syn-does)
2. [Signing in and your account](#2-signing-in-and-your-account)
3. [Finding your way around](#3-finding-your-way-around)
4. [Notifications and alerts](#4-notifications-and-alerts)
5. [Working through findings](#5-working-through-findings)
6. [Page by page](#6-page-by-page)
7. [AI features](#7-ai-features)
8. [Phones and tablets](#8-phones-and-tablets)
9. [Admin tasks](#9-admin-tasks)
10. [FAQ and troubleshooting](#10-faq-and-troubleshooting)
11. [Glossary](#11-glossary)

---

## 1. What Syn does

Syn watches the home network and the computers on it and tells you what changed, what looks risky and what to fix.

| When | What runs | What you get |
|---|---|---|
| Every event window (default 5 minutes) | **Urgent watcher (the Elasticsearch pull).** Fixed rules, no AI. | Alerts on the Alerts page and push notifications for serious, new events. |
| At least once per **event window** (the **review job**; interval set on the Configuration page, run at most one event window apart, on a grid starting at 05:00 UTC) | **Collection and analysis.** | A new *snapshot*: everything that reached Elasticsearch since the previous run plus one event window before it, so nothing falls between runs. Earlier research notes are reused for repeat events. Events are researched only when you click **Send to research**. |
| Continuously (the correlation worker, every 5-60 s) | **Correlation and the event reviewer.** | The decision model decides each candidate link as it appears. Linked events form a **correlated group**; once the group has **settled** (its newest event is one event window old and no link is undecided; Suricata, syslog and host alerts arrive through the event stream within about a minute, so their groups are labelled about a minute after the window ends) the event reviewer labels the whole group with one call. Until then its events show **⏳ Pending review · settles at HH:MM**. |
| First run at or after 05:00 UTC (1 AM Eastern in summer) | The same run, always over 24 hours. | A full-day snapshot, the only kind that goes into the device baseline. |
| All the time | The **decision model** and the **event reviewer**, local AI models. | The decision model decides which events are really related; the event reviewer labels each event suspicious, benign or expected and explains why (see [AI pipeline](#ai-pipeline)). |

The data comes from:

- **Security Onion:** Zeek connection logs, Suricata IDS alerts, DNS and TLS.
- **Elastic Agent** on each computer: Elastic Defend, osquery, logins and system logs.
- **The UniFi gateway:** IPS events, firewall flows, admin sign-ins and configuration changes.

Syn only reads data. It never changes the network, the gateway or Security Onion.

---

## 2. Signing in and your account

- Open the dashboard at the address you were given (HTTPS). Your browser may warn about the certificate the first time, because it is a private certificate for the home network.
- **More → My account** shows who you are signed in as and lets you change your password. Changing it signs out your other browsers and phones; the one you are using stays signed in.
- If you are locked out after too many wrong passwords, wait for the lockout to expire or ask an admin (see [Users](#9-admin-tasks)).
- The badge next to your name shows your role: **Admin** (everything), **Network defender** (sees everything, can't change settings) or **User** (only the alerts and events of the devices assigned to you; you get a **My devices** page and **Alerts**). Details: [ACCESS_CONTROL.md](ACCESS_CONTROL.md).


<img src="img/login.webp" alt="Syn sign-in page on a computer: the Syn logo and a username and password form" width="560"> <img src="img/login-phone.webp" alt="Syn sign-in page on a phone" width="200">

---

## 3. Finding your way around

### Header

| Item | What it does |
|---|---|
| **Overview** | The summary page. |
| **Alerts** | Urgent alerts from the watcher (every event window, default 5 min). The number is your unread count. |
| **Open events** | Your to-do list: every event nobody has accepted (checked off) yet, of any age. Not time based; repeats of one condition are one row. The number is how many are open; the page lists at most 5000 rows (most severe and newest first). See [Open events vs Posture](#open-events-vs-posture). |
| **Security ▾** | Posture, Threat intel, ATT&CK, Risk, Fix list. |
| **Network ▾** | Network map, Lateral movement, Network artifacts, Traffic map, **Users** (accounts seen in the logs and their usual patterns; the dashboard's own logins are under More → Dashboard users). |
| **Devices ▾** | Hosts (everything on the network), Endpoints (computers running the Elastic Agent) and Notes (what the AI and people have written about devices and events). |
| **More ▾** | Ask AI, AI pipeline monitoring, AI pipeline configuration, Checked, Dashboard users, Configuration, Settings (policy and site values, as tables) and Audit log (admins). |
| 🔔 | Unread urgent alerts. Click to open Alerts. |
| **🕒 Time range** | The start and end of the time you are looking at (your local time). The last 24 hours are shown by default. Click it to set a **Start** and **End** date and time, or use a quick button (**Last 1h / 3h / 6h / 24h / 3d / 7d / 30d**). See [Choosing a time range](#choosing-a-time-range). ⟳ reloads the data (on the default window it moves to the newest last-24-hours). |

**Back button.** When a window, popup or the phone menu is open, the browser **Back** button (or the back swipe on a phone) closes it and leaves you on the same page; in the welcome setup it goes back one step. With nothing open, Back goes to the previous page as usual.

### Choosing a time range

Every page except Alerts shows the selected time range: Overview, Posture's findings, Threat intel, ATT&CK, Risk,
Network map, **Lateral movement**, Network artifacts, Traffic map, Users, **Devices (including New devices)** and Endpoints.

- **The last 24 hours** (the default when you open the dashboard) is collected in the background every 15 minutes, so it
  loads at once. It is at most 30 minutes old; ⟳ moves it to the newest one.
- **Any other range** is collected for exactly that time from Security Onion and UniFi. It takes about 20 seconds to a
  couple of minutes, depending on the length; the page shows the progress. Ranges are kept on the dashboard, so opening
  the same range again is instant (the last 30 are kept).
- **Limits:** at least 15 minutes, at most 31 days, starting at most 120 days ago, and the end can't be in the future.
  Security Onion only keeps network logs for a limited time; older ranges come back mostly empty.
- **New devices** in a range are devices whose *first ever* sighting falls inside it.
- **Baseline comparisons** (traffic spikes, NXDOMAIN spikes, …): a range's volumes are scaled to 24 hours before they
  are compared with the device's normal day, so a 3-day range isn't flagged just for being longer. "Went silent" is only
  checked for ranges of 24 hours or more.
- **Trend charts** show the daily baseline records inside the range (or all of them when fewer than two fall inside).
- **Review runs are not loaded by the page.** The review job's runs feed the pipeline (Open events, the Fix list,
  correlation, research notes, AI verdicts, the threat-intel trend), which keeps what it needs in the database. The page
  itself only ever loads time ranges. Correlation and AI verdicts shown for a range come from the review run that ended by
  the end of the range.
- A range never changes the baseline or the device registry.
- The range stays selected while you move between pages and when you reload the browser tab.

The **Audit log** has its own From / To fields (see [More → Audit log](#more--audit-log)).

### Boxes

Every page is made of boxes (cards).

- **ⓘ About this box:** the small *i* next to each box title explains what the box shows, where its data comes from and how to use it. Click it again, press Esc or click elsewhere to close it.
- **Collapse or expand:** click a box's title. The first three boxes on a page start open. Boxes of the same width sitting side by side in one row (such as a row of small charts) open and close together. A collapsed box loads on demand: its charts, AI labels and notes are fetched and drawn only when you open it (charts further down the page are drawn as you scroll to them), so pages with many boxes open faster.
- **More below ↓:** a long box scrolls inside itself. While there is more below, a gold *More below ↓* button and a gold edge show at its bottom (tap the button to scroll down); both fade away once you reach the end of the box.
- **Rearrange:** drag a box by its ⠿ grip.
- **Resize:** drag a box's bottom-right corner (on phones, height only).
- **Remembered:** your layout is saved per page in this browser. **Original order and sizes** at the bottom of a page puts it back.

### Tables

- Click a column header to sort, and use the filter box to search.
- Many rows are clickable and open the device, host or detail behind them.
- **Charts drill down:** click a bar, slice or line to open the filtered list behind it. A chip at the top shows the active filter; click ✕ on the chip to clear it.

### Buttons you will see on rows

| Button | Meaning |
|---|---|
| ☐ (check box) | **Check off**, meaning "I've looked at this". The item is hidden from its list. See [Checking things off](#checking-things-off). |
| ☐ **Clear** (green) | On segmentation violations: "this flow is expected". See [Segmentation](#segmentation-violations). |
| 💬 | **Ask AI** about this item. See [Ask AI](#ask-ai). |
| gold magnifier | **Open in Kibana**: a list of links to the raw events behind this item in Kibana Discover (IDS alerts, Zeek connections/DNS/TLS, endpoint and syslog events), already filtered to the IPs, host, signature or process involved and to the item's time range (or the snapshot window). On gateway events it also links to the UniFi web app (Security detections, Flows; search for the source IP there). Shown on baseline findings, IDS events, host findings, beacon candidates and gateway events, and on every row of **Open events**. Searches the AI ran in Elasticsearch show up as clickable Kibana links too (see [Related events](#related-events)). |
| **Related** (number) | Other events linked to this one. Click it for the list. See [Related events](#related-events). |
| ✨ *verdict* | The AI's research note on this event. Click it to read it. See [Research notes](#research-notes-on-events). |
| ✨ *model name* | Marks text written by an AI and which model wrote it. |

![Baseline findings table with Host IP, Last seen and the filter box](img/posture-baseline-findings.webp)

*Host findings on Posture: check box, 💬 Ask, Related count and the ✨ verdict button on each row.*

Tables with many rows (baseline findings, host findings, IDS events, Zeek weird) have a filter box above them. Baseline findings, host findings and threat-intel hits show an **Occurred** column: when the activity actually happened, taken from the Elasticsearch records behind the row (the first and last Zeek / Suricata / endpoint / auth-log record time inside the selected range), not when Syn processed it. The times are looked up in the background and fill in a few seconds after the page opens (… while waiting, — when there is no record behind the row, such as an agent-offline or Kubernetes inventory finding). IDS signatures and gateway events already show their own record times. Baseline findings also show the **Host IP** of the device they are about.

---

## 4. Notifications and alerts

The watcher (every event window, default 5 min) records a **detection** for things such as:

- a device that has never been seen before;
- a severity-1 IDS hit, or an IDS hit in a malware, command-and-control, exploit, privilege-gain or coin-mining category at any severity (signatures on the known-benign list are skipped);
- a threat-intelligence match (a connection to or from a known-bad address);
- a new port open to the internet;
- DNS tunnelling;
- failed admin logins;
- a serious problem on a computer, such as an agent going offline or a suspicious process.

Detections are not pushed or listed on their own (the IDS hits, threat-intel matches and findings behind them stay on **Open events**); only those the review finds suspicious at medium or high severity are promoted to **Recent alerts** (bell, push). Tap an alert to open the event reviewer's verdict and explanation right under it (admins and defenders also see research and notes there). The Alerts page is read-only: nothing is checked off from it. The watcher mutes a repeat of the same detection for 12 hours.

### What to do (advice for the device owner)

Every reviewed alert also gets a second, separate verdict: advice written as a security analyst would give it to the person who uses the device, in plain language. The **What to do** column shows the action, and tapping the alert shows the analyst's note: a few sentences the AI model writes for that one alert (never a fixed template). It says when it happened (local time), what the device did with the concrete site, app and amounts, the everyday thing that usually causes it so the person can recognise what they were doing, and what to do if it was them and if it was not. For example: *"Syn detected your laptop letting 4 computers on the internet connect to it on Wednesday between 6 and 9 PM, sending them about 2 MB. This is what usually happens when a torrent app such as qBittorrent or uTorrent is open. If that was you, quit the app when you are done; if you don't have one, tell the security team so they can check the laptop."* Extra steps follow when the note does not already cover them.

**Confidence and who sees what.** High confidence needs multiple independent indicators all pointing to the same issue. The event reviewer lists its indicators; a suspicious verdict with fewer than two is held at 0.7 confidence or less. Admins and defenders see every verdict, low confidence included. A User only gets an alarm (Alerts page or phone) when the verdict is suspicious with confidence of at least 0.8 and two or more indicators, or when the network owner marked it suspicious. Baseline-finding alarms (a device's last 24 h against its ~30-day history) never go to Users at all.

Admins change these numbers under **More > Settings > Site** (they apply within seconds):

| Setting | Default | What it does |
|---|---|---|
| `min_indicators` | 2 (1-5) | independent indicators of the same issue needed for high confidence, for a User alarm and for *stop using this device* |
| `few_indicators_max_confidence` | 0.7 | highest confidence a suspicious verdict keeps with fewer indicators |
| `user_alert_min_confidence` | 0.8 | lowest confidence of a suspicious verdict that reaches Users |
| `stop_device_min_confidence` | 1.0 (0.5-1) | confidence the advice needs before it says *stop using this device* (1.0 = 100% sure) |
| `baseline_alerts_to_users` | off | send baseline-finding alarms to Users too |

| Action | When |
|---|---|
| ✅ Nothing to do | harmless, or the team handles it |
| 👀 Keep an eye out | keep using the device, watch for one specific thing |
| ⬆️ Update your device | an update or patch fixes it |
| 🔑 Change a password | an account may be exposed |
| 🚫 Stop visiting this site / Stop using this app | a named site or app is the problem |
| ⛔ Stop using this device | only when Syn is 100% sure the device itself is compromised (multiple independent indicators all pointing to the same compromise, such as a known-malware file AND confirmed attacker traffic, and a suspicious verdict at full confidence); otherwise the analyst picks a milder action and writes the message to match |

Users see the advice first (the analyst's reasoning sits below it as Analyst's notes); admins and defenders see it as its own section under the reviewer's verdict. On **Open events**, an event that raised an alert shows the same advice as a collapsed **💬 Advice for the device owner** arrow in its detail window. The advice is written by the event reviewer model after each review pass (a few alerts per pass, newest first) and rewritten when the alert, the verdict or the research changes; until then the column says *advice coming*.

For Users this note **is** the alert: it is the line on their Alerts page and the text of their phone notification (the headline is the notification title). When an alarm becomes ready for a User and its note is not written yet, Syn writes it on the spot; if the model cannot, the alarm waits up to 30 minutes for the note and then goes out with a short plain line instead (for example *"Kitchen tablet: possible phishing or scam website visited."*).

### Getting push notifications

1. Open **Alerts**.
2. Under **Notifications on this device**, tap **Enable** and allow notifications when the browser asks.
   - **iPhone and iPad:** first add the dashboard to the home screen (**Share → Add to Home Screen**), open Syn from that icon, then tap Enable.
3. Under **Which devices alert me**, choose **All devices** or pick only the devices you care about (for example your own laptop and phone), then **Save**. Users see **Your devices** instead: a read-only list an admin assigns on the Users page.

Push is set up per browser or phone, so do it on each one you use. The device choice belongs to your account.

### Phone alerts wait for the AI verdict

With **Wait for AI verdict before phone alerts** on (the default; admins change it under **More > Settings > Site > `push_wait_for_ai`**), an urgent alert does not buzz your phone the moment it is raised. It waits until the event reviewer has labelled the alert's whole correlated group, so the notification can tell you what the AI thinks:

- **Meanwhile** the alert is already on the Alerts page with the **⏳ Pending review** badge.
- **Suspicious, malicious or unknown:** you get the notification with the verdict and confidence, the reviewer's one-line reason and how many events were reviewed together. These verdicts always notify.
- **Expected or benign, and every auto-close guard rail agrees** (no protected category such as admin access or threat intel, no suspicious activity on the same device, confident enough): no phone notification at all. The alert still shows on the dashboard (and is auto-closed as usual). Its verdict pop-up says **📵 push suppressed (expected)**, so you can always check what was kept off your phone.
- **Expected or benign, but a guard rail objects:** you are notified, and the notification says which guard rail.
- **No AI verdict in time:** if the verdict has not arrived after **`push_hold_max_minutes`** (default *0 = auto*: the event window + 5 minutes, so 10 minutes with the default 5-minute window), or the event reviewer is off or failing, or the event is *Not reviewed*, you are notified anyway, marked **AI review unavailable**. An urgent alert is never dropped without a notification or a suppression note.

Turn the switch off to get every urgent alert immediately, without AI context, as before.

### Reading alerts

**Recent alerts** lists the last 30 days, newest first. Unread alerts are highlighted. **Mark all read** clears the counter: for admins and network defenders it marks every alert read for everyone, for a User only for themselves. Admins and defenders also see **Verdict**, **Research**, **Notes** and **Artifact notes** columns; click a row to open the event with its related events. Users see When, Level and Alert.

**Noisy alerts (admins and network defenders).** Use 🚫 **suppress** on an alert (the same dialog as for findings): alerts like it are hidden from the feed and stop appearing, but still go through correlation, research and review. Suppress rules are listed and removed under Settings → Configuration → Suppress rules. Alert *mute* rules from earlier versions are still applied (a matching alert is stored already **cleared**: no push or chat message, not unread, not sent to the AI) and are listed in the **Alert mute rules** card on the Alerts page; **show cleared (N)** lists what they cleared and **Remove rule** deletes a rule and brings its alerts back. New mute rules can no longer be created.

![Urgent alerts page](img/alerts.webp)

---

## 5. Working through findings

### Severity and priority

| Term | Where | Meaning |
|---|---|---|
| **Investigate / Review / Info** | Research notes | The AI's priority. *Investigate* means look at it now. *Review* means look when you can. *Info* means explained and benign. |
| **high / medium / low** | Baseline and host findings, IDS | How serious the rule considers it. |
| **malicious / suspicious / needs-review / benign / expected** | Research notes | The AI's verdict after looking into it. |

### Checking things off

When you have looked at an alarm or finding and are satisfied, tick its check box.

- The item disappears from the open list (Posture still shows it, greyed, with who checked it off).
- **show N checked** in a box's title brings checked items back into view.
- **Unchecking** restores an item in its list.
- **Carries over:** checking off is remembered across snapshots, so the same finding stays checked when it shows up again.
- **Nothing ages out.** Accepting (checking off) is the only way an event leaves the **Open events** page; the time range you picked does not hide an unchecked event, however old it is. Posture, by contrast, only shows the selected time range (see [Open events vs Posture](#open-events-vs-posture)).
- **Gateway events** (Posture → Gateway security) are grouped: one row per UniFi event type + source + destination, with a **Count** and **Occurred** (first – last), sorted by severity. On Open events the same repeats are one row (`gw|<type>|<src>|<dst>`). Checking a row off covers every repeat, now and later, on both pages. They can be checked off and suppressed like findings. The 30-day threat rows at the bottom of that card can be checked off, but have no correlation event, so the suppress dialog offers only the name, not artifacts.

![Gateway events card with check boxes and suppress buttons](img/posture-gateway-events.png)

### Segmentation violations

The network is split into zones (for example main, IoT, servers, guest). The **network policy** (More → Settings) says which zone may talk to which. A *segmentation violation* is a connection the policy doesn't allow.

- **Severity is by port:** *high* = admin/remote-control ports (SSH, RDP, SMB, WinRM, databases, Docker/Kubernetes APIs... the same set as Lateral movement); *medium* = odd ports that are neither admin nor standard; *low* = standard ports (HTTP, HTTPS, DNS, mail, etc.). Lists come from the network policy on More → Settings (`sensitive_ports`, optional `standard_ports`). On **AI pipeline configuration** the three levels are separate categories (Segmentation: high / medium / low), each switched between *review* and *skip* in the event-type matrix of AI pipeline configuration → Review limits.
- If the flow is expected (for example your laptop managing a server over SSH), click the green **Clear** box on **Posture → Segmentation violations**, or the Clear box on **Lateral movement**.
- **What clearing does:** the flow is hidden on Posture and shown as allowed on Lateral movement; it stops counting toward host risk and is left out of correlation; and it folds into **show N checked** under Segmentation violations on Posture (the **Cleared segmentation** list is on Lateral movement). (Segmentation violations are not part of the Fix list.)
- **To bring a flow back:** uncheck it under **show N checked** in Segmentation violations, or in Cleared segmentation on Lateral movement.
- For a permanent rule, ask the admin to add an `allow` entry to the network policy on **More → Settings**.

![Segmentation violation with the green Clear check box](img/posture-segmentation.png)

### Related events

Events that share a host, an IP address, a domain or an account, happen close together, or map to the same ATT&CK technique are proposed as *related* by a script. The decision model (an AI model) confirms or rejects each link. For each confirmed link the event reviewer (another AI model) lists the **correlated artifacts** (files, processes, users, IP addresses and DNS queries that tie the two events together), with a one-line relation and a decision: *benign*, *expected* or *suspicious*. Each artifact carries a flare showing which AI model wrote it. Click the Related count on an event to read them. When the event reviewer collected host state through Velociraptor for an event, its Open events window also has a **Velociraptor queries used** dropdown right under the Elasticsearch queries: one line per host with what was collected, why, and **Findings** - a short plain-English summary of what the collected data shows (or why it failed). It is not shown when no Velociraptor query ran.

The popup also lists artifacts for each related event before any review has happened. They are read from the event itself: the users, processes, files and DNS names it names, plus its host IP and destination IP, each marked *info* until the event reviewer decides. When the event reviewer or event research searched Elasticsearch for an event, each search is kept as a **🔭 query** artifact with its hit count and the model's flare; click it to open the same search in Kibana Discover (searches with aggregations or complex clauses open an approximation, marked ≈). Each related event also shows when it happened. When **Classify events** is on (AI pipeline configuration → Review limits), an event whose correlations have all been reviewed gets a **🏷 suspicious / benign / expected** flair next to its notes button; click it for the reason. Each artifact has a 📝 button: add your own notes on that file, process, user, IP or DNS name. The event reviewer reads them in later reviews (together with the research notes on the events and the AI-written host notes; it bases its *benign* and *expected* artifact decisions on these notes and names the note it relied on), and they also appear on the host's page. Links confirmed before this feature get artifacts only when they are reviewed again.

The **Related** column shows how many links an event has. Click it to see them, each with the decision model's verdict and the correlated artifacts, then click any one to jump to it. Details: [CORRELATION.md](CORRELATION.md).

![Related events popup](img/related-popover.png)
*The Related popup: each linked event with the model's verdict, its reason and the script's evidence.*

### Research notes on events

The scheduled review job does **not** research events: that costs the most tokens. Its event reviewer reuses an earlier note when an event repeats one already researched. A new event is researched only when you open its 📝 and click **🔬 Send to research**; the research is then done for that one event.

A repeat of an event on the same host within the verdict-reuse window (AI review page, default 24 h) is not run through the AI pipeline again: it takes the earlier run's verdict. Such **recycled verdicts** carry a **golden recycle logo** next to the label (event lists, the event window, its variants, the firing the verdict was recycled for, and Alerts); hover or long-press it for the original run's time and when it runs again.

An event with a note shows a **✨ verdict** button next to its Related count. Click it to read:

- the verdict and priority;
- a short summary;
- what was checked and found (hosts, ports and times);
- links to the sources the AI actually read;
- the **🔬 researched artifacts**: the attacker indicators from those sources, each checked against your logs (see below).

Notes carry over to the same finding in later snapshots, and are refreshed when the evidence changes. *Written for an earlier run* means the numbers may have moved since. The **AI pipeline monitoring** page shows how many events have notes.

![Research note popup with verdict and summary](img/research-note.png)

AI notes can be wrong. Treat them as a well-informed second opinion, and check the evidence before acting on anything important.

**Notes stay with the item.** A research note is stored on its own and never expires. If a finding has dropped out of the newest snapshots (for example because it was checked off), its ✨ button still appears: the page fetches the saved note by the finding's text. Only an admin using *Clear notes* on the AI pipeline pages removes notes.

**Times seen (👁).** Next to the Related count each event shows **👁 N×**: the number of snapshots it has appeared in (for an alert, how many times an alert with the same text was raised). Counting started when this feature was added. Hover for the first and last time it was seen.

### Researched artifacts

When the AI looks an event up on the web and finds a **threat report** (a write-up of an attack or campaign), it does
not stop at citing it. It reads the report, picks out the **attacker's own indicators** the report names (the
malicious domains, script URLs, server IPs and file hashes), and searches the **last 30 days of your network's logs**
for every one of them. It also checks whether any earlier Syn event named them. What it finds goes into its verdict
and stays on the event as **🔬 Researched artifacts**.

Where to see them: the AI verdict pop-up (tap the label), the event's window on **Open events**, and the review panel
on **Alerts**. Each row shows:

| Part | Meaning |
|---|---|
| **🔬 researched artifact** tag | Found by the AI in a report it read for this event, not in the event itself |
| Kind and value | *dns* (domain), *url*, *ip* or *hash*, e.g. `loader-example.cc` or `https://loader-example.cc/track.js` |
| **seen here N× in 30 days** (red) | A device on your network did reach it. The devices, how many times and the last time are next to it; hover for first / last and the log types |
| **not seen here in 30 days** (green) | No DNS lookup, TLS or web connection, IDS alert or endpoint record of it |
| *named in N earlier Syn events* | Syn has seen this indicator in an event before |
| *from [W2]* | The report it came from. Click to open it |
| 📝 / 🔎 | Add your own note on it (the AI reads it next time), or search for it in Kibana |

The list header sums it up (*2 seen in this network* or *none seen in this network*) and opens by itself when
anything was seen.

**Each indicator also gets an artifact note.** Syn files a note on the domain, IP or hash saying it is **malicious**
(attacker infrastructure named in a threat report), whether it was seen on your network, and a **link to every
article that named it**. Tap 📝 on the artifact to read it; domain and IP notes are also on **Network → Network artifacts**. A later report naming
the same indicator adds its link to the same note. The AI reads these notes on every later event that shows the
indicator, so if a device contacts it next month the verdict starts from the report. If a note is wrong, **reject**
it (admins and defenders): the AI never changes a note a person approved or rejected. Only real threat reports are
used: IP / hash lookup pages, scanner and reputation sites and vendor documentation never produce these notes.

**How to read it.** The researched artifacts answer the question the report's headline cannot: *did the attack reach
you?* Suppose a phone looked up a legitimate analytics service, and a report says that service was hijacked to serve
a malicious script from `loader-example.cc`:

- **Every indicator *not seen here*.** The phone loaded the hijacked service, but the attacker's loader and servers
  never answered it from your network in 30 days. Exposure, not compromise. The AI says so in its reason.
- **An indicator *seen here*.** A device did reach the attacker's infrastructure. Treat it as an incident: open that
  device, look at what happened around the listed times, and use 🔎 to pull the raw logs (playbook
  [Using research to enrich an event](PLAYBOOKS.md#18-using-research-to-enrich-an-event)).

This happens in the automatic review when web search is on for the event reviewer (AI pipeline configuration → Event
reviewer look-ups), and in **🔬 Send to research** for every report the researcher reads. The 30-day window is limited
by how long your logs are kept. Indicators the report itself calls harmless, the vendor's own domains and big
platforms are left out. Details: [CORRELATION.md](CORRELATION.md#indicator-hunt-from-a-cited-report-to-researched-artifacts).

### Managing notes

Notes are what Syn knows about your network. The AI reads them before it judges a device or an event, so keeping them accurate directly improves its verdicts. There are two kinds, and each has its own review buttons.

**Who writes notes**

| Note | Written by | Where you see it |
|---|---|---|
| **Host notes** (a device, endpoint or account) | The event reviewer and event research (✨ AI), and people (👤) | Each device and endpoint page (Devices → Hosts → click a host) |
| **Internet notes** (an external IP or range, a domain or subdomain, or a TLS certificate) | The same, keyed by IP, by domain or by certificate fingerprint | **Network → Network artifacts** |
| **Event notes** (one event) | People, with the 📝 button beside an event's Related count | The 📝 popover, and grouped by signature on **Security → Event notes** |

**Accepting and rejecting host and Internet notes** (admins and network defenders)

Each host, endpoint, Internet IP and DNS note has review buttons:

| Button | What it does |
|---|---|
| **✓ Accept** | Marks the note as checked by a person. The event reviewer and event research get it as **authoritative**: they are told to rely on it and not to edit or delete it, and the server refuses any AI change to it. Nightly consolidation never merges it. Your name and the time are recorded. |
| **✕ Reject** | Keeps the note (shown struck through) but **never sends it to any AI**: not the event reviewer, event research, Ask AI or artifact matching on other hosts. The AI cannot edit or delete it either. |
| **↺** | Undo: back to *not reviewed*. |

A note nobody has reviewed is still read by the AI, but as an unverified AI note (or, if a person wrote it, as a person's note). The AI may also rewrite, merge or delete unreviewed AI notes as it learns more.

When to use which:

- **Accept** a note that is right and should stay as written, for example "this host runs the nightly backup to the NAS", so the AI stops reworking it and relies on it.
- **Reject** a note that is wrong but that you want kept on record (so you can see what the AI got wrong). If you do not need it at all, **delete** it instead.
- **Correct** a note by deleting it and adding your own (👤 notes are authoritative already). Notes cannot be edited in place on the dashboard.

**A verdict can't cover a whole host.** If the only things ticked on an Expected / Benign verdict are the device or an internal IP, the form shows ⛔ and Save stays off: that verdict would mark *every* event on the host benign (a scan from it, a traffic spike, a new admin login). Also tick what is benign about the event (the kind of finding, the signature, the external IP or domain, the process, the account or the port), or untick everything so it covers just this event and its repeats. Host-only verdicts saved before this rule apply only to their own event; *Applies to → ⚠️ Every event on a host* on Security → Event notes lists any left.

**Filtering notes**

Every note list (a host's or endpoint's **Notes** card, an IP, range, domain or certificate page, and the 📝 popover on an artifact) has a filter bar once it holds two or more notes:

- **Written by:** one AI model (✨, e.g. `syn-reviewer-flash`), *Any AI model*, one person (👤), *Any person*, or **Syn correlation profile** (⚙️ Syn: counted from the correlation, no AI). Each choice shows how many notes it has. The card title then reads *(12 of 501)*.
- **Review:** not reviewed, ✓ accepted or ✕ rejected. **Category:** behavior, role, risk and so on. **Filter notes…:** words in the text or the artifacts.
- **✕ Clear** shows every note again. Your *Written by*, review and category picks follow you from host to host (a page that has no such note shows everything).

On **Network → Network artifacts**, **Written by** at the top of the notes section narrows the IP, domain and certificate lists to entries with a note by that author; the Notes, Latest note and By columns then count only that author's notes. **Security → Event notes** has the same kind of bar: **Written by** (each person), **Verdict** (expected, benign, suspicious, plain note), **Applies to** (its own event only, events with its artifacts, or ⚠️ *every event on a host*: a verdict whose only ticked artifacts are an internal IP or a device, which covers everything on that host), **Review** (approved, awaiting approval, rejected), **Expiry** (still counting or expired), the type and a text box that also searches the ticked artifacts. Card titles then read *(2 of 5 · 3 of 7 notes)*; **✕ Clear** shows everything.

**Approving event notes from User accounts** (admins and network defenders)

Notes and ✅/🟢/⚠️ verdicts written by admins and defenders apply at once and are authoritative. A User-role account can add notes only to events of its own devices, and those notes start as **pending**:

| Status | Effect |
|---|---|
| **Pending** | Shown to its author and to admins and defenders. **No AI ever sees it.** |
| **Approve** | The AI reads it as guidance from then on. If the note carries a verdict, the verdict now applies too (Expected/Benign move the event to Checked). |
| **Reject** | Kept, but never given to any AI. |

Pending notes are counted under **Awaiting approval** on **Security → Event notes**, with Approve / Reject on each note there and in the event's 📝 popover.

**Limits and housekeeping**

- Each host, account or domain holds at most a set number of notes (40 by default; admins change it with **Notes per host / user** on the AI pipeline pages). When a subject is full, the AI has to update or delete old notes before adding new ones.
- Unused notes expire. Every host, internet, DNS and pod note carries the date it was created and the date it was last used, and shows a ⌛ badge with the days it has left (hover for the dates). A note counts as used when an AI job reads it for an event or host it involves (event reviewer, event research, review job), or when someone edits, accepts or rejects it; each use restarts its clock. Opening a page or listing notes does not. A note unused for the set number of days (30 by default) is deleted (checked hourly). Admins change the days with **Note expiry** on the AI pipeline pages; 0 turns expiry off. Notes that existed before expiry was added got a full period from the day it was switched on.
- Nightly **host note consolidation** (AI pipeline configuration) merges overlapping, unreviewed AI notes. Notes written by people, accepted and rejected notes, and correlation profiles are never changed by it.
- Every add, delete, accept, reject and approve is logged with the user's name in the **Audit log**.
- The host pages and the Network artifacts notes tables count the accepted (✓) and rejected (✕) notes per device, IP or domain.

See [ACCESS_CONTROL.md](ACCESS_CONTROL.md) for exactly which role may do what.

---

## 6. Page by page

### Overview

The one-page summary of the selected snapshot.

![Overview page](img/overview.webp)

- **Tiles:** devices seen, total and internet traffic, connections, IDS alerts, high findings, unhealthy endpoints, threat-intel hits, capture loss, recurring issues, the highest-risk host and issues fixed.
- **Charts:** traffic per hour, top talkers, findings by severity and kind, devices by zone.
- **Health:** the endpoint fleet and the gateway's health.

### Alerts

Urgent watcher alerts and your notification settings (see [section 4](#4-notifications-and-alerts)).

### Open events vs Posture

Both pages list the same kinds of events with the same buttons, but they answer different questions.

| | **Open events** | **Security → Posture** |
|---|---|---|
| **Question it answers** | *What still needs a person's decision?* | *What happened in this time range?* |
| **Time range** 🕒 | **Not time bound.** The header's time range is ignored. An event stays until someone accepts it, whether it fired an hour ago or three months ago. | **Time bound.** Shows only what happened in the range chosen in the header. Pick another range and you see other events. Anything older drops off the page (but is still on Open events if nobody accepted it). |
| **How an event leaves** | **Only when it is accepted:** a person ticks its check box (or ✓ Check all), or an auto-close rule a person turned on in Configuration does it for them. Fix-list items and vulnerabilities also leave once the newest snapshot no longer lists them (and come back if a later one does), Watcher alerts are on the Alerts page, not here. Waiting, a quiet night or changing the time range never removes anything. | When the time range moves past it, or when it is checked off. |
| **Repeats** | **Collapsed.** One condition is one row however often it fires: the nightly numbers in its text (*145 conns*, *3,983 queries*) are ignored, one process talking to many remotes is one row (*N variants*), and one device breaking the same segmentation rule toward many devices is one row (*→ multiple devices (N)*). The **Seen** column shows how many times and how many variants. Click the row for every occurrence. | **Not collapsed.** Each finding is listed as that window reported it, with its own numbers, destination and row. The same condition can appear as several rows. |
| **Checking off** | Accepting a collapsed row accepts every occurrence and variant in it, so it does not come back next night under different numbers. | Accepts that one row. Check-offs and suppress rules are shared: whatever you accept on either page is accepted on both, and stays accepted in every time range. |
| **Use it for** | Working the queue down to zero. | Investigating a period: what the network looked like yesterday, last week or during an incident, including things already accepted (**show N checked**). |

In short: **Posture is the history, Open events is the backlog.** Accepting something on Open events means you have looked at it and are satisfied; it then leaves the backlog; uncheck it on Posture to undo it.

### Open events

Everything nobody has accepted (checked off) yet **that happened in the time range chosen in the header** (any firing of any variant inside it; a range ending now has no upper bound). The nav count follows the same range. An unreviewed finding from last week stays open until someone accepts it; pick a longer range to see it. Events do not expire. Only accepting them (by hand or through an auto-close rule you enabled) removes them. Fix-list items (vulnerabilities and misconfigurations) and watcher alerts are not on this page or in its count. They have their own pages, **Fix list** and **Alerts**, and most alerts also show up here as their own event (endpoint finding, IDS event, threat-intel hit, admin session). The nav item shows how many are open; the page lists at most 5000 rows, most severe and newest first.

**First occurred / Last occurred** are when the activity behind the event happened: the earliest and latest Elasticsearch record (Zeek connection, DNS or TLS log, IDS alert, endpoint process/network/file event, auth log) over every window the event appeared in. They are filled in every 15 minutes. Events with no record behind them (agent offline, silent device, Kubernetes inventory, code-scan alerts), or not looked up yet, show when Syn saw them instead, greyed and marked *(seen)*. In the detail window each firing is headed by the time it happened, with "Syn saw it …" beside it.

![Open events: one card per type, with check boxes, Ask, Kibana pivot, Related, verdict and note buttons](img/open-events.webp)

![AI verdict pop-up: label, confidence, the event reviewer's reason, when it was reviewed and the events reviewed together](img/verdict-popup.webp)

![An open event whose correlated group has not settled yet: the ⏳ Pending review badge with the time it settles](img/pending-review.webp)

- **Same cards and tools as Posture.** One card per type: Baseline findings, Endpoint (host) findings, IDS events, Gateway events, Admin sessions, Threat intel hits, Alerts, Triage alarms. Every row has the check box and 🚫 suppress button, 💬 Ask AI, 🔎 Kibana pivot (opens on the event's own time window, not the loaded snapshot's), the **Related** count and popup, the ✨ AI research verdict, the 🏷 event reviewer classification (*suspicious*, *benign*, *expected*), your 📝 notes and the 👁 times seen. Tables sort and filter like everywhere else.
- **Repeats are one row (unlike Posture).** A finding's text contains numbers that change every night ("145 conns", "3,983 queries"), so on Posture one condition shows up as a new row in each window. Open events groups:
  - rows that differ only in those numbers (IPs, ports and MACs still tell them apart);
  - list findings (*new-tls-server*, *iot-new-domain*, *iot-new-network*, *iot-raw-ip*, *new-software*, *new-internal-peer*) that name the same servers, domains or programs in a different order. A Posture time range can list them in another order than the 5-minute run did, and a check-off or AI auto-close of one counts for the other;
  - host findings of one process on one computer that differ only in the remote side (*N variants*);
  - segmentation findings of one device and one rule toward several devices (*→ multiple devices (N)*).

  The **Seen** column shows how many times and how many *variants*. Click the row for every occurrence. Checking a grouped row off accepts all of them.
- **Check off all.** Each card has **✓ Check all N** for what the card currently lists (after the type / severity filters at the top). It asks for confirmation; checked events move to Checked and can be restored there.
- **Types without their own check-off** (IDS events, threat-intel hits, alerts) are stored as type *Other event*.
- **Related events** come from the stored correlation verdicts, so events of any age show their Related count and popup (links, shared artifacts, the event's label) along with their notes, verdicts and classification.
- **Where it comes from.** Every snapshot's events are saved in the Syn database (table `events`) with their first/last time and how often they were seen, so the page needs no JSON files and survives snapshots aging out.

![IDS events card on Open events](img/open-events-ids.webp)

### Security → Posture

What happened **in the selected time range** 🕒, listed as reported: each finding has its own row with that window's numbers, and repeats are **not** collapsed. Every box is time bound: a row is shown only when it happened inside the range (its own times, or the Elasticsearch record times in the **Occurred** column); a finding with no record of happening in the range, such as an agent that is not protected, is left out. Events older than the range are not shown here; if nobody accepted them they are still on [Open events](#open-events-vs-posture). Check-offs made here count everywhere (see [Open events vs Posture](#open-events-vs-posture)).

| Box | What it is |
|---|---|
| Baseline findings | Things a device did differently from its own normal: new ports or services, traffic spikes, new countries or ASNs, new DNS habits, new TLS fingerprints. Needs 3 days of history. Columns include the **Device** (its name from the device registry, inventory or DHCP; the MAC address only when no name is known, otherwise on hover), its **Host IP** and **Last seen**; a filter box searches the table. |
| Host findings | Problems seen on the computers themselves: failed logins, sudo use, agent problems, Defend failures, system-log errors, new listening ports, unusual processes. Has a **Host** column (the computer the finding came from, linking to its endpoint page), a **To** column like the IDS From/To (the remote address or name for outbound connections and lookups; this host and port, with the source, for inbound connections, logins and new listeners; empty for accounts, files, processes and agent health) and a **Last seen** column and a filter box; **show N checked** folds checked-off findings back in. First-seen findings (new executable, new destination, new login, new listener) are judged against the host baseline as it was when the range started, so a range shows the ones that happened in it even after the review job has learned them. The Endpoints page's *Investigate* and *Checked off* tiles open this box already filtered. |
| IDS events / alerts | Suricata detections in the window, grouped by rule (one IDS event per rule). On Posture the box is laid out like Baseline and Host findings: check box and 🚫 suppress (the same check-off as on Open events), 💬 / 🔎, a **Severity** badge (Suricata severity 1 = high, 2 = medium, 3 = low) that colours the row's left edge, then signature, category, verdict, count, hosts, ports and **Occurred** (first – last alert). Checked-off rules hide behind *show N checked* in the box title. The **Verdict** column shows the last verdict on each rule: the event reviewer's label (*suspicious*, *benign*, *expected*; 👤 when a person's verdict was applied), *Pending review* / *Not reviewed*, and 📝 the research note verdict. A rule keeps its verdict across windows and time ranges, so it shows even when the rule is not in the loaded run; tap the label for the reason. — means no verdict yet (very chatty informational rules are not events and never get one). The same column is on a device's **IDS alerts** box and on Threat intel's malware / exploit-class signatures. |
| Segmentation violations | Connections the zone policy doesn't allow, each with a **Clear** box; **show N checked** brings cleared flows back into the list. |
| Beacon candidates | Connections that repeat on a regular timer (possible malware check-ins; usually updates or telemetry). Each row has a check box; the same list is on the device page. |
| Threat-intel feeds | Each feed Syn downloads and its status (see Threat intel below). |
| Inbound hits from listed IPs | Connections into the network from addresses on a threat-intel list. |
| Outbound TI hits / newly-registered domains | Devices contacting listed IPs or domains, and domains registered in the last 90 days, with their age. |
| Malicious JA3 / internal scans / detections | TLS client fingerprints known to belong to malware, internal devices scanning others, and other detections. |
| DNS-tunnel scoring | Domains with many random-looking subdomains (possible data smuggling over DNS). The 🔎 button on each row opens Kibana Discover links for that domain (all lookups, NXDOMAIN, TXT/NULL/ANY, per source device, TLS sessions); it needs `kibana_url` in the site settings. Each row has a check box (keyed by DNS name): check it off to hide it everywhere; "show N checked" brings it back. |
| Zeek notices / weird | Protocol oddities and notices from Zeek. |
| Files | Files transferred over the network and their reputation. |
| Software inventory from traffic | Software versions seen in network traffic during the range, with when they were seen. |
| Gateway security (UniFi) | IPS settings, security and gateway events, admin sign-ins and configuration changes. Each gateway event has a check-off box and (admin / defender) a 🚫 suppress button, plus Related links and research notes. **show N checked** brings checked events back. |

### Security → Threat intel

Every DNS name, TLS server name, JA3 fingerprint and internet IP address in the window, checked against the threat feeds. The page also has an **Indicator lookup** box: paste an IP, domain or hash to check it against the loaded feeds.

### Security → ATT&CK

Everything in the snapshot mapped to MITRE ATT&CK techniques.

- **Observed:** behaviour that was actually seen.
- **Exposure only:** a weakness that would allow the technique.

Click a technique in the matrix to list the items behind it.

### Security → Risk

Hosts and vulnerabilities ranked by the risk they pose to the whole network. Host risk is how likely it is to be compromised (its exposure, weaknesses and threat activity) multiplied by how much damage that would do (its role and what it can reach). The **Scoring model** box explains every component. The full model (every weight, cap and threshold, with a worked example) is in [RISK_SCORING.md](RISK_SCORING.md).

**Kubernetes containers** rank in the same list as hosts when a cluster is configured. Each Kubernetes workload (Deployment, StatefulSet, DaemonSet…) is scored with the same likelihood × impact model, using:

- its exposure (ingress, NodePort / LoadBalancer services);
- image CVEs and risky settings (privileged, host access, secrets in env, root, CIS);
- Security Onion activity on its pods;
- node access or a missing NetworkPolicy.

**Show** switches between hosts and containers, hosts only, or containers only. **Container vulnerabilities ranked by risk** lists what to fix per workload. Click a container to pivot into its pod's logs and events. See [KUBERNETES.md](KUBERNETES.md#risk-page).

### Security → Event notes

Every 📝 note people wrote on an event (the menu item has a gold compass), grouped by the signature that raised the event, with one card per note type: **IDS signatures** (also when an Expected / Benign verdict lists the signature among its artifacts or the event's label quotes it), **Detections** (Syn's detection kinds, such as *newly-registered-domain*, *beacon-new* or *ti-domain*), **Host findings**, **Threat intel** (inbound / outbound), **Admin access** (by service) and **Alerts** (by title). Each card title counts its signatures and notes. The filter box and type menu above the cards narrow them all. The KPIs count the signatures with notes, the notes, expected / benign and suspicious verdicts, and notes awaiting approval. An IDS signature also shows its severity and alert count in the current snapshot (click the count to open it on Posture), or *not in the current snapshot*.

- **✎ Edit** opens the note in place: change its text, its verdict (none, Expected, Benign, Suspicious) and, for Expected / Benign, the artifacts it applies to (untick one to narrow the verdict; the signature itself is always offered). **Save** stores the change and marks the note *edited* with who and when. A changed verdict is applied right away like a new one (Suspicious reopens the event, Expected / Benign close it and its repeats).
- **✕** deletes a note; **＋ Note** (IDS signatures) adds a plain note to the signature's IDS event; **Approve / Reject** review notes written by User accounts.
- Admins and network defenders can edit any note and an edit keeps its review status. A User can edit only their own notes, and an edited User note goes back to *awaiting approval*.
- The filter box matches signature names, note text, verdicts and authors.

### Security → Pinned notes

Notes kept for good. A pinned note never expires, the nightly note consolidation never merges or rewrites it, and the AI may not change or delete it. Every note a person writes is pinned (host, device, IP / range, endpoint, domain, executable / artifact, signature, and an approved event note without an expiry). Cards: **AI suggestions**, **Hosts**, **Executables**, **Domains**, **Other artifacts**, **Signatures**, **Events**; the filter box and kind menu narrow them.

- **AI suggestions:** event research may propose keeping one of its notes, with a reason. **Accept pin** (gold thumb tack) pins and approves it; **Dismiss** marks it rejected (never sent to the AI, never proposed again).
- **Benign IDS signatures:** a pinned note with a 🛡️ benign IDS signature (text in the Suricata alert name, e.g. *APT User-Agent*) treats that signature as noise only when the note's device is the source, in the watcher, the stream and risk scoring. The same signature from another device still alerts. A note on the signature itself (**Pin a new note → IDS signature**) covers every device; prefer a host note. A suggested one does nothing until accepted. This replaced the network-wide *Known benign → signatures* list (its 39 entries were moved to pinned notes on the devices that generated them).
- **Crown jewels from the host page:** admins and network defenders see **👑 Make crown jewel** next to *Impact* on a host's *Risk to the network* card (device and endpoint pages). It asks why, saves a pinned note flagged *crown jewel* and rescores risk (impact 5). **Remove** deletes it again.
- **Benign domains:** a pinned host note can also name a domain whose regular check-ins are expected (not beaconing) or that is not DNS tunnelling, for that device only. A note on the domain itself with *expected from every device* clears it network-wide (admin only). This replaced *Known benign → beacon_domains / dns_domains*.
- **Settings kept as notes (⚙️, admin only):** IP names (*label*, was *Known benign → names*), *honeypot*, *crown jewel* (maximum impact in risk scoring) and *game port* (were Site settings), and the **Endpoint rules** card: package manager processes, package-managed paths, memfd-allowed programs, first-run-allowed programs, trusted tool paths, suspicious exec directories, sensitive files, suspicious command lines, service parents and suspicious outbound ports (were Endpoint findings lists). Each value is one pinned note saying why. Removing every note of a list brings back its built-in default. The Known benign settings tab is gone.
- **Pin a new note** (defender / admin): pick a host, an IP, an executable (program name, path, prefix or glob), a path, a command-line pattern (regular expression), a port, a domain or (admin) an IDS signature; write why; then optionally a benign signature or domain (hosts / IPs) or (admin) the setting it holds. Host pages have the benign-signature field under their Notes card.
- **Unpin** lets a note expire again when unused. **Pin** on Security → Event notes pins an event note and removes its verdict expiry.

### Security → Fix list

Misconfigurations and security suggestions from all snapshots, such as SSH password logins, legacy TLS or exposed admin ports. Each issue shows when it was first and last seen. Segmentation violations are not listed here; they are on Posture and Lateral movement.

- **Recurring:** an item becomes recurring once it shows up in 2 or more snapshots.
- **New / seen once:** an item seen only once stays here and moves up to Recurring if it comes back.
- **Fixed:** items that stopped appearing move here automatically.
- **Open items over time:** a line chart of the open items per day, total and by severity (critical, high, medium, low; info is hidden until you click it in the legend). The scheduler records the day's numbers once a day at 06:00 UTC. Days from before daily recording began were rebuilt from the stored review runs and are drawn dashed.

![Fix list page](img/fix-list.png)

### Network → Network map

Every internal host in its zone behind the gateway, including hosts known from the device registry, DHCP or UniFi but not seen in the time range (greyed; **show hosts not seen in this time range** hides them). Gateway (.1), network (.0) and broadcast (.255) addresses are not drawn. **Colour by** switches between risk, device class and activity; the search box dims non-matching hosts. Click a host for details, or the gateway for its health and every zone interface. With no zones and no hosts yet (fresh install) only the gateway is shown, with a hint to add zones in Settings.

![Network map](img/network-map.webp)

### Network → Lateral movement

Host-to-host connections inside the network, compared against the zone policy.

- **Graph:** internal hosts and the links between them, coloured by level (high, medium, low, allowed-admin, normal). **Show** picks risky, high + medium, risky + allowed or all links; **gateway interfaces** and **labels** switch those on or off; the **Focus** list (worst host risk first) centres one host. Click a link or host for its details panel (ports, levels with a legend, admin sessions); each port has a **Clear** box to mark that flow as expected. Internet addresses are never drawn: logins from the internet stay in the Admin access table.
- **Admin access:** lists every admin session (SSH, RDP, PsExec/SMB, WMI, WinRM, VNC, Docker, Kubernetes, remote-support tools) with its successful and failed logins. Check a session off once reviewed; **Checked admin sessions** lists them (uncheck to move one back).
- **Failed logins** raise host risk and alert the watcher.
- **Cleared segmentation** lists the flows you cleared; uncheck one to bring it back.

![Lateral movement map](img/lateral-movement.png)

**Several time periods.** In the time picker at the top, press **+ Add period** under *Also include these periods* (up to 8 in total) and Apply. The graph, tables, charts and admin-session lists on this page then combine all periods: connection and login counts are added up and each link keeps its worst risk. A custom range, or any extra period, is queried straight from Security Onion's Elasticsearch (internal connections, admin logins, segmentation violations), so the page does not wait for the full range to be collected. Other pages show the main range only.

### Network → Traffic map

- **Traffic:** top talkers, internet upload by device (top 15), top countries and ASNs with full **All ASNs** / **All countries** tables, protocols.
- **Zone-to-zone matrix:** hover a cell for the top ports. **Internal flows** lists the top 100 internal flows by connections.
- **Gateway (UniFi):** client and flow tiles, gateway health, blocks by policy, clients by network, top blocked clients, region blocks and risky flows. Left out when the snapshot has no UniFi data. Old `#/unifi` links open this section.
- **Host trends across snapshots:** from the banked 24-hour history, using the snapshots inside the time range when there are at least two, otherwise all of them. Old `#/history` links open this section.

### Network → Users

The accounts seen in your logs (endpoint logins, failed attempts, sudo, admin sessions, suspicious processes) and how each is normally used. This is not the list of dashboard logins; those are under **More → Dashboard users**. Everything here is counted from the logs, not an AI judgement.

![Network users page](img/netusers.webp)

- **Tiles:** accounts, accounts with logins, privileged accounts (root or sudo), accounts with mostly failed attempts, and the number of reports looked at. Click a tile to filter the table; a chip above the table shows the filter and ✕ clears it.
- **Accounts table:** flags (for example *privileged*, *mostly failures*, *new*), successful and failed counts, hosts, sources, methods, an hour-of-day activity strip (UTC), how many reports the account appeared in, and its general pattern. Click an account for its page.
- **Account page:** the same tiles (successful, failed, sudo, hosts, sources, each filtering the *Where and how* table), the pattern and active hours, which host it is used on, from where and by which method or command, and the events in the latest report that name it.
- The correlation also writes these profiles as notes: a per-host account profile and frequent-IP profiles. They appear on the host's page and are read by the event reviewer.

### Network → Network artifacts

(Was *DNS, TLS and IPs*.) DNS, TLS certificates, notes on external IPs / domains / certificates, and **Ports**: every port served (inbound) or used (outbound) in the snapshot plus every port with a note, with the serving / using device counts, connections, internet connections and the latest note (⚙️ marks a game port or a suspicious outbound port). 📝 on a port opens its notes; **Add a note about a port** takes `25565`, `4444/tcp` or `5353/udp`.

**Draft with the event reviewer** (defender / admin; buttons ✨ Benign / ✨ Expected / ✨ Suspicious) sits above the text box in every event 📝 popover (Open events, Alerts), every artifact 📝 popover, in *Add a note about a port* and in *Pin a new note*: **🟢 Benign**, **✅ Expected** or **⚠️ Suspicious** asks the event reviewer model to draft the note from the artifact's notes (and notes on wider scopes), recent events naming it with the reviewer's labels, and threat-intel matches. The draft only fills the text box; edit it and press **Add note** to save. If the evidence does not support your call, the draft says so in red.

One page for DNS, TLS and what is known about the outside world (it replaces *DNS & TLS* and *Internet notes*; old `#/netnotes` and `#/tls` links still work). Links at the top jump to each part.

- **DNS:** queries and failures by device, top domains, query types, resolvers and TLDs.
- **TLS:** versions in use, certificates with problems, and client and server fingerprints (JA3, JA3S, JA4). **Devices using legacy TLS or bad certificates** are listed after it.
- **Notes: IPs, domains and TLS certificates.** The event reviewer and event research write these notes as they learn, people can add, edit (✎) or delete them, and both read them when judging whether activity is benign or expected. Any note can be edited, the AI's included (also host / device notes and the 📝 artifact popover): the edited note becomes yours (👤), is authoritative for the event reviewer and event research, and the AI may no longer change or delete it.
  - **External IPs:** every public address or CIDR range that has a note (owner, service, why this network talks to it).
  - **DNS notes:** by **domain or subdomain**. Add one with *Add a DNS note*, or with 📝 next to any name (an event's artifact, a certificate's names). A note on `example.com` covers all its subdomains; a note on `cdn.example.com` covers only that name and the names below it, and the more specific note is shown to the AI first. A domain's page also lists the parent-domain notes that apply and any subdomains with their own notes.
  - **TLS certificate notes:** a certificate is an artifact like an IP or a domain, keyed by its SHA-256 fingerprint. Add a note with 📝 in the **Certificates** table, on a certificate's detail, or on a 🔒 cert artifact of an event. The 📝 popover also lets you file the note on one of the certificate's names (or `*.domain` for the domain and every subdomain). A certificate's page (`#/netnotes/cert:<sha256>`) shows its details, its notes and its names with their domain notes.
- **In events:** every event that names a server a certificate was presented for (by SNI or the names in the certificate) carries that certificate as a 🔒 artifact. An event's *notes on this event's artifacts* list the notes on its IPs, domains (a parent-domain note reaches events about its subdomains), certificates, processes and accounts, and the event reviewer and event research get the same notes.
- **🔍 Search in Elasticsearch:** next to every IP, domain and certificate (in the notes tables, on entry pages, in the 📝 popover and on event artifacts) and on the event's artifact notes. It opens Kibana Discover over the last 7 days: an IP as source or destination; a domain in DNS queries, TLS server names, HTTP hosts and certificate names, **including all its subdomains**; a certificate by `hash.sha256` (Zeek x509 records and the TLS sessions that presented it) plus the server names it was seen for. Needs the Kibana URL in Settings → Site.
- **Timed-out entries are deleted.** Notes nobody (and no AI) used for the expiry days are deleted; when an IP, range, domain or certificate loses its last note that way, the entry is gone from these lists at once (checked whenever the page loads, and hourly).

**Accept or reject (admins and network defenders).** Every note on host, endpoint, Internet IP and DNS pages has buttons:

| Button | Effect |
|---|---|
| **✓ Accept** | The event reviewer and event research treat the note as authoritative, like a note written by a person. The AI can no longer edit or delete it. |
| **✕ Reject** | The note is kept (shown struck through) but is never sent to the event reviewer, event research, Ask AI or the notes tool. The AI cannot change it or re-create it. |
| **↺** | Back to not reviewed (the default: sent to the AI as an unverified AI note, or as a person's note if a person wrote it). |

The tables show how many notes of each domain or IP are accepted (✓) or rejected (✕), and an **Expires** countdown
(⌛ *N d left*, amber at 7 days or less, red at 3 or less): an unused note is deleted after the days set in AI pipeline
configuration → Note expiry, and every use restarts its clock (an AI reading it for an event or host, or a person editing
or accepting it). An IP, domain or certificate with several notes stays listed while any of them is in use, so its row
counts down to its last note's expiry; each note shows its own countdown on the detail page. Editing a note by hand clears its review status. Event research also writes notes for other artifacts (processes, files, accounts, ports) when it has something durable to say; they appear on the host's page and as chips on the notes they belong to.

---

### Devices → Hosts

Every internal host ever seen (from the long-term device registry), with a **Last seen** column. Traffic columns cover the selected time range; hosts without traffic in it are marked *not in range* and show zero counts. Below are devices first seen in the range and devices not in the inventory. Click a host for its full page:

- **Identity and risk.**
- **Traffic:** by country, ASN, service and port, and its internal flows.
- **DNS and TLS habits.**
- **Detections:** IDS alerts, segmentation violations and beacons.
- **Files and software.**
- **Endpoint data:** shown if the device runs the Elastic Agent.

### Devices → Endpoints

Computers running the Elastic Agent: agent health, telemetry and auth/sudo/Defend counts. The open host-findings count links to the **Host findings** box on Posture. Click a host for its endpoint page:

- agent status and telemetry streams;
- findings, notable system-log entries and logins;
- network connections by process;
- what the host's baseline has learned.

**Velociraptor** (when Configuration → Integrations → Velociraptor is set up) lists every host with a Velociraptor client and every Elastic Agent host without one, with tiles for each status:

| Status | Meaning |
|---|---|
| **working** | The client checked in within 10 minutes and its newest AI look-up in the last 24 h succeeded (or there was none). |
| **failing** | The client checked in, but its newest look-up failed; the error is shown under it. |
| **not running** | Enrolled, but not checked in for over 10 minutes (stopped or uninstalled). The event reviewer and Ask AI never query it. |
| **not installed** | An Elastic Agent host with no Velociraptor client. |

Columns: last check-in, OS, addresses, look-ups and failures in 24 h, average collection time and the newest look-up. Look-ups only ever run on *working* or *failing* hosts.

![Endpoints page](img/endpoints.png)

### Settings → Endpoint policy and Devices → Device groups

**Endpoint policies** (Settings → Endpoint policy) are reusable and separate from the groups. Each policy holds:
  - **Review events** — send the events to the event reviewer at all. Off: they show
    *Not reviewed: endpoint policy 'Quiet' (group 'IoT') set to not review*.
  - **Search Elasticsearch** — the event reviewer may search Elasticsearch for them.
  - **Ask Velociraptor** — Syn may collect host state from the device's Velociraptor agent. Never asked on a host whose policy has it off.
  - **🔔 Alarms** — every alarm switch (by category, with all / none).
  Every switch, alarm, alarm category and device-group option has a gold **?**: hover (or focus / tap) it to see what
  it is, what generates the underlying event (e.g. Zeek on the Security Onion sensor, or Elastic Agent's System /
  Elastic Defend integration shipped by Fleet through Logstash into Elasticsearch), how Syn picks it up (Correlation
  review job, watcher, event stream, host broker) and what Syn does with it.
  Build a policy (start from a copy of another), then pick it on each device group. Editing a policy changes every group
  using it; a policy in use cannot be deleted. The page's other tabs hold Network rules (zones, ports, allow rules,
  all-devices thresholds, site-wide Auto-tune, UniFi discovery), Endpoint findings and Site.

**Device groups** (Devices → Device groups) say which devices are in which group. Each group picks an **endpoint policy**
and a threshold **sensitivity**: **high** tightens upload / volume spike, internal scan and beaconing thresholds (alarms
sooner), **low** widens them, **medium** uses the all-devices numbers (and follows later edits of them). **⚖ Thresholds**
shows what each level gives the group; **✨ Suggest thresholds** (admins) replays the group's own traffic and can set
tuned numbers (sensitivity *custom* until a level is picked again).

- **Auto-add rules.** Every group except Unassigned can have rules that pull devices in automatically: a **host name**
  (case-insensitive; `*` = any run of characters, `?` = one character, e.g. `talos-*`, `*cam*`, `sonoszp*`) or a private
  **subnet** (e.g. `172.16.30.0/24`). A device that isn't placed yet — every new device — joins the group whose rule
  matches; a host-name rule beats a subnet rule and the narrowest subnet wins. Devices placed by hand (including ones
  moved to Unassigned) are never moved by a rule; **Move selected to → back to the auto-add rules** hands them back.
  Removing a rule hands the devices it placed back to the rules. The **Placed** column shows ✋ by hand or ⚙ the rule.
- **Groups are device classes.** Every device class is a group and Unassigned is *unclassified*. Moving a device
  between groups changes its class, so every per-class rule follows. A new group is a new class that starts out
  *behaving like* a built-in class; deleting a group removes its class.
- **Unassigned devices** is fixed: every device in no group, including new devices Syn has just found (marked *new* for
  7 days), and internal addresses Syn has no device for. Set its switches to decide how new devices are treated. Deleting
  a group moves its devices back here.
- **Agent warnings.** Every device shows whether it has an Elastic Agent (Fleet) and a running Velociraptor agent. A group
  warns when Velociraptor (or Elasticsearch) is on but some of its devices have no agent, and saving or moving devices asks
  before applying such a combination. Without an Elastic Agent only network logs (Zeek, Suricata, firewall) can be searched.
- **Mixed events.** When an event names devices from several groups, one group that reviews is enough to review it, and one
  that allows Elasticsearch is enough to search; Velociraptor is decided per host.
- **On every event** (Open events, below the queries) an **Endpoint policy** line shows the event's groups and, for its
  latest review, whether Elasticsearch and Velociraptor ran — and if not, why: switched off in AI pipeline configuration,
  integration not set up, a light member review, the group's policy, or no Velociraptor agent installed / running on the device.

### Devices → Kubernetes

Security monitoring of the Kubernetes cluster, built **only from Security Onion data**: what the Elastic Agent Kubernetes integration ships (container logs, Kubernetes events, API server metrics, pod/container/node metrics) plus Security Onion alerts that involve a node or pod IP. Syn never connects to the cluster (no kubectl, no API access). Choose the window (1 hour to 7 days) at the top, or use the header time picker.

- **Security Onion data coverage:** every Kubernetes data set with its last arrival and collector error. If *kubernetes.container_logs* is stale or missing, the log checks are blind, and a finding says so. Error rows are collectors that run but cannot reach their target (for example kube-state-metrics that is not installed).
- **Container-log security signals:** container log lines that match reverse-shell and suspicious-command text, crypto-miner indicators, web-attack payloads (`${jndi:`, path traversal, `/etc/passwd`), private keys written to logs, authentication failures, access denied, TLS errors and crashes, by pod and container, with an example line. Namespaces whose logs legitimately contain such text (a threat-intel platform) can be exempted per pattern kind in **Settings → Endpoint policy → Endpoint findings → k8s → signal_exempt**. Exempt rows stay visible, greyed out, and raise no finding.
- **API server security:** what the API server counted in the window: 401/403 responses, pod **exec / attach / port-forward** (interactive access into containers), writes to RBAC objects, secrets, webhooks and nodes, throttling and 5xx. These are request counters, not audit logs, so they show the kind of request and its result but not who sent it.
- **Kubernetes warning events:** warning events (BackOff, Unhealthy, FailedMount, Evicted…), with security-relevant ones (forbidden, PodSecurity, admission denials, image pull problems) marked *sec*.
- **Security Onion alerts on nodes and pods:** Suricata and detection-rule alerts whose source, destination or host is a node or pod.
- **CIS benchmark over time** and **Container image CVEs over time:** line charts with one point per day, for all clusters added together or for the cluster picked at the top. The CIS chart shows failed and warn checks (passed and accepted are in the legend, hidden by default). The CVE chart shows distinct CVEs in the running images (critical, high, total, and those with a fixed package version; medium and low are hidden by default). The numbers are recorded every day at 06:00 UTC, after the 04:00 image scan. CIS failures before daily recording began were rebuilt from stored review runs and are dashed; CVE history starts with the first daily record.
- **Pods, Container images, Nodes:** inventory with security hits, restarts and log volume per pod; images with mutable-tag warnings (`:latest` or no tag); nodes with Elastic Agent health.

Click a pod (or a signal row) to **pivot into the pod**. The pod page shows its node and IP, security hits, warning events, Security Onion alerts and a log-volume chart (stdout and stderr). It also has a log viewer that you can filter by text, container and stream, with an **Older lines** link. The filters are kept in the address, so a filtered view can be bookmarked. The **Pivot** box links to Kibana (all logs of the pod, stderr only, network logs of the pod IP, Kubernetes events), the node's endpoint page and the pod IP as a network device.

Kubernetes findings use keys that start with `k8s-`. The watcher (every event window, default 5 min) raises them as alerts (check 8), and the nightly snapshot adds them to the host findings, so the correlation, the review job and Posture handle them like any other host finding. Findings cover:

- container-log feed stale;
- reverse shell, miner, web-attack or secret text in container logs;
- pod exec/attach/port-forward;
- bursts of 401/403 responses;
- forbidden or PodSecurity events;
- high-severity Security Onion alerts on a node or pod;
- a container image not seen before.

Opening a pod's logs is recorded in the audit log (`k8s.pod_logs`).

**CIS Kubernetes benchmark.** This box is only filled when the read-only Kubernetes API account is set up (Configuration → Integrations → Kubernetes API; see SETUP.md 7e). Syn runs the benchmark checks that the API can answer:

- **API server, controller manager and scheduler flags** (CIS 1.2–1.4, 3.2): read from the control-plane static pods.
- **RBAC** (5.1): who is bound to cluster-admin, who can read secrets or create pods, wildcard roles, default service accounts, mounted tokens, bind/impersonate/escalate, nodes/proxy, webhooks.
- **Pod security** (5.2), checked on the running pods: privileged, host namespaces, privilege escalation, root, capabilities, hostPath and host ports.
- **Network policies** (5.3), **secrets in environment variables** (5.4), **seccomp** and **use of the default namespace** (5.7).

Results are:

- **fail**: becomes a **Fix list** item (`k8s-cis|<cluster>|<id>`) with how to fix it and the failing items. CIS results are configuration items, so they never show as endpoint findings or Open events.
- **warn**: a list to review by hand, such as who holds cluster-admin.
- **manual**: cannot be seen from the API. File permissions (1.1), etcd (2) and the kubelet (4) need node access, which the read-only account deliberately lacks. They are never reported as passed.
- **accepted**: a failed check you accepted with a reason in **Settings → Endpoint policy → Endpoint findings → k8s → cis_accept**.

Pods in namespaces labelled `pod-security.kubernetes.io/enforce=privileged` (CNI, storage, monitoring agents that need host access) are listed but do not fail the pod-security checks. The benchmark re-runs every 6 hours with the nightly collection, and **Run now** runs it at once (admins and defenders).

**Several clusters.** Add each cluster under Configuration → Integrations → Kubernetes API (one card per cluster, its own read-only token; **Remove cluster** deletes it). Every Kubernetes page has a **Cluster** selector at the top: *All clusters* or one of them. The choice is kept in your browser. Security Onion's Kubernetes data carries no cluster name, so Syn matches it to a cluster by the names of the nodes that sent it. A cluster without the Elastic Agent Kubernetes integration says *No Security Onion data for this cluster*; its CIS benchmark, images and map still work through the API. CIS findings carry the cluster in their key (`k8s-cis|<cluster>|<id>`).

**Container images: updates and CVEs.** Every image running in the clusters is checked daily at 04:00 UTC, and on **Scan now** (admins and defenders):

- **Update available:** the newest tag of the same form in the image's registry, such as `7.261030.1` → `7.261105.0`. Pre-release tags (rc, beta, alpha) are skipped, and the newest tag within the running major version is shown too. Registries that need a login show *registry not readable*.
- **CVEs now:** critical and high CVEs in the running image (its exact digest), from a Trivy scan.
- **Fixed by updating:** CVEs in the running image that the newest tag no longer has.
- **Fix by rebuild:** critical and high CVEs whose package already has a fixed version, so a rebuild fixes them even without a new tag.

Click an image to list its CVEs, with links to NVD and whether each one is gone in the newest tag. An image with critical or high CVEs fixed by an available update is a **Fix list** item (`k8s-imgcve|<repo>`, high for critical CVEs, medium for high ones) with the tag to update to. It is not an endpoint finding.

**Kubernetes events in Open events.** Every Kubernetes warning event (BackOff, Unhealthy, FailedMount, Evicted…) and every container-log hit that is not already a finding (authentication failures, access denied, TLS errors, crashes) is an *Info* host finding (`k8s-ev|…`, `k8s-log|…`). It shows in Open events with low severity, where it can be checked off, correlated and reviewed like any other event. Info events come from the 15-minute snapshot only and never raise a watcher alert. Security-relevant events (forbidden, PodSecurity) stay Review findings and do raise alerts.

### Devices → Kubernetes map

A live map of the cluster, read through the read-only Kubernetes API account. Each namespace is a box holding its ingresses (⇄, red when a host has no TLS), its services (◆, orange when NodePort or LoadBalancer makes them reachable from outside the cluster) and its pods, with one row per container. Lines go from an ingress to its backend service and from a service to the pods it selects.

Colours:

- **Pod border:** green = fine; amber = restarts, root containers, or security hits in its container logs (number badge, from Security Onion); red = privileged, host access or not running.
- **Container rows:** the same colours, for that container.
- **Namespace border:** dashed = no network policy.

With *All clusters* selected the map shows every cluster, with each namespace box labelled by its cluster. **Namespaces ▾** chooses which namespaces to show: tick boxes, or **All**, **None**, **Applications only** (hides kube-*, cattle-*, calico and other platform namespaces) or **With pods**. The choice is kept in your browser. The search box dims everything that does not match a pod, container, image or service name. Drag to pan, scroll to zoom, **Reset view** to start over.

Click any item to see its details on the right:

- **Namespace:** pod-security level, network policies, CIS findings, and a button to hide it.
- **Ingress:** hosts, TLS, routes, annotations, the services it routes to, and a Kibana link to who connects to its hosts.
- **Service:** type, cluster IP, ports, selector, the pods it selects (clickable) and the ingresses in front of it.
- **Pod or container:** workload, node, pod IP, service account and whether its token is mounted, host access, volumes, CIS findings. Per container: image and digest, state, restarts and last exit, ports, security context (privileged, root, privilege escalation, capabilities, read-only root, seccomp), secrets passed as environment variables, requests and limits, and mounts.

From a pod or container, **Logs, security hits and alerts** opens its pod page with logs from Security Onion. The map never reads secrets, ConfigMaps or logs from the cluster.

### More → Ask AI

The AI assistant (see [Ask AI](#ask-ai)).

### More → AI pipeline monitoring / AI pipeline configuration

What the AI is doing and how well, and how it is set up (see [AI pipeline](#ai-pipeline)).

### More → Dashboard users

Accounts that can sign in to the dashboard, and their roles (see [section 9](#9-admin-tasks)). Network defenders see this page read-only; Users don't see it. Not to be confused with **Network → Users** above.

### More → Configuration

Settings that apply to everyone. Admins can change them; network defenders see them read-only.

- **Auto-close:** how often the review job runs (hours and minutes, 30 min to 24 h, on a grid starting at 05:00 UTC), and two switches that move events the AI judged *expected* or *benign* to Checked automatically. Auto-close runs once right after a research note is stored (a **Send to research** click) and when you press **Run now**. Items you checked off yourself are untouched, an item you uncheck stays open, and an item reopens if a later verdict changes to something else (and closes again if the verdict later goes back to expected/benign). It also runs every 5 minutes. Your own **✅ Expected / 🟢 Benign / ⚠️ Suspicious** verdicts (📝 popover on any event) always apply, even with every switch off. **Reopen N auto-closed** restores what was closed.
  - **Guard rails** (below the switches) keep you in control. They only hold back AI verdicts; your own Expected / Benign always applies. Each change saves as soon as you make it (a box at once, a number when you leave the field) and the card shows **Saved ✓**; an out-of-range number shows **Not saved** and nothing changes.
    1. **Minimum event reviewer confidence** (default 0.8, 0 = off): an event reviewer *expected/benign* closes an event only at or above this confidence, or when a research note agrees. Lower-confidence events stay open with their 🟢 flair. The event reviewer gives low confidence when it is guessing without evidence.
    2. **Never auto-close these categories**: tick the attack-type categories that always need a person: high-severity IDS signatures, threat-intel hits, admin access (admin sessions that are not allow-listed, new logins, auth failures, sudo errors, password SSH, UniFi admin from a new source), new devices, new exposure (new listening ports, more inbound sources), C2 / exfiltration signs, host tampering (memfd / fileless processes, changed binaries, agent or Defender off), gateway threat blocks, or anything high/urgent. All but the last two are on by default. The AI still labels and annotates these events. A person's verdict closes them: one on the event itself, or an approved ✅ Expected / 🟢 Benign verdict whose **Applies to** artifacts the event shows (for example benign for every *newly-registered-domain*), as long as the event reviewer did not hold it back and no source calls the event suspicious. The check-off note then says which artifacts the verdict applies to.
    3. **Hold a host after a suspicious event** (always on, 24 h): while an open event on a device (MAC, host name or host IP) was called suspicious or malicious, by the AI or by a person, and was seen in the last 24 hours, nothing else on that device is auto-closed. AI closures of that device's events active in the window are reopened, so you see the whole picture. Checking the suspicious event off (or marking it Expected / Benign) lifts the hold.
    4. **AI closures expire after N days** (default 7, 0 = never): when an AI-closed event shows up again after that, it reopens and closes again only on a verdict newer than the old closure. Your own closures never expire.
    The card shows how many events each rule holds back right now, which hosts are on hold, and examples. Rules 1 and 2 do not reopen what was closed before they were set; **Reopen N closed earlier that these rules would hold** does that on demand.
- **Integrations (admins):** the Elasticsearch URL, API key and indices, the UniFi API URL and key, and the web search provider (DuckDuckGo needs no key; Brave Search and Tavily do; Firecrawl needs a key for its cloud, or the **Firecrawl URL** of your own instance, plus its CA certificate if it uses a private CA), and the **Kubernetes API** (API server URLs, a read-only ServiceAccount token and the cluster CA; its Test says whether the token is really read-only). Each has **Test connection**. Keys are write-only.
- **Velociraptor (admins, optional):** paste the Velociraptor **API client config** (the whole YAML file made with `velociraptor config api_client --role investigator`; write-only, never shown again), tick **Enabled**, **Test** (lists the enrolled hosts and how many are online) and **Save**. This only connects Syn; the event reviewer and Ask AI each have their own switch on AI pipeline configuration. Setup: SETUP.md §7f. Below the config, **Queries Velociraptor may run** lists every query (grouped by OS, with what it shows and which parameters it takes) with a check box each; untick one and **Save** to switch it off for both the event reviewer and Ask AI. Every Velociraptor query is in the audit log (`velociraptor.collect`).

### More → Settings

Network policy, endpoint policy, the known-benign list and your site values, edited as tables. Admins can change them; network defenders see them read-only. Everything is stored in the Syn database; there are no policy or site JSON files any more.

![Settings: network policy zones and device classes as editable tables](img/settings-policy.webp)

![Device classes table: each MAC or IP key shows the host name Syn learned for it (learned: —  when none)](img/settings-device-classes.webp)

![Site settings with event_window_minutes, the one event-window setting](img/settings-event-window.webp)

- **Three tabs:** *Network policy* (zones, device classes, sensitive and discovery ports, allowed flows), *Endpoint policy* (endpoint findings thresholds, admin sources, syslog patterns, osquery expectations) and *Site* (your addresses, host names, URLs, display names). Benign signatures and domains, IP names, honeypots, crown jewels, game ports and the endpoint rule lists (suspicious paths, command lines, ports, trusted tools...) are pinned notes on **Security → Pinned notes**.
- **Device class definitions.** The *Device class definitions* card (Network policy) lists the classes a device can have: the built-in iot, camera, media, game, personal, work, server, k8s and infra, plus any you add, and an *unclassified* row for devices with no class.
  - **Add** a class with a name and **Behaves like**: the built-in class whose built-in rules it follows (IoT and cameras may not reach protected zones or use admin ports; IoT, camera, media and game devices are flagged for executable downloads and new TLS clients; the risk impact of the class). A new class starts with the alarm switches of the class it behaves like. Built-in classes always behave like themselves.
  - **Rename** a class by editing its name: every device in *device_classes* and every allow rule that uses it follows.
  - **Remove** a class with ✕. If devices use it, Syn asks which class to move them to (or unclassified) before it removes it.
  - **Alarms** opens the list of every alarm Syn can raise for a device (threat intel, beaconing, new destinations, traffic spikes, lateral movement, new devices, DNS, TLS and software, endpoint findings), each with an on/off switch. Off means devices of that class never raise that alarm, in the daily findings, the live alerts and the endpoint findings (an endpoint host is matched to its device by the learned host name). Changes apply from the next job run.
  - **Defaults** keep the earlier behaviour: every alarm is on, except new domain / new network / IP without ASN / new TLS server name, which are on for iot only.
  - This card replaces the older *new_domain_classes* and *new_tls_classes* lists: they are still read until you first change a class here; that change stores the switches and removes the two lists.

- **Volume spike sensitivity.** The *volume_spike* card (Network policy) sets when a device's total traffic (sent + received) raises a *volume-spike* finding. A device is flagged when its total for the analysed range is at least **min_mb** megabytes (default 50), more than **times_normal** x its own normal (median of its history, default 3) and more than its normal plus **mad_factor** x its usual day-to-day variation (default 6), once it has **min_days** days of history (default 3). **severity** is high, medium (default), low or off. The defaults are the numbers Syn used before the card existed, so nothing changes until you edit it. The card also has the *classes* and *by_class* rows described below, the event card of a volume-spike finding shows the current values, and the alarm can still be switched off per class under *Device class definitions*.

- **Apply upload spike, volume spike, scan and beacon thresholds to specific device classes.** The *upload_spike*, *volume_spike*, *scan_thresholds* and *beacon* cards (Network policy) each have two extra rows:
  - **classes** is a drop-down of the device classes with a check box each. Tick the classes the rule should run for; with none ticked (*All device classes*) it runs for every device. *unclassified* means devices with no class.
  - **by_class** gives a class its own numbers: **+ Class override**, pick the class, and fill in only the values that should differ (a blank cell uses the section's value). For example, give *server* a higher upload *min_mb* so backups stop raising upload spikes while every other device keeps today's sensitivity. Beacon *ignore_ports* always applies to every class.
  - Renaming a class updates these rows; removing one moves the tick to the class its devices moved to, so a narrowed rule never silently turns into "every device".
  - **Auto-tune thresholds** follows the classes: devices of classes a rule does not run for are left out, each class override gets its own proposal (*… - class server*), and when one class causes most of a section's noise Syn also offers a *class only (new override)* proposal that is not ticked by default. It changes just that class and leaves the others as they are.
  - Changes apply from the next analysis run.

- **Device classes show the learned host name.** Each MAC or IP key of *device_classes* has a drop-down of the defined classes and shows `learned: <name>` under the key, the host name Syn has learned for that device (from UniFi, DHCP or your device names), or `learned: —` if none. It is for display only and is not saved; the filter box matches it too.
- **Each section is a card with a table.** Edit a cell in place, **+ Add row**, ✕ to remove a row, and use the filter box on long lists. Nested values (a list inside a table cell) are tables too. There is no Save button: a change is saved as soon as you leave the edited cell (or press Enter), add a key, or remove a row, and a green "✓ Saved" appears under the card. Settings that are single values sit in a **General** card.
- **Validation.** The server refuses a section that would break a job: an invalid regular expression, an *allow* rule without a source and destination, a bad internal network range. A refused change is not saved: the reason appears in red under the card, and the cell stays as you typed it until you fix it.
- **When it applies.** Jobs and the dashboard pick changes up within a few seconds, except values the dashboard reads only once at start (host IPs used by risk scoring), which need a dashboard restart.
- **Notes.** The explanatory `_doc` text of each document is under **Notes on these settings** and can't be edited here.

### More → Audit log

Admins only. A record of who did what in the dashboard and of every conversation between the dashboard and an AI model.

- **User actions**: sign-ins (failed ones too), sign-outs, page views, check-offs, notes, chat messages, AI verdicts, settings and user changes, report downloads and every refused request. Each entry has the user, role, time, source IP, browser and the result (HTTP status).
- **AI conversations**: Ask AI chats, the event reviewer and the review job's input and results. Each entry has the instructions (system prompt), the exact prompt the dashboard sent, the model's answer, provider and model, tokens and time. Background jobs show as user `Syn (…)`.
- Passwords, keys and tokens are replaced by `[redacted]` before anything is stored.

Filter by type, time range (a quick range, or **From** / **To** dates and times), user, action, outcome or model, or search the text (this searches prompts and answers too). Click an entry to see all its details. Filters are kept in the address, so you can bookmark a view.

The entries are stored in Elasticsearch on Security Onion, in the index `logs-syn` (also searchable in Kibana). The **Audit log storage** box shows whether the dashboard can write there. The dashboard needs its own API key with only `create_doc` and `read` on `logs-syn`, so it can add and read entries but never change or delete them. If Elasticsearch is unreachable or no key is set yet, entries wait on the dashboard (`state/audit_spool.jsonl`, up to 50 MB) and are sent automatically later.

To create the key, in Kibana → Dev Tools:

```
POST /_security/api_key
{"name": "syn-audit",
 "role_descriptors": {"syn_audit": {"indices": [{"names": ["logs-syn"], "privileges": ["create_doc", "read", "view_index_metadata"]}]}}}
```

Paste the `encoded` value into **Change the audit key or index**, press **Test**, then **Save**.

Full details (every recorded action, fields, Kibana queries, retention, troubleshooting): [AUDIT_LOG.md](AUDIT_LOG.md).

---

## 7. AI features

Syn uses two kinds of AI:

- **A cloud AI provider** of your choice (any OpenAI-compatible service or Anthropic, added by an admin on **AI pipeline configuration → AI providers**): event research when someone clicks Send to research (web search), and the Ask AI chat. The review job's event reviewer is the event reviewer's model (local by default).
- **A local model** (served on the monitoring computer by any OpenAI-compatible model server): the event reviewer. It runs all the time and costs nothing per request. It can also be chosen for the review job or the chat.

Anything an AI wrote is labelled ✨ with the model name.

### Ask AI

A chat assistant that knows the Syn data. It can look up findings, devices, alerts, endpoint data and notes, and search and read the web. It is **read-only**: it cannot change anything. It uses the chat model an admin chose on **AI pipeline configuration → Models**; until one is chosen, the chat is off.

- **Starting a chat:** open **More → Ask AI** and type a question. Earlier chats are listed on the left (☰ Chats on a phone).
- **From an item:** click **💬** on any alarm, finding, alert or event. Pick one of the suggested questions or type your own. The item's details are attached, and the answer opens as a new chat. *What the AI will be given* shows exactly what is sent.
- **Choosing the model (admins):** a **Model** menu in the chat header and in the 💬 dialog lets you pick *Default* (the chat model set on AI pipeline configuration > Models), any model of the providers added on AI pipeline configuration > AI providers, or any model of the local server. The choice applies to the next message, is the same in both places, and is remembered in your browser. Each answer's ✨ label shows which model actually answered.

- **Tools (admins and network defenders):** two check boxes sit on their own row under the chat header, and in the 💬 dialog: **🔎 Elasticsearch** (on by default) lets the AI query the network's Security Onion logs, and **🌐 Web research** (off by default) lets it search and read web pages. The choice is remembered in your browser and is shared by the chat page and the 💬 dialog. Other roles always get Elasticsearch on and web research off. The Elasticsearch switch on AI pipeline configuration still applies: if it is off there, the box has no effect. With web research off the AI is told it cannot search the web.
- **Velociraptor host look-ups:** when an admin turns on **Velociraptor host look-ups · Ask AI chat** (AI pipeline configuration → Models, off by default) and the Velociraptor integration is set up, the AI can also see what is going on on a host right now: it lists the hosts that run the Velociraptor agent (`velociraptor_hosts`) and collects up to 3 read-only items from one (`velociraptor_collect`): running processes, open connections and listening ports with the program behind them, accounts, logins, services, scheduled tasks / cron, autoruns, the journal or Windows event logs for a time window, files under a folder with their hashes and timestamps, Windows registry keys and the Windows DNS cache. At most 4 look-ups per message; it cannot run commands or read files. Each look-up shows as a step in the answer, is written to the audit log (`velociraptor.collect`, with who asked) and is counted on AI pipeline monitoring. Example: *"Which program on web1 is listening on port 9100, and who started it?"*

Limits: 40 messages per person per hour, 4,000 characters per message. Answers can be wrong. Check important findings on the dashboard pages.

![Ask AI chat page](img/ask-ai.webp)

![Ask about this dialog with suggested questions and the Model menu](img/ask-dialog.png)
*The 💬 dialog: suggested questions, your own question, and the Model menu (admins).*

### AI pipeline

The AI pipeline has two pages. Each is four boxes, one per part (jump links at the top of each page); what used to be separate boxes are titled sections inside them. The monitoring page loads its parts separately: the status figures, the decision model figures, and model status each show a spinner until their own data arrives, so the rest of the page is usable meanwhile.

| Part | **More → AI pipeline monitoring** (`#/aireview`) | **More → AI pipeline configuration** (`#/aiconfig`) |
|---|---|---|
| **Models** | **Model status**: the model behind each step (decision model, event reviewer, event research, Ask AI chat), its source (server or AI provider and endpoint) and whether it is **up**, **down**, **check** (answers, but the model is missing or not loaded) or **off**. Checked with the server's health or model list, no tokens used, at most once a minute; admins can press **Check now**. Below it, **Time and tokens** (event research and Ask AI chat per day). The review job still runs on its schedule (it builds the snapshots) but is no longer tracked on the monitoring page; its schedule is on the Configuration page. Then **Tokens: correlation and event reviewer**: stacked bars of the tokens per day (per hour for the last 24 h) of the decision model, the event reviewer and the owner advice / note consolidation calls that share its model, plus a dashed estimated-cost line (right axis) when prices are set for those models on their AI provider. The decision model is counted from when the chart was added; earlier event reviewer history comes from the audit log. Then **GPU use: local models (this week)**: stacked lines of the share of the DGX Spark GPU busy for the decision model, the event reviewer and the Elasticsearch planner (each process attributed to the model server it belongs to, by its served model name) per 30 minutes over 7 days, with each model's week average, which used the most, and average GPU power. Sampled by the scheduler's gpu job (gpustat.py, nvidia-smi pmon every 5 s); approximate. | **Models**, **AI providers** (admins), **Decision model server** |
| **Correlation review** | **Decision model** figures (including **Events pending review** with the next settle time, red when a settled group waits more than a minute; **Event reviewer calls (1 h)** with the events they labelled; **Settle → label delay**), **Event reviewer**, verdict charts, **Review log** (with **Correlation review busy**: the share of the period the review worker spent in passes, plus median / longest pass) | **Decision model settings** (on/off, related threshold), **Review limits** |
| **Event review** | Events per day, the event reviewer's **web searches**, **Host note consolidation** (nightly time, Consolidate now, last runs) | **Review job schedule** (Run every, Run now / Pause, the **Event window** it uses), **Event reviewer look-ups**, **Event reviewer context notes**, **Host note consolidation** |
| **Velociraptor** (monitoring only) | Host look-ups by the event reviewer and Ask AI: look-ups in the last hour and 24 h, share of event reviews with host state, collection time (average and 95th percentile), failures, cache hits, rows read and the Velociraptor planner's tokens; a per-hour / per-day chart (24 h, 48 h, 7 or 30 days) of look-ups by caller and failures with tokens and collection time; the enrolled hosts (online or not); per-artifact and per-host tables; and the newest look-ups (what was collected, why, or the error). | Switches under **Event reviewer look-ups** and **Models**; per-query switches on **Configuration → Integrations → Velociraptor** |
| **Elasticsearch planner** (monitoring only) | Its own box: the planner model's searches and tokens in the last hour, the share of its searches that found results, the share of verdicts that used its results, searches per plan, plan time and failures (the event reviewer plans when it fails), a per-hour (or per-day) chart of its searches (found / nothing / failed) with its tokens as a line, and a chart of the verdicts with planner searches split into quoted the results / talked about the searches / not used. Used is a heuristic recorded at verdict time: a value from the results that was not in the prompt appears in the verdict, or the verdict talks about the searches. | Set the planner model under **Models** |
| **Research review** | **Event research**: spent today against the daily cap, events researched, average cost, tokens, events waiting for a person, and **Researched events**: each event researched with Send to research, with its model, tokens, cost and how many events shared its conversation | **Event research limits** (caps, web access, Elasticsearch) |

Everyone who can see the pages sees the configuration page; only admins can change it (review limits: admins and network defenders). The boxes:

![Models card on AI pipeline configuration](img/aireview-models.webp)

![Review limits: classify events, time window, event-type matrix](img/aireview-limits.webp)

| Box | What it shows |
|---|---|
| **Models** | The model for the **event reviewer** (also used by the review job), **event research** (used only on Send to research) and the **chat (Ask AI)**: a local server model or any model of the providers in **AI providers**. Event research and the chat are off until a model is chosen. Admins change them here, and a choice applies at once (see the cost notes below). Picking a different research model adds a dashed "Cost with <model>" line to the **Time and tokens** chart and a line under its title with the estimated cost per researched event: the recorded research's tokens re-priced at that model's price as entered on its provider (a rough guide, since another model would use a different number of tokens). Three more settings sit under the model menus (admins change them): **Elasticsearch queries · correlation review** (whether the event reviewer may run read-only searches of the Security Onion logs for more context, and the most per event, default 3), **Elasticsearch queries · event research** (the same switch for event research, used on **Send to research**), and **Notes per event** (the most host and account notes the event reviewer is given with each event; more notes mean more context and more input tokens). |
| **Velociraptor planner** and **Velociraptor host look-ups · Ask AI chat** (in Models, admins) | **Velociraptor planner**: the model that picks which host state to collect before an event review (*none* = the event reviewer's model). **Velociraptor host look-ups · Ask AI chat**: lets Ask AI collect host state with Velociraptor (default off). Both need Configuration → Integrations → Velociraptor. |
| **Event reviewer look-ups → Velociraptor host look-ups** (admins) | On / off and **max hosts per event** (1–5, default 2). When on, before the Elasticsearch planner runs, the Velociraptor planner picks up to 3 read-only items per host the event names (processes, connections and listening ports, logins, accounts, services, scheduled tasks, autoruns, event logs, files with hashes, registry keys, DNS cache) and the results go to the Elasticsearch planner and the event reviewer. KPIs: hosts per event, look-ups in 24 h, share of reviews, average time, failures. Off = no extra model call and nothing collected. Details: CORRELATION.md, *Velociraptor host look-ups*. |
| **Model training** (Settings ▸ Model training, admins; summary at the top of Configuration) | Syn's own models trained on Patapsco AI (the AI host's GPU). **Training now**: the model, step x of y, steps per minute, time running and an ETA (estimated from the current speed), with a loss chart (grey = training loss, gold = held-out loss; lower is better). **Up next**: planned or queued trainings. **Training data**: how many of the ES query review's events you have reviewed, how many have a 👎, and how many were reviewed after the newest training set was built (those are in no model yet). **Earlier trainings**, newest first: ● Live (Syn uses it now), Standby (deployed, not in use) or Not used, with result, data, steps, time taken and loss. The top shows which models Syn uses right now (read from AI pipeline configuration), free unified memory and GPU load. Collected every 30 s on the host; the page refreshes itself every 15 s and warns when the data is older than 3 minutes. The old `/training` address opens this page. **ES query review** is in the Settings menu too (admins; opens `/esqreview` in a new tab). **Grade the ES planner** (`/esqgrade`, admins): about 20 real events a week that the Elasticsearch planner searched for (risky ones first); for each, tap 👍/👎 for *right place*, optionally note what it missed, and say whether you would make the same call. Events from the with/without searches test ask which of the two verdicts is right. Your weekly right-search % and same-call % show on Monitoring ▸ Models ▸ Elasticsearch planner. |
| **Host note consolidation** (on AI pipeline monitoring → Event review) | Once a night, at the time set there (admins; your browser's time zone, default 03:00), the **event reviewer's model** reads each host's AI-written notes and merges the ones that repeat or overlap, so a host keeps a few complete notes instead of hundreds of near-duplicates. **Consolidate now** starts a run at once and shows progress. Only unreviewed AI notes are changed: notes written by a person, approved or rejected notes and correlation profiles are never touched. Notes are merged only when they are about the same artifact (the same IP, DNS name, process / file or account, not counting the host itself or a port): notes about different artifacts stay separate, so consolidation never links things the notes did not link, and a merged text that names an IP, domain, path or fingerprint none of its notes had is rejected. Every valid `[reviewer:…]` tag is kept on the merged note (malformed ones such as `[reviewer:ip:25565]` are dropped), and a merge that would drop an IP, domain, port, path, MAC or fingerprint is retried once and otherwise rejected (the notes stay as they were; counted under *Merges rejected*). Hosts whose notes have not changed since their last pass are skipped. The notes database is backed up before each run (`/state/backup-kbnotes/`, the last 7 kept). The table lists the last 10 runs: hosts, notes before and after, rejected merges and failed requests. |
| **AI providers** (admins) | The AI services Syn calls, each with its own API key. **Add provider** asks for a name, the type (**OpenAI / OpenAI-compatible** covers OpenAI and services with the same API such as OpenRouter, Groq, Mistral, Together, DeepSeek, Gemini's OpenAI endpoint or a self-hosted vLLM; **Anthropic** takes an Anthropic API key), an optional base URL (empty = the official API; plain `http://` only for LAN or loopback addresses), the key, and the models to offer, one per line (**Fetch from provider** lists the models the key can use). After a model id you can add its prices in $ per million tokens, `model input output [cached-input]`; they drive the cost estimates and the $ limits. **Calls per hour** caps each provider's single calls (the event reviewer stops with an error when it is reached), and **Extra reasoning tokens** gives models that think before answering room to do so. **Test** checks the key by listing models (no tokens used). Keys are stored on the dashboard's state volume (file mode 600), only the last 4 characters are ever shown, they are removed from error messages, and an edit that changes the type or base URL needs the key again, so a saved key is never sent to a new host. A provider in use by the event reviewer, event research or the chat can't be deleted. Its models appear in every model menu and Compare dialog. |
| **Review limits** (admins and network defenders) | Limits what is sent to the event reviewer, with no model call for what is held back. **Classify events** (switch, only used with the decision model off; with it on, the event reviewer labels every event anyway): once every correlation of an event has been reviewed, the event reviewer also decides whether the event is *suspicious*, *benign* or *expected* and adds that flair to the event (up to 20 events per round, re-done when its links change). **Time window for the event reviewer** (minutes between correlated events, 0 = no limit; this one setting replaces any separate before/after windows) only correlates events that are within that many minutes before or after each other; links further apart are never sent to the model (events without a time, such as open vulnerabilities, always count). **Max links per event** (0-200, 0 = no cap) keeps the best-scoring links per event. **Event types** is a matrix with a review/skip cell per pair of types (e.g. alert-vuln) and its link count; click a cell to flip it, and click or hover the **i** next to a type for what it is. Types are split by severity, and segmentation (cross-zone traffic) appears as three types by port class: high, medium and low. **Discard old verdicts** (0-3650 days, 0 = keep) deletes verdicts whose pair has not been a candidate for that long; verdicts set by a person are kept. Admins and network defenders change these limits, every change is logged with the user, and links that already have a verdict are kept. **Event reviews / min** (event reviewer calls, last 10 min), **Links decided / min** (link verdicts, last 5 min; 0 when no new candidate link is waiting) and **Awaiting review** at the top show the review speed and queue. **Event kinds** (Event review part) switch individual kinds of event off for the event reviewer; hover a kind for what it means. |
| **Clearing queues** (admins) | **Clear event queue** and **Clear review queue** under the top numbers empty what is waiting, after a warning you must confirm. Cleared events do not come back to the queue even if they recur under the same ID (Send to research still works on them); cleared links are marked "not related" without asking the model. Existing notes and verdicts are kept. **Queue (no note yet)** (admins) and **Awaiting review** (admins and defenders) open a list of what is waiting when clicked. |
| **Send to research** (everyone who sees the event) | Open the 📝 next to any event: below the notes, **🔬 Send to research** researches the event **right away** if the AI has not researched it yet, without waiting for the queue; the review job never researches events, so this is the only way a new event gets a note. The host starts `research.py` for that event (about 1-3 minutes, roughly $0.10 with a cloud model) and the note appears when it finishes. Until then the popover shows "Research started"; if another research is running the click waits and starts as soon as it ends. It ignores queue clears and Never-send rules. Users can do this only for their own devices' events; it is logged with the user's name and counts toward the daily $ cap. At most 200 requests wait at once. |
| **Event verdict** (📝 on any event, every page) | **⚠️ Suspicious** saves your call at once. **✅ Expected** and **🟢 Benign** only select the verdict: type why in the box, tick under **Applies to** what it covers (💻 the device, 🧭 the kind of finding such as *port-spike*, 🛡️ the IDS signature, and the event's IPs, DNS names, processes / files, accounts and ports), then press **Save**. Any event that shows *all* ticked artifacts, on any device and from any detector, gets your verdict too; tick the device IP as well to keep it to that device, or tick nothing for this event only. Your verdict outweighs the event reviewer's label: it counts as 95 % confidence when the ticked artifacts match and 90 % on the event itself, and replaces the reviewer's label unless the reviewer is at least that confident. Under **Or a whole domain** you can tick `*.cdn.example.com` to cover the name and every name under it (random-prefix variants such as `a123.cdn.example.com`); a bare suffix such as `*.com` is never offered. A *suspicious* label on an event with threat-intel hits (listed domain or file hash) is turned into expected or benign only when your verdict covers the listed indicator: written on that event, or with the listed domain (or its whole domain) ticked. If the intel grows afterwards (a new feed lists it, or its score rises) the verdict is held again and the event comes back. **Verdict counts for** sets an expiry (until removed, 7, 30, 90 or 365 days; 30 days is preselected when the event has threat intel); after it the AI and auto-close ignore the verdict, the note shows *expired*, and you renew it by editing it on **Security → Event notes**. Saving such a verdict also marks the AI's notes that call those domains malicious (threat-report indicators, suspicious reviewer notes) as rejected, so the AI stops reading them, and no new indicator note is written for a cleared domain. The event is reviewed again on the next review pass; its classification shows **👤 <verdict> verdict applied · the event reviewer said X (NN %)**, or why it was not applied (*threat intel* or *event reviewer confident*). The Alerts **Verdict** column shows your verdict first, then the event reviewer's. The AI treats it as authoritative. Expected/Benign move the event (and later repeats of it) to Checked right away; Suspicious brings it back to the findings and auto-close leaves it alone. The latest verdict shows under the buttons and as a badge on the note and on **Security → Event notes**. A User account's verdict needs a defender or admin to approve it first. |
| **Checked events** | Checked-off events are still reviewed (and can be sent to research). If the event reviewer classifies one as suspicious, it is reopened into the findings. |
| **Suppress (🚫)** | Next to the check-off box of an event is a 🚫 button (admin / defender). It suppresses the finding instead of checking it off: pick or edit the signature name and, optionally, one artifact from the event or its correlated events (🌐 IP, 🔗 domain, 👤 user, ⚙️ process, 📄 file, 🔌 port). Matching findings (including gateway events) are hidden and matching alerts stop appearing, the rule is listed under **Settings → Configuration → Suppress rules**, where it can be removed to bring everything back. Suppressed events are still correlated and reviewed, but the event reviewer never un-suppresses them. When you suppress from a card, every other event in the same card that matches the signature (and the artifact, if you picked one) is suppressed too. |
| **Event research limits** (admins) | Caps for event research (Send to research): **$ per research** (default 5), **$ per day** (UTC, default 20), **tokens per research** (input + output, works without prices), **research batches** per run (8 events each, default 10), **searches per event** (web searches allowed per researched event, default 3, 0 = no limit) and a **Web access** switch (off by default: no web search and no sources). A research run stops when it passes a cap, and Send to research is refused once the day's cap is reached. 0 = no limit. The $ caps need prices on the model's provider. The event reviewer, comparisons and Ask AI have their own limits (calls per hour, chat limits). |
| **Event window** | Shows the **event window** (set by admins under **More > Settings > Site > event_window_minutes**, 2-120 minutes, default 5; applies within seconds, no restart). One setting for three things: events are only correlated when they happened at most one window apart; each review job run collects everything that arrived since the previous run plus one window (no gaps, and the job runs at least once per window); and the event reviewer labels a correlated group once, one window (+5 min) after its newest event. A longer window links events over longer spans but labels arrive later. The daily 05:00 UTC run always covers 24 h, and only full-day snapshots go into the device baseline; a short run can open a Fix-list item but never mark one fixed. |
| **Time and tokens: event research and Ask AI chat** | Time plus the tokens of each researched event and each **Ask AI** message (all counted in the same daily bars and totals; a dotted yellow line shows the chat's share of the estimated cost, and the tooltip splits review runs, researched events and chat turns; chat history starts when this was added), split into new input, cache writes and output. Cache re-reads (the conversation re-sent on every API call; ~95% of the raw input count but billed at ~10% of the input price) are hidden by default; click their legend entry to show them. The header shows the average tokens per minute (total run tokens divided by total run minutes, with and without cache re-reads). The header and tooltip give an estimated cost from the prices entered on the provider. |
| **Event reviewer** | The event reviewer's model, its queue and its throughput: reviews and tokens per minute, and the **average tokens in and out per event review** (last 24 hours; hover for the all-time figure). |
| **Verdicts per hour / All verdicts** | How many links were confirmed or rejected. |
| **Decisions** | Every link decision with its reason and model, newest first. The first 100 load with the page and older ones load as you scroll to the end of the list. Filters from the charts (verdict, confidence, event types, this snapshot) are applied on the server; sorting and the Filter box act on the rows loaded so far. You can override a decision (✓ confirm, ✗ reject), or ask for a new review (↻). Manual decisions always win and are never overwritten. |

![Time and tokens chart](img/aireview-research.png)

![Time and tokens chart](img/aireview-usage.png)

![Event research limits](img/aireview-research-limits.png)

![Correlation decisions with confirm, reject and re-review buttons](img/aireview-decisions.png)

### Things to know about model choices

- **Cloud models** are faster and better at research, but cost money per request:
  - **Review job:** it uses the event reviewer's model, so with a local model it costs nothing; shorter intervals mean more runs.
  - **Event research:** billed only when someone clicks Send to research. The **Event research limits** box caps it.
  - **Event reviewer:** if it uses a cloud model, it decides every new link around the clock.
  - **Cap:** each provider's **calls per hour** (default 120) applies to the event reviewer.
- **Local models** are free, but slower and weaker at research and tool use. A model the local server hasn't loaded has to load first, which takes time and may unload the model the event reviewer is using.

---

## 8. Phones and tablets

- **Install it:** add the dashboard to your home screen for an app-like experience and push notifications (required on iPhone and iPad).
- **Menu:** the ☰ button opens the menu. Your name and **Sign out** are at the bottom of it.
- **Lists instead of wide tables:** tables that would need sideways scrolling become a list of cards. Each card shows:
  - its badges and buttons on the first line;
  - the title in bold;
  - one *Label: value* line per column.

  A **Sort:** menu replaces the column headers.
- **Boxes:** they can be collapsed, rearranged and resized (height only) just like on a computer.
- **Time range:** in the header the range picker is shrunk to a 📅 icon; tap it to open the same range popup.
- **Research indicator:** a spinning 🔬 at the top centre shows while an event is being researched (Send to research) (checked every 15 seconds; on every page).

<img src="img/mobile-overview.webp" alt="Overview on a phone" width="300"> <img src="img/mobile-list.webp" alt="Phone view: a table shown as a list of cards" width="300">
*On a phone, wide tables become lists of cards.*

---

## 9. Admin tasks

Every account has a role (full table in [ACCESS_CONTROL.md](ACCESS_CONTROL.md)):

- **Admin:** everything. Only admins can manage users, roles and device assignments, change integrations and Auto-close settings, change the event reviewer and research models, manage AI providers and research-job limits, and choose the model per message in Ask AI.
- **Network defender:** sees every page, can check things off, write notes, confirm or reject AI links and use Ask AI (the configured chat model), but can't change settings. Configuration and Dashboard users are read-only.
- **User:** sees only the alerts and security events of the devices assigned to them (**My devices** and **Alerts**), and gets push notifications only for those.

**More → Dashboard users** (admins) lets you:

- **Add user:** pick a username, a role (default User) and a password that meets the rules shown.
- **Role:** change someone's role from the drop-down; it takes effect immediately. You can't demote yourself, and the last admin can't be demoted or deleted.
- **Assign…:** for a User, the devices they may see (a User with no devices sees nothing). For admins and defenders, the devices that alert them.
- **Change a password:** set a new one for a user. That user's other sessions are signed out.
- **Delete a user.**
- **Locked out?:** explains how to unlock an account after too many failed sign-ins.

![Dashboard users page](img/users.webp)

Installation, adding admins and other configuration are in [SETUP.md](SETUP.md).

---

## 10. FAQ and troubleshooting

**The page looks old after an update.**
Reload once (⟳ in the header, or the browser's reload). On a phone, close the app and open it again.

**I don't get push notifications.**
- **Is push on?** Check that Alerts → Notifications on this device says *on*.
- **Are notifications allowed?** Check the browser's site settings.
- **Is the device selected?** Check that the device is included under *Which devices alert me*.
- **iPhone/iPad:** notifications only work from the home-screen app.
- **Was it kept off your phone on purpose?** With *Wait for AI verdict before phone alerts* on, an alert the AI calls expected or benign (and every guard rail agrees) is not pushed; its verdict pop-up says *push suppressed*. Other alerts arrive once the AI verdict is in, at most `push_hold_max_minutes` after they were raised.

**A finding keeps coming back after I checked it off.**
Checking off is tied to the finding's wording. If the finding's details change (for example a different port), it counts as a new finding. For segmentation flows, use **Clear**; it follows the device even if its IP address changes.

**There are no baseline findings, or the Overview says the baseline is not ready.**
Baselines need 3 days of history before deviation rules switch on. Until then the Overview subtitle says the baseline is "warming up"; it shows how many days are banked.

**The research note says "written for an earlier run".**
The note was written for the same finding in an earlier snapshot, so the numbers in it may be out of date. It is refreshed when the evidence changes enough.

**Ask AI says it is unavailable or not configured.**
No chat model is chosen yet, or the AI provider didn't answer. Try again in a minute. If it keeps failing, tell the admin (AI pipeline configuration → AI providers → **Test**).

**AI pipeline monitoring shows "Last run failed".**
The latest review job run failed. The error is shown in the box. The next scheduled run usually recovers; otherwise tell the admin.

---

## 11. Glossary

The short list below covers this guide; the full list of Syn's terms is in [GLOSSARY.md](GLOSSARY.md).

| Term | Meaning |
|---|---|
| **Review run** | One collection run of the review job covering everything that arrived since the previous run plus one event window. It feeds the pipeline only: once its events, Fix-list inputs and counters are stored in the database, its data is deleted (the newest 8 runs and the daily 05:00 UTC runs of the last 14 days are kept). The page never loads it. |
| **Event window** | One setting (More > Settings > Site > `event_window_minutes`, default 5 minutes): the correlation window, the review job's coverage and the settle wait before the event reviewer labels a correlated group. |
| **Pending review** | ⏳ badge where an event's AI label belongs (Verdict / Label columns, the event detail, Detections, the Related popover): its correlated group has not settled yet, so the event reviewer has not labelled it. The tooltip and the grey text say when it **settles** (HH:MM); *links deciding* means the decision model is still deciding a link, so it may settle later. An event that already has a label and gained new related events keeps its label and shows the badge next to it until the group is reviewed again. Filter with **AI label: Pending review** on Open events or the **Pending review** tile on Detections. A high-severity event gets a provisional label at once. *queued* means the event opened after the event reviewer's last pass. Open events whose review run is no longer the newest, and events with no related event (a group of their own), are labelled too. |
| **Not reviewed: reason** | ⊘ badge on an open event the event reviewer will not label as things stand: a person cleared it, it is excluded from review (AI review limits or a suppress rule), its review run was removed before the reviewer reached it, the reviewer failed on it 3 times (tried again when the event changes), or the event reviewer is off. Every open event shows a label, Pending review or Not reviewed - never a blank. |
| **AI verdict pop-up** | Click or tap any AI verdict badge — the label (*expected*, *benign*, *suspicious*), **⏳ Pending review**, **⊘ Not reviewed**, the 🏷 label in a Related cell, and on Posture the **🤖 AI reviewer: expected** flair of a checked-off row — to open its details in the same pop-up as the other badges: the label and confidence, the event reviewer's reason and cited pages, the **🔬 researched artifacts** (attacker domains, URLs, IPs and hashes named in the threat reports it read, each tagged *researched artifact* and marked *seen here N×* with the devices, or *not seen here in 30 days*), when it was reviewed and by which event reviewer, the events of the correlated group it reviewed together (each links to its list), why it is pending (settles at / queued) or not reviewed, and what auto-close did with it (closed / reopened / expired, when, from which verdict). Admins and defenders get **Reopen** on an auto-closed item: it goes back to the open findings and auto-close leaves it alone. The details load only when you open the pop-up. |
| **Baseline** | What is normal for each device, learned from about one snapshot a day over the last 30 days. |
| **Finding** | Something a rule flagged: a *baseline* finding (network behaviour) or a *host* finding (on the computer itself). |
| **IDS / Suricata** | Intrusion detection: rules that match known attack or suspicious traffic patterns. Severity 1 is highest. |
| **Zeek** | Network sensor that logs every connection, DNS query, TLS handshake and file. |
| **Elastic Agent / Defend / osquery** | Software on each computer that reports processes, logins, files and settings (Defend is the anti-malware part). |
| **UniFi gateway** | The home router/firewall; its IPS blocks and logs attacks. |
| **Threat intel (TI)** | Public lists of known-bad IP addresses, domains and fingerprints. |
| **Beacon** | Traffic repeating on a regular timer. Malware does this, but so do updates and telemetry. |
| **Segmentation / zone** | Splitting the network into groups (main, IoT, servers, guest) with rules for which may talk to which. |
| **Lateral movement** | Moving from one computer to another inside the network, for example over SSH or RDP. |
| **JA3 / JA4** | Fingerprints of the software that opened a TLS (HTTPS) connection. |
| **ATT&CK** | MITRE's catalogue of attacker techniques. |
| **Correlation** | Linking events that are about the same activity. |
| **Researched artifact** | An attacker indicator (domain, URL, IP or file hash) the AI found in a threat report it read for an event, then searched for in the last 30 days of your network's logs. Tagged 🔬 *researched artifact* and marked *seen here N×* (with the devices) or *not seen here in 30 days*. See [Researched artifacts](#researched-artifacts). |
| **Research note** | The AI's per-event research, written when someone clicks Send to research: verdict, summary, evidence and sources. |
| **Capture loss** | Traffic the sensor couldn't record. High loss means parts of the network are invisible. |
