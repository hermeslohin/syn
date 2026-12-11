# Syn architecture

![Syn architecture](architecture.svg)

This page describes how Syn's pieces fit together: which processes run where, what each one may touch, where
data lives, and how an event moves from a log line to a decision. For setup see [SETUP.md](SETUP.md); for the
correlation and AI stages in depth see [CORRELATION.md](CORRELATION.md).

## Design rules

These hold everywhere in the code and explain most of the layout below.

- **Read-only toward the network.** Syn never changes UniFi, the firewall or any endpoint. Elasticsearch is
  queried read-only; the one write is the append-only audit log (index `logs-syn`).
- **Deterministic first, AI last.** The watcher, the analysis, risk scoring and correlation proposals are plain code.
  Models only decide things the code has already narrowed down, and the expensive model (event research) runs only
  when a person asks for it.
- **The dashboard holds no data-source credentials.** It runs in a locked-down container without the Elasticsearch
  key. Anything that needs the key goes through the loopback host broker, which offers a fixed list of operations.
- **No site data in git.** IPs, host names, accounts and settings live in SQLite (`cfg` and `docs` tables), edited on
  the dashboard. The repository holds only `*.example.json` templates. There are no JSON state or settings files.
- **Nothing is posted to chat.** Alerts reach people through the dashboard and Web Push only.
- **Read-only toward Kubernetes.** Clusters are watched through Elasticsearch (container logs, events, metrics) and,
  optionally, one read-only ServiceAccount per cluster (configuration only: no secrets, logs or exec). See
  [KUBERNETES.md](KUBERNETES.md).

## Requirements by component

Syn assumes industry-standard interfaces, not particular products. Anything that speaks the interface below can
fill the role; the names in brackets are examples that are known to work.

### Monitoring host

| Need | Requirement |
|---|---|
| OS and runtime | Linux with systemd **user** services (`loginctl enable-linger`), Python 3.10+ at `/usr/bin/python3` (standard library only), Docker or another OCI runtime for the dashboard, git, openssl |
| Network reach | HTTPS to Elasticsearch on the LAN; outbound HTTPS to the cloud services you enable; loopback for the host broker and local model servers |
| Local AI (optional) | A GPU or unified-memory accelerator sized for the models you run locally (below). Without one, use API providers for the LLM roles and turn the decision model off |
| Disk | A few GB for SQLite state, logs and intel lists, plus model weights if models run locally |

### AI roles

There are two kinds of model. Each role is chosen on **AI pipeline configuration**; none is tied to a vendor or a server.

| Role | Interface it must offer | Model requirements |
|---|---|---|
| **Event reviewer** (correlation event pass: event label and reason; review job) | **OpenAI-compatible Chat Completions** (`POST /v1/chat/completions`, `GET /v1/models`) or the **Anthropic Messages** API (`POST /v1/messages`). The local server (`NETMON_LLM_URL`) must also accept `temperature: 0` and **structured output** (`response_format: {"type": "json_schema", "strict": true}`) and ignore or honour `reasoning_effort`. API providers get the JSON format in the prompt instead. The review job also needs **tool / function calling**. | Instruction-tuned model that returns valid JSON reliably; 25–35B-class open-weights models or any current API model. Context ≥ 32k tokens recommended (on overflow Syn retries with fewer notes). Fast: it is called continuously, `NETMON_LLM_WORKERS` (default 2) at a time. Reasoning off or low. |
| **Event research** (only on *Send to research*) | Same APIs, with **tool / function calling** (OpenAI Chat Completions `tools`, OpenAI Responses API for OpenAI itself, or Anthropic `tool_use`) | A **reasoning-capable** model with a large context (≥ 128k tokens recommended); several tool calls per event. Capped in $ and tokens per run and per day. |
| **Ask AI** (chat) | Same as event research | Any tool-calling chat model; a reasoning model answers more thoroughly. |
| **Decision model** (link probabilities only) | The **System One decision API** on loopback: `POST /v1/systemone` (a state plus typed yes/no questions in, one probability per question out) and `GET /health`. The server must compute token probabilities (logits); a text-only chat server cannot serve it. | A System One decision model (Cloudflare *clef* 27B, or *clef-flash* 9B for speed): ~17 GB / ~6 GB at 4-bit plus KV cache; context ≥ 8,192 tokens per parallel slot; batch ≥ 4,096 tokens (whole input in one micro-batch). Servers known to work: llama.cpp `llama-server` and SGLang builds with System One support. |

Where the models run is a deployment choice: a local OpenAI-compatible server (llama.cpp, vLLM, SGLang, Ollama...), a Kubernetes model deployment, or a cloud API. Local servers are reached on loopback only for the
decision model; the event reviewer's local URL may also be a LAN address. Every model conversation is audit-logged.

### Data sources and services

| Component | Required? | Interface / requirement |
|---|---|---|
| **Elasticsearch** 8.x with network-security data (Security Onion 2.4 or any stack with Suricata, Zeek and Elastic Agent data streams) | yes | REST `_search` with a **read-only API key** (`read` + `view_index_metadata` on `logs-*` and `.alerts-security.alerts-default`); a second key with `create_doc` + `read` on `logs-syn` for the audit log |
| **Network sensor** (IDS + network metadata) | yes | Suricata EVE alerts and Zeek logs (conn, dns, tls, files...) shipped to Elasticsearch |
| **Endpoint agent** | recommended | Elastic Agent (Elastic Defend, osquery) enrolled through Fleet, writing to the same Elasticsearch |
| **Gateway telemetry** | optional | UniFi Site Manager API key (read-only); other gateways can be covered through their logs in Elasticsearch |
| **Kubernetes** (one or more clusters) | optional | Elastic Agent Kubernetes integration (container logs, events, API server and pod metrics) writing to the same Elasticsearch; for the CIS benchmark, map and image checks a **read-only ServiceAccount token** per cluster (get/list/watch; no secrets, logs, exec or nodes/proxy). Image CVE scans need Docker on the monitoring host (Trivy) and HTTPS to the image registries |
| **Threat intelligence** | optional | OpenCTI GraphQL API token (indicators in, sightings out) and/or plain feed URLs (IP / domain lists) |
| **Endpoint state (Velociraptor)** | optional | Velociraptor server + agents; an API client config (role investigator, mutual TLS gRPC) and the Velociraptor binary on the Syn host (`~/.local/lib/syn/velociraptor`). Read-only host look-ups for the event reviewer and Ask AI |
| **Web search** | optional | One of: Firecrawl (cloud or self-hosted), Brave, Tavily (API keys) or DuckDuckGo (no key) |
| **Browsers / phones** | yes | A current browser over HTTPS; Web Push (VAPID, generated by Syn) for alerts; a reverse proxy or tunnel to reach it from outside |

## Runtime components

| Component | Runs as | Trigger | Reads | Writes |
|---|---|---|---|---|
| `scheduler.py` | systemd user unit `netmon-scheduler` | always on | `review_cfg`, job state | starts jobs, `logs/<job>.log` |
| `vulnhist.py record` | child of the scheduler | daily from 06:00 UTC | Fix list (dashboard issue tracker), saved CIS runs, image scan doc | SQLite table `vuln_hist` (Fix list / Kubernetes line charts) |
| `stream.py` (event stream) | child of the scheduler, long-running (exits hourly, restarted; one at a time by lock) | every 15 s | Elasticsearch (read-only): Suricata alerts, watched syslog, Defend + SO detection alerts by arrival time | `alerts` table (source `stream`, held) |
| `watch.py` (watcher, the Elasticsearch pull) | child of the scheduler | every event window (default 5 min, `event_window_minutes`, live) | Elasticsearch (read-only), intel lists, device registry | `alerts` table |
| `unifi.py --prewarm` | child of the scheduler | every 5 min | UniFi Site Manager API | `netmon.db`: tables `unifi_rows` + `unifi_streams` (log/flow rows), docs `unifi/*` (clients, settings, networks, health, console id) |
| `opencti.py` | child of the scheduler | every 15 min (+5 min offset), only when configured | OpenCTI indicators | SQLite tables `ti_local` / `ti_lists` (the `opencti_*` lists), sightings/incidents back to OpenCTI |
| `review.py` (review job) | child of the scheduler | grid set on AI pipeline configuration (5 min–24 h, anchored 05:00 UTC) or **Run now** | Elasticsearch, UniFi cache, earlier notes | snapshot, `review_job.json`, copied notes |
| `range_warm.py` | child of the scheduler | every 15-minute slot, 1 min in | host broker functions (collect.py --section, analyze.py --readonly) | the dashboard's default window (last 24 h) as a time range; newest 3 kept (`state/range_warm`) |
| `research.py` (event research) | started by the host broker | only **Send to research** | event, web, optional Elasticsearch | event note (`enrich.db`), host notes (`kb.db`), `logs/` |
| `kube_images.py` | child of the scheduler | daily 04:00 UTC (only with a Kubernetes cluster configured) or **Scan now** | Kubernetes API (read-only), image registries, Trivy in Docker | `docs` table `k8s/images_scan` |
| `weekly_rebuild.sh` | child of the scheduler | Sunday 03:00 UTC | — | new dashboard image, security scan results |
| `host_broker.py` | systemd user unit `netmon-broker`, `127.0.0.1:8650`, bearer key | dashboard requests | Elasticsearch (read-only), collectors | `dashboard/state/ranges/` |
| Dashboard (`dashboard/app/server.py`) | container `netmon-dashboard`, HTTPS `:8443` | always on | pipeline output (mounted read-only), `state/` | `state/*.db`, audit log |
| Decision model | any System One server on loopback: a Kubernetes model deployment, host unit `netmon-clef` (llama-server) or `NETMON_CLEF_URL` | called by the dashboard | — | — |
| Event reviewer model | any OpenAI-compatible server (local or LAN) or an API provider | called by the dashboard and `review.py` | — | — |

The scheduler never runs a job twice at once; a slot missed while the host was down is skipped, except the review
job, which starts late within its own slot.

### Inside the dashboard

The dashboard is a stdlib-only Python HTTPS server with a plain-JS front end. Besides serving pages and the JSON API it
runs these background threads:

| Thread | Module | Job |
|---|---|---|
| `eventstore-ingest` | `eventstore.py` | turns each new snapshot into events with stable ids; open until checked off |
| `eventstore-ingest` (same thread) | `runarchive.py` | folds each review run into `run_summary` (threat-intel counter row), the Fix-list tables (`fixlist.py`: `fix_run`, `fix_run_source`, `fix_run_device`, `fix_run_ipmac`, `fix_run_lookup`, `fix_item`; the Fix list is one SQL query over them) and `finding_seen`, then deletes the run's documents (`data/<stamp>*`) except the newest 8 and the 05 UTC daily runs of the auto-tune window. Review runs are pipeline input only; the browser never loads one |
| `corr-llm` | `corr_llm.py`, `clef.py` | correlation review: decision model per proposed link, then one event reviewer call per settled correlated group (continuous) |
| `webpush` | `pushsvc.py` | sends unpushed rows of the `alerts` table as Web Push (VAPID) |
| `audit-writer` | `audit.py` | ships user actions and AI conversations to `logs-syn`; spools locally while Elasticsearch is down |
| `notes-consolidate-timer` | `notes_consolidate.py` | nightly merge of duplicate analyst notes |
| auto-close | `autoclose.py` | closes events the reviewer or researcher classed expected/benign, when those options are on |

**Ask AI** (`chat.py`) also runs in the dashboard. Its tools are web search/fetch and the read-only `netmon_*` tools
from `netmon_mcp.py`, which open SQLite read-only, plus (when switched on) Elasticsearch search and the Velociraptor
host look-ups. It has no terminal, file or memory tools.

**Velociraptor host look-ups** (`velociraptor.py`) run in the **host broker** (`POST /velociraptor`), not in the
dashboard: the broker holds the Velociraptor binary and writes the API client config (kept in the integrations
document) to a 0600 file under `/run/user/<uid>` only for the call. Callers name a host and artifacts from a fixed
read-only list (each can be switched off on the Integrations card) and may set only validated parameters (path /
registry globs, time windows, filter regexes); they cannot send VQL. Every query is audit-logged (`velociraptor.collect`). Used by the event reviewer (Velociraptor planner, before the
Elasticsearch planner) and by Ask AI.

## Trust boundaries

```
 Internet / cloud                 Monitoring host                                  Home LAN
 ────────────────                 ─────────────────────────────────────────        ─────────────────
 AI provider (API key)  ◄──────── review.py / research.py / chat / corr_llm        Security Onion
 Web search             ◄──────── webtools.py                                      Elasticsearch ◄── Elastic Agent,
 UniFi Site Manager     ◄──────── unifi.py                                              ▲            Suricata, Zeek
                                  host_broker.py (127.0.0.1, bearer) ── ES key ─────────┤
                                       ▲                                                 │
                                       │ loopback                                        │ audit key
                                  dashboard container ──────────────────────────────────┘ (create + read only)
                                  (read-only rootfs, no caps, UID 1000,                 OpenCTI (optional)   
                                   /netmon mounted ro, /state rw)                         ▲
                                       ▲                                                  │
                                       │ HTTPS + login (admin / defender / user)     opencti.py
                                  family browsers and phones
```

- **Dashboard container:** `--read-only`, `--cap-drop ALL`, `no-new-privileges`, runs as UID 1000, `/tmp` is a
  `noexec` tmpfs. The repository is mounted read-only at `/netmon`; only `dashboard/state` is writable. Roles are
  `admin`, `defender` and `user` ([ACCESS_CONTROL.md](ACCESS_CONTROL.md)).
- **Host broker:** loopback only, every request needs the bearer key from `dashboard/.env`. It accepts exactly
  `/range`, `/section`, `/research-event`, `/esquery`, `/clef`, `/k8s` and `/health`. `/esquery` takes a structured request,
  not DSL; `es_context.py` builds and bounds the query (at most 600 per hour).
- **Keys:** the Elasticsearch read key stays on the host. The audit log uses its own key that can only create and
  read documents in `logs-syn`. AI provider keys are added by an admin on the AI pipeline pages (shown masked); a
  Firecrawl cloud key is never sent to a self-hosted Firecrawl. Kubernetes tokens are read-only ServiceAccount tokens,
  stored write-only and used only on the host (`kube_api.py`, GET + SelfSubjectAccessReview).
- **Systemd units** run with `UMask=0077` and `NoNewPrivileges=yes`.

## Data flow

1. **Collect.** `collect.py` queries Elasticsearch (Zeek, Suricata, Elastic Defend, osquery, Kubernetes data
   streams), the Kubernetes API of each configured cluster (CIS benchmark, latest image scan) and the UniFi cache
   over a time window (`window.py`). The watcher uses everything since its last pull (one pull per event window), the review job everything since its last
   run plus one event window (`lookback.py`, More > Settings > Site > `event_window_minutes`), the daily run 24 hours, a dashboard time range an explicit start and end.
2. **Analyze.** `analyze.py` compares the snapshot against each device's baseline (`host_baseline`, `history`),
   runs the deterministic issue checks (`issues.py`), risk scoring (`risk.py`), ATT&CK mapping (`mitre.py`) and
   threat-intel matching (`extras.py`, `intelmatch.py`).
3. **Suppress.** Suppress rules, checked-off items and known-benign patterns (`suppress.py`) hide matching events.
4. **Correlate.** `correlate.py` proposes links between events (shared hosts, IPs, accounts, ATT&CK, same problem)
   that happened at most one **event window** apart (More > Settings > Site > `event_window_minutes`, default 5 min).
   Continuously, in the dashboard's correlation worker (every 5-60 s), the decision model answers one yes/no question
   per link; once a correlated group has settled (its newest event one window old, a pull past that point committed, no link undecided) the
   event reviewer model makes ONE call for the group, labels every member suspicious, benign or expected and writes
   an analyst write-up (Why it fired / Verdict) plus link artifacts. Until then the events show "Pending review, settles at HH:MM". A person's
   verdict on the event, or on artifacts it shows, outweighs the reviewer's label. Verdicts live in `corr_llm.db`.
5. **Review job.** For events in a "review" category without a note, the event reviewer copies a matching earlier
   note (marked as copied). It never writes new notes. Everything else waits on **AI pipeline monitoring → Queue**.
6. **Research (on request).** A person clicks **Send to research**; the host broker starts `research.py --event ID`,
   which uses the research model with web search and optional Elasticsearch look-ups, under $ and token caps per
   run and per day (`research_cfg.py`).
7. **Act.** People check events off, add notes or suppress rules on the dashboard. Every action and every model
   conversation goes to the audit log.

The urgent path is separate and has no AI: watcher → `alerts` table → `webpush` thread → subscribed browsers.

## AI stages

| Stage | Model | Where chosen | Input | Output |
|---|---|---|---|---|
| Correlation link decision | decision model (System One API, probabilities only) | AI pipeline configuration → Decision model settings | the two events + the script's evidence | related / not related per link |
| Event pass | event reviewer model | AI pipeline configuration → Models | a settled correlated group (anchor + members) + notes + intel hits + a person's verdict that applies | suspicious / benign / expected on every member (a person's verdict outweighs it), an analyst write-up per group (Why it fired / Verdict), link artifacts |
| Review job | event reviewer model | AI pipeline configuration → Models | queued events + earlier notes | copied note or left queued |
| Event research | research model | AI pipeline configuration → Models | one event, web, optional Elasticsearch | research note with verdict |
| Ask AI | chat model | AI pipeline configuration → Models | user question + read-only tools | answer |

All tool-using conversations go through `agent.py` (provider-agnostic tool loop) and `llm_providers.py` (OpenAI-
compatible Chat Completions or Responses, Anthropic Messages; the local server is an OpenAI-compatible endpoint). `aijob.py` holds the shared tools, budget and conversation logging for the review
job and event research.

## Storage

| Store | Location | Contents |
|---|---|---|
| `netmon.db` (SQLite, WAL) | `dashboard/state/` | devices, baselines, history, served ports, alerts, acks, suppress rules, push subscriptions, security findings, `cfg` (site settings), `docs` (JSON documents: snapshots, ranges, job state, users) |
| `corr_llm.db` | `dashboard/state/` | link verdicts, decision-model answers, event classes, Elasticsearch look-ups |
| `enrich.db` | `dashboard/state/` | event notes: research results and notes copied by the review job, research queue |
| `kb.db` | `dashboard/state/` | host notes: what AI runs and people have learned about each device (role, normal behaviour, decisions). `pinned` notes are kept for good (no expiry, no consolidation); `benign_sig` on a pinned note is a per-device benign IDS signature, read by `benignsig.py` (watcher, stream, risk) |
| `chat.db` | `dashboard/state/` | Ask AI conversations (per user, mode 0600) |
| `ranges/` | `dashboard/state/` | dashboard time-range results from the host broker |
| `data/` | repo root (git-ignored) | collector work files (the UniFi cache is in `netmon.db`) |
| `intel/` | repo root (git-ignored) | threat-intel lists (OpenCTI and configured feeds) |
| `logs/` | repo root (git-ignored) | job logs, saved AI conversations (newest 60 per job) |
| `k8s/*` documents | `netmon.db` `docs` table | CIS results per cluster, image baseline, image update / CVE scan results |
| Trivy database | `~/netmon-trivy-cache` (host) | vulnerability database for image scans (~3 GB) |
| `logs-syn` | Security Onion Elasticsearch | audit log: user actions, AI conversations, review-job log |

`store.py` is the only code that opens `netmon.db` for writing; the Ask AI / MCP tools (`netmon_mcp.py`) open it
read-only. Each dashboard module owns its own database (`chat.py`, `corr_llm.py`, `enrich.py`, `kb.py`).

## Responsiveness

The dashboard is one Python process, so a slow request or background pass delays every page. What keeps it fast (OPS-07):

| Where | What |
|---|---|
| Fix list (`fixlist.py`) | Computed from indexed scans plus a sorted run list per source (bisect), not a key x run cross join: same rows, ~0.8 s instead of ~13 s at 8,000 runs. It reruns after every new review run and every page reads it. |
| Check-offs (`GET /api/acks`) | The ~9 MB map is serialized and gzipped once per change (`store.acks_sig`), not per page load. |
| Open events count (menu badge) | Cached up to 30 s; any state-changing POST drops it at once. |
| Charts (`app.js`) | Built only when their box is open and within ~400 px of the screen (IntersectionObserver); a collapsed box builds its charts when opened. Line charts over more than 600 points are thinned to the peak of each bucket and drawn without animation. |
| Event rows (`related.js`) | AI labels, note buttons and the note look-up are done for rows in open boxes only; a box is filled in when it is opened. |
| Box scroll cues (`cards.js`) | Not measured for collapsed boxes. |

## Development and release path

`ship.sh` is the only way code reaches git: unit and end-to-end tests (`tests/run_tests.py`), requirement
traceability, the security scan suite (`sec_scan.sh`) - any open finding of any severity blocks the release, with no
bypass flag, so nothing ships with a known security bug - a gitleaks gate over the files being committed, then commit,
push and an optional dashboard redeploy (`dashboard/deploy.sh`). `weekly_rebuild.sh` rebuilds the dashboard image with
updated libraries every Sunday and raises in-app alerts for new vulnerabilities. See [TESTING.md](TESTING.md).

## Regenerating the diagram

`python3 docs/make_architecture.py` writes `docs/architecture.svg`. Update it together with this page when a
component, data flow or trust boundary changes.
