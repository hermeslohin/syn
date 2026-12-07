"""Regenerate with: python3 docs/make_architecture.py

Generate docs/architecture.svg (Syn architecture) in the architecture-diagram skill's design system."""
from html import escape as E

W, H = 1300, 1370
C = {  # semantic palette: fill, stroke
    "front": ("rgba(8,51,68,0.4)", "#22d3ee"), "back": ("rgba(6,78,59,0.4)", "#34d399"),
    "db": ("rgba(76,29,149,0.4)", "#a78bfa"), "cloud": ("rgba(120,53,15,0.3)", "#fbbf24"),
    "sec": ("rgba(136,19,55,0.4)", "#fb7185"), "bus": ("rgba(251,146,60,0.3)", "#fb923c"),
    "ext": ("rgba(30,41,59,0.5)", "#94a3b8"), "ai": ("rgba(88,28,135,0.35)", "#e879f9"),
}
FONT = "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
out = []
box = {}


def node(key, x, y, w, h, kind, title, subs=(), tag=None):
    f, s = C[kind]
    box[key] = (x, y, w, h)
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="#0f172a"/>')
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{f}" stroke="{s}" stroke-width="1.5"/>')
    ty = y + 24 if subs else y + h / 2 + 4
    out.append(f'<text x="{x + w / 2}" y="{ty}" text-anchor="middle" fill="#f1f5f9" font-size="13" font-weight="700">{E(title)}</text>')
    for i, t in enumerate(subs):
        out.append(f'<text x="{x + w / 2}" y="{ty + 18 + i * 14}" text-anchor="middle" fill="#94a3b8" font-size="10">{E(t)}</text>')
    if tag:
        out.append(f'<text x="{x + w - 8}" y="{y + 13}" text-anchor="end" fill="{s}" font-size="8" letter-spacing="1">{E(tag)}</text>')


def region(x, y, w, h, label, color, dash="8,4"):
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="none" stroke="{color}" stroke-width="1.2" stroke-dasharray="{dash}" opacity="0.8"/>')
    out.append(f'<text x="{x + 14}" y="{y + 20}" fill="{color}" font-size="11" font-weight="700" letter-spacing="1.5">{E(label)}</text>')


def anchor(key, side, t=0.5):
    x, y, w, h = box[key]
    return {"l": (x, y + h * t), "r": (x + w, y + h * t), "t": (x + w * t, y), "b": (x + w * t, y + h)}[side]


arrows = []


def arrow(a, b, color="#64748b", label=None, dash=None, curve=0, lpos=0.5, both=False, ldy=-6):
    (x1, y1), (x2, y2) = a, b
    mid = f"url(#ah-{color[1:]})"
    d = f"M{x1},{y1} L{x2},{y2}"
    if curve:
        cx = (x1 + x2) / 2
        d = f"M{x1},{y1} C{cx + curve},{y1} {cx - curve},{y2} {x2},{y2}"
    attrs = f'fill="none" stroke="{color}" stroke-width="1.5" marker-end="{mid}"' + (f' marker-start="{mid}"' if both else "")
    if dash:
        attrs += f' stroke-dasharray="{dash}"'
    arrows.append(f'<path d="{d}" {attrs}/>')
    if label:
        lx, ly = x1 + (x2 - x1) * lpos, y1 + (y2 - y1) * lpos + ldy
        wlab = len(label) * 5.6 + 8
        arrows.append(f'<rect x="{lx - wlab / 2}" y="{ly - 9}" width="{wlab}" height="13" rx="3" fill="#020617" opacity="0.92"/>'
                      f'<text x="{lx}" y="{ly + 1}" text-anchor="middle" fill="{color}" font-size="9">{E(label)}</text>')


def lab2(cx, y, color, l1, l2):  # two-line label for the narrow gaps between regions
    w = max(len(l1), len(l2)) * 5.6 + 8
    arrows.append(f'<rect x="{cx - w / 2}" y="{y - 9}" width="{w}" height="26" rx="3" fill="#020617" opacity="0.92"/>'
                  f'<text x="{cx}" y="{y + 1}" text-anchor="middle" fill="{color}" font-size="9">{E(l1)}</text>'
                  f'<text x="{cx}" y="{y + 12}" text-anchor="middle" fill="{color}" font-size="9">{E(l2)}</text>')


# ---------------- regions
region(20, 70, 380, 740, "HOME NETWORK", "#34d399")
region(36, 280, 348, 290, "NSM + SIEM (e.g. Security Onion)", "#fb7185", "4,4")
region(440, 70, 500, 740, "MONITORING HOST", "#22d3ee")
region(980, 70, 300, 740, "CLOUD SERVICES", "#fbbf24")

# ---------------- home network
node("ep", 50, 100, 320, 84, "back", "Endpoints · Elastic Agent", ["Elastic Defend (process / network / file)", "osquery (osquerybeat) · system auth & syslog"], "HOSTS")
node("fleet", 50, 206, 170, 60, "back", "Fleet Server", ["agent enrollment", "+ policy"])
node("kube", 230, 206, 140, 60, "back", "Kubernetes", ["one or more clusters", "logs → Elasticsearch"], "K8S")
node("sensor", 56, 312, 308, 70, "sec", "Network sensor", ["Suricata IDS · Zeek · PCAP", "mirrors all LAN traffic"], "NSM")
node("es", 56, 430, 308, 120, "db", "Elasticsearch", ["IDS alerts · Zeek conn/dns/tls/files", "endpoint events · osquery results", "detection-rule hits", "read-only API key for Syn", "audit log: logs-syn (append + read)"], "SIEM")
node("unifi", 50, 600, 320, 70, "sec", "UniFi gateway", ["IDS/IPS · firewall · traffic flows", "admin audit · client inventory"], "EDGE")
node("octi", 50, 690, 250, 100, "sec", "OpenCTI", ["threat-intel platform (optional)", "abuse.ch · OTX · CISA KEV · MITRE", "DShield · IPsum · Feodo · Spamhaus", "indicators · sightings · incidents"], "CTI")

# ---------------- monitoring host
node("llm", 460, 100, 150, 76, "ai", "Local models", ["OpenAI-compatible API", "System One API"], "OPTIONAL")
node("sched", 626, 100, 140, 76, "back", "scheduler.py", ["systemd user unit", "runs every job"], "JOBS")
node("broker", 782, 100, 138, 76, "bus", "host_broker.py", ["loopback · bearer key", "/range · /esquery"], "BROKER")
node("watch", 460, 226, 222, 82, "back", "watch.py", ["urgent watcher (no LLM)", "devices · IDS · hosts · admin logins"], "EVERY 15 MIN")
node("nightly", 698, 226, 222, 82, "back", "Review job (review.py)", ["collect → analyze → event reviewer", "copies earlier notes"], "EVERY N MIN")
node("db", 460, 348, 222, 76, "db", "Syn data", ["SQLite (WAL) · alerts · baselines", "snapshots · settings · open events"])
node("dash", 460, 464, 460, 104, "front", "Syn dashboard  (Docker · HTTPS)", ["Risk · Fix list · Lateral map + admin access · ATT&CK", "event correlation (LLM-reviewed, cited look-ups) · drill-down", "Web Push urgent notifications · per-user device subscriptions", "audit log: every user action + AI conversation"], "WEB APP")
node("mcp", 460, 608, 222, 76, "bus", "Syn data tools", ["netmon_mcp.py · read-only", "also a stdio MCP server"], "READ-ONLY")
node("chatp", 698, 608, 222, 76, "ai", "Ask AI chat", ["chat.py in the dashboard", "tools: web + Syn only"], "ASK AI")
node("ship", 460, 716, 460, 64, "sec", "ship.sh · weekly_rebuild.sh", ["weekly rebuild + scans: Semgrep · Bandit · ESLint · Trivy · Gitleaks · ZAP", "sensitive-data guard before every push"], "GATE")

# ---------------- cloud
node("cloudai", 1000, 100, 260, 76, "ai", "AI provider (your choice)", ["OpenAI-compatible or Anthropic API", "tool calling · event reviewer · research · chat"], "LLM")
node("uapi", 1000, 226, 260, 82, "cloud", "UniFi Site Manager API", ["api.ui.com cloud connector", "read-only API key"], "API")
node("fc", 1000, 356, 260, 76, "cloud", "Web search", ["Firecrawl · DuckDuckGo · Brave · Tavily", "event reviewer · research · chat · cited"], "WEB")
node("users", 1000, 478, 260, 76, "front", "Family browsers & phones", ["Cloudflare tunnel → HTTPS", "PWA + push notifications"], "USERS")
node("gh", 1000, 716, 260, 64, "ext", "GitHub", ["public repo · ghcr.io image", "no site data (settings stay in SQLite)"], "CODE")

# ---------------- connections
arrow(anchor("ep", "b"), anchor("fleet", "t"), "#34d399", "enroll / policy", ldy=4)
arrows.append('<path d="M50,160 C10,200 10,470 56,490" fill="none" stroke="#34d399" stroke-width="1.5" marker-end="url(#ah-34d399)"/>')
arrows.append('<rect x="2" y="318" width="34" height="40" fill="#020617" opacity="0.9"/><text x="19" y="332" text-anchor="middle" fill="#34d399" font-size="9">events</text><text x="19" y="346" text-anchor="middle" fill="#34d399" font-size="9">via</text><text x="19" y="358" text-anchor="middle" fill="#34d399" font-size="9">Fleet</text>')
arrow(anchor("sensor", "b"), anchor("es", "t"), "#fb7185", "alerts + logs", ldy=4)
# OpenCTI <-> Syn: opencti.py (scheduler, 15 min) pulls indicators into the local intel lists the watcher matches;
# the watcher reports matches back as sightings (incidents optional). Drawn first so the labels in the gap mask it.
arrows.append('<path d="M300,740 L424,740 L424,282 L460,282" fill="none" stroke="#fb7185" stroke-width="1.5" marker-start="url(#ah-fb7185)" marker-end="url(#ah-fb7185)"/>')
lab2(424, 700, "#fb7185", "indicators", "sightings")
# Elasticsearch read-only query bus (gap between agent row and job row) feeding both jobs
arrows.append('<path d="M364,470 C425,470 415,201 452,201 L880,201" fill="none" stroke="#a78bfa" stroke-width="1.6"/>')
arrows.append('<path d="M545,201 L545,226" fill="none" stroke="#a78bfa" stroke-width="1.6" marker-end="url(#ah-a78bfa)"/>')
arrows.append('<path d="M880,201 L880,226" fill="none" stroke="#a78bfa" stroke-width="1.6" marker-end="url(#ah-a78bfa)"/>')
arrows.append('<rect x="372" y="300" width="64" height="26" rx="3" fill="#020617" opacity="0.92"/><text x="404" y="311" text-anchor="middle" fill="#a78bfa" font-size="9">_search</text><text x="404" y="322" text-anchor="middle" fill="#a78bfa" font-size="9">read-only</text>')
# UniFi gateway -> cloud API (around the bottom/right edge) -> nightly pipeline
arrows.append('<path d="M350,670 L350,800 L1272,800 L1272,280 L1260,280" fill="none" stroke="#fbbf24" stroke-width="1.5" stroke-dasharray="6,3" marker-end="url(#ah-fbbf24)"/>')
lab2(350, 752, "#fbbf24", "telemetry via", "UniFi cloud")
arrow(anchor("uapi", "l", 0.4), (920, 259), "#fbbf24", dash="6,3")
lab2(960, 236, "#fbbf24", "events", "flows")
# review job <-> cloud AI provider (event reviewer)
arrows.append('<path d="M920,240 C955,240 950,138 1000,138" fill="none" stroke="#e879f9" stroke-width="1.5" stroke-dasharray="6,3" marker-start="url(#ah-e879f9)" marker-end="url(#ah-e879f9)"/>')
lab2(960, 114, "#e879f9", "event", "reviewer")
# Kubernetes: Elastic Agent ships logs/events into Elasticsearch (the "events via Fleet" path); the host reads each
# cluster's configuration through one read-only ServiceAccount (CIS benchmark, map, image update/CVE checks)
arrows.append('<path d="M370,246 L452,246" fill="none" stroke="#22d3ee" stroke-width="1.5" stroke-dasharray="4,3" marker-start="url(#ah-22d3ee)"/>')
arrows.append('<rect x="374" y="250" width="62" height="26" rx="3" fill="#020617" opacity="0.92"/><text x="405" y="261" text-anchor="middle" fill="#22d3ee" font-size="9">read-only</text><text x="405" y="272" text-anchor="middle" fill="#22d3ee" font-size="9">k8s API</text>')
# scheduler starts the watcher and the review job
arrows.append('<path d="M660,176 L660,226" fill="none" stroke="#34d399" stroke-width="1.5" marker-end="url(#ah-34d399)"/>')
arrows.append('<path d="M740,176 L740,226" fill="none" stroke="#34d399" stroke-width="1.5" marker-end="url(#ah-34d399)"/>')
arrows.append('<rect x="671" y="182" width="58" height="13" rx="3" fill="#020617"/><text x="700" y="192" text-anchor="middle" fill="#34d399" font-size="9">runs jobs</text>')
# host broker: reads Elasticsearch for the dashboard (time ranges, event reviewer look-ups)
arrows.append('<path d="M850,201 L850,176" fill="none" stroke="#a78bfa" stroke-width="1.6" marker-end="url(#ah-a78bfa)"/>')
arrows.append('<path d="M920,150 L932,150 L932,520 L920,520" fill="none" stroke="#fb923c" stroke-width="1.5" stroke-dasharray="3,3" marker-start="url(#ah-fb923c)" marker-end="url(#ah-fb923c)"/>')
lab2(932, 430, "#fb923c", "range", "esquery")
arrow(anchor("watch", "b"), anchor("db", "t"), "#34d399", "alerts", ldy=4)
arrow((720, 308), (682, 352), "#34d399")
arrows.append('<rect x="660" y="318" width="42" height="13" rx="3" fill="#020617"/><text x="681" y="328" text-anchor="middle" fill="#34d399" font-size="9">baseline</text>')
arrow(anchor("db", "b"), (571, 464), "#a78bfa", "reads", ldy=4)
arrow(anchor("dash", "r", 0.4), anchor("users", "l", 0.6), "#22d3ee", both=True)
lab2(958, 540, "#22d3ee", "HTTPS", "Web Push")
arrow(anchor("ship", "r"), anchor("gh", "l"), "#94a3b8")
lab2(960, 726, "#94a3b8", "scanned", "push")
# local LLM <-> dashboard: correlation review, optional (left edge of the monitoring host column)
arrows.append('<path d="M470,176 L440,176 L440,500 L460,500" fill="none" stroke="#e879f9" stroke-width="1.5" stroke-dasharray="3,3" marker-start="url(#ah-e879f9)" marker-end="url(#ah-e879f9)"/>')
lab2(440, 420, "#e879f9", "event", "review")
# Ask AI: dashboard chat -> read-only Syn tools -> Syn data; chat model = the chosen AI provider
arrow((809, 568), (809, 608), "#e879f9", "Ask AI", ldy=4)
arrow(anchor("chatp", "l"), anchor("mcp", "r"), "#fb923c", "tools", ldy=-6)
arrows.append('<path d="M460,410 L450,410 L450,646 L460,646" fill="none" stroke="#a78bfa" stroke-width="1.6" marker-end="url(#ah-a78bfa)"/>')
lab2(450, 520, "#a78bfa", "read", "only")
arrows.append('<path d="M920,646 L990,646 L990,160 L1000,160" fill="none" stroke="#e879f9" stroke-width="1.5" stroke-dasharray="6,3" marker-end="url(#ah-e879f9)"/>')
lab2(990, 194, "#e879f9", "chat", "model")
# web search: the review job and the chat search and read pages (webtools.py)
arrows.append('<path d="M920,292 L958,292 L958,384 L1000,384" fill="none" stroke="#fbbf24" stroke-width="1.5" stroke-dasharray="6,3" marker-end="url(#ah-fbbf24)"/>')
lab2(958, 330, "#fbbf24", "web", "search")
arrows.append('<path d="M920,624 L974,624 L974,414 L1000,414" fill="none" stroke="#fbbf24" stroke-width="1.5" stroke-dasharray="6,3" marker-end="url(#ah-fbbf24)"/>')
lab2(974, 572, "#fbbf24", "web", "search")

# event reviewer (corr_llm.py in the dashboard) -> web search: look-ups first, IP owner pages, 7-day cache, cited [W1] links
arrows.append('<path d="M920,486 L966,486 L966,400 L1000,400" fill="none" stroke="#fbbf24" stroke-width="1.5" stroke-dasharray="6,3" marker-end="url(#ah-fbbf24)"/>')
lab2(966, 462, "#fbbf24", "reviewer", "web")

# audit log: dashboard -> Elasticsearch logs-syn (own create_doc + read key; spools locally while ES is down)
arrows.append('<path d="M460,552 L364,536" fill="none" stroke="#a78bfa" stroke-width="1.6" stroke-dasharray="2,2" marker-end="url(#ah-a78bfa)"/>')
lab2(402, 562, "#a78bfa", "audit", "log")

# ---------------- legend
ly = 850
legend = [("#34d399", "data pipeline"), ("#fb7185", "security sensor / gate"), ("#a78bfa", "storage / query"),
          ("#e879f9", "AI: LLM calls"), ("#fbbf24", "cloud API"), ("#22d3ee", "user-facing"), ("#fb923c", "host broker / read-only tools")]
out_leg = [f'<text x="20" y="{ly}" fill="#e2e8f0" font-size="11" font-weight="700" letter-spacing="1.5">LEGEND</text>']
for i, (c, t) in enumerate(legend):
    x = 20 + (i % 3) * 230
    y = ly + 22 + (i // 3) * 20
    out_leg.append(f'<rect x="{x}" y="{y - 9}" width="12" height="12" rx="2" fill="none" stroke="{c}" stroke-width="1.5"/><text x="{x + 20}" y="{y + 1}" fill="#94a3b8" font-size="10">{E(t)}</text>')
out_leg.append(f'<line x1="720" y1="{ly + 18}" x2="760" y2="{ly + 18}" stroke="#94a3b8" stroke-width="1.5"/><text x="768" y="{ly + 22}" fill="#94a3b8" font-size="10">request / data flow</text>')
out_leg.append(f'<line x1="720" y1="{ly + 38}" x2="760" y2="{ly + 38}" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="6,3"/><text x="768" y="{ly + 42}" fill="#94a3b8" font-size="10">via internet / cloud</text>')
notes = ["Elasticsearch is queried read-only; the one write is the dashboard's append-only audit log (index logs-syn). Syn never changes UniFi or the network.",
         "Review job (at least once per event window, default 5 min): collect everything since the last run + one window, analyze, and an event reviewer that copies similar earlier notes (marked as copied) or leaves events queued. Events are researched by the model only when a person clicks Send to research.",
         "Every event window (default 5 min): deterministic watcher (the Elasticsearch pull) → alerts table → Web Push to subscribed users. Nothing is posted to chat.",
         "Ask AI: dashboard chat with the chosen model; only web search/fetch + read-only Syn tools (no terminal/files/memory).",
         "Host broker: the dashboard has no Elasticsearch key; time-range collection and event reviewer look-ups go through host_broker.py.",
         "Correlation: the script proposes links, review limits filter them, the decision model (System One API) decides links only, live; once a correlated group settles (one event window after its newest event) the event reviewer labels the whole group in one call (Pending review until then); a person's verdict outweighs its label.",
         "Event reviewer look-ups first: a planning call (the reviewer, or an optional small Elasticsearch planner model) picks Elasticsearch searches (via the broker, max 3) and web look-ups (Firecrawl; ipinfo.io for IPs),",
         "   then it decides with the results and cites pages as [W1] links (Open events, classification pop-up). Re-reviews reuse results for 6 h; web cache 7 days.",
         "Local models (optional): any OpenAI-compatible server for the event reviewer and the Elasticsearch planner, any System One server on loopback for the decision model; host service, Kubernetes or another server, all interchangeable with cloud APIs.",
         "Kubernetes (optional, one or more clusters): container logs, events and API metrics reach Elasticsearch via Elastic Agent; a read-only account per cluster gives CIS checks, the map and image CVEs.",
         "OpenCTI (optional, on the LAN): opencti.py pulls scored indicators every 15 min into local intel lists; the watcher matches them and reports sightings back; the event reviewer sees the matches.",
         "Audit log: every user action and every app ↔ LLM conversation (prompt, answer, model, tokens) → logs-syn; More → Audit log (admins)."]
for i, t in enumerate(notes):
    out_leg.append(f'<text x="20" y="{ly + 92 + i * 16}" fill="#64748b" font-size="10">• {E(t)}</text>')

# ---------------- requirements panel: what each part must offer (standard interfaces, no specific products)
ry = ly + 92 + len(notes) * 16 + 14
out_leg.append(f'<text x="20" y="{ry}" fill="#e2e8f0" font-size="11" font-weight="700" letter-spacing="1.5">REQUIREMENTS · any product that offers these interfaces fits</text>')
reqs = [
    ("ai", "Event reviewer", "local server or API", ["OpenAI Chat Completions or", "  Anthropic Messages API", "local: json_schema structured", "  output · temperature 0 · /v1/models", "tool calling (review job)", "instruct model · ctx >= 32k", "fast: called continuously"]),
    ("ai", "Research · Ask AI", "API or local", ["same APIs + tool / function", "  calling (OpenAI Responses ok)", "reasoning-capable model", "  for event research", "ctx >= 128k recommended", "$ + token caps per run / day"]),
    ("ai", "Decision model", "loopback only", ["System One decision API:", "  POST /v1/systemone", "  GET /health", "server must compute logits", "clef 27B ~17 GB · flash ~6 GB", "ctx >= 8k per slot", "batch >= 4096 tokens"]),
    ("db", "Data sources", "read-only", ["Elasticsearch 8.x REST _search", "key: read on logs-*", "audit key: create_doc + read", "  on logs-syn", "Suricata EVE + Zeek logs", "Elastic Agent: Defend, osquery", "opt: UniFi API · OpenCTI token", "opt: k8s read-only SA token", "opt: Velociraptor API (host state)"]),
    ("back", "Monitoring host", "runs Syn", ["Linux · systemd user units", "Python 3.10+ (stdlib only)", "Docker / OCI for the dashboard", "GPU / unified memory only", "  for local models", "HTTPS out to enabled services", "browsers: HTTPS + Web Push"]),
]
cw, gap = 244, 10
for i, (kind, title, tag, lines) in enumerate(reqs):
    f, st = C[kind]
    x = 20 + i * (cw + gap)
    out_leg.append(f'<rect x="{x}" y="{ry + 12}" width="{cw}" height="{30 + 15 * len(lines)}" rx="6" fill="#0f172a"/>'
                   f'<rect x="{x}" y="{ry + 12}" width="{cw}" height="{30 + 15 * len(lines)}" rx="6" fill="{f}" stroke="{st}" stroke-width="1.2"/>'
                   f'<text x="{x + 10}" y="{ry + 31}" fill="#f1f5f9" font-size="12" font-weight="700">{E(title)}</text>'
                   f'<text x="{x + cw - 8}" y="{ry + 25}" text-anchor="end" fill="{st}" font-size="8" letter-spacing="1">{E(tag.upper())}</text>')
    for j, t in enumerate(lines):
        out_leg.append(f'<text x="{x + 10}" y="{ry + 50 + j * 15}" fill="#cbd5e1" font-size="10" xml:space="preserve">{E(t)}</text>')

colors = sorted({"fb923c", "34d399", "fb7185", "a78bfa", "e879f9", "fbbf24", "22d3ee", "94a3b8", "64748b"})
markers = "".join(f'<marker id="ah-{c}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#{c}"/></marker>' for c in colors)
svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="{FONT}">
<defs><pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" stroke-width="0.5"/></pattern>{markers}</defs>
<rect width="{W}" height="{H}" fill="#020617"/><rect width="{W}" height="{H}" fill="url(#grid)"/>
<circle cx="30" cy="34" r="5" fill="#22d3ee"/><text x="44" y="39" fill="#f8fafc" font-size="18" font-weight="700">Syn · home network &amp; endpoint security monitoring</text>
<text x="{W - 20}" y="39" text-anchor="end" fill="#64748b" font-size="10">Elasticsearch · Suricata · Zeek · Elastic Agent · OpenAI / Anthropic-compatible LLMs</text>
{"".join(arrows)}
{"".join(out)}
{"".join(out_leg)}
</svg>
'''
import os
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "architecture.svg"), "w").write(svg)
print(len(svg))
