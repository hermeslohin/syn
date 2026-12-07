#!/usr/bin/env python3
"""GPU use of the two local models on this host (DGX Spark / GB10), for AI pipeline monitoring > Models > "GPU use".

  gpustat.py           sampler: long-running scheduler job "gpu" (exits hourly so code changes apply; the scheduler
                       restarts it). Streams `nvidia-smi pmon` (per-process SM busy %, every SAMPLE_S seconds) and
                       `nvidia-smi --query-gpu` (whole-GPU busy % and power) and writes one row per minute.
  gpustat.py show      the last hour of rows

Processes are attributed by the model server they belong to (the process or a parent up to 6 levels, e.g. vLLM's
EngineCore child): the configured Elasticsearch planner model (or a served name containing "esquery") = planner, a served
name containing "correlation" or an SGLang server = decision model, any other vLLM / SGLang model server = event
reviewer, anything else (desktop, other CUDA jobs) = other. The served model name per part goes to table gpu_models. SM % per process is NVIDIA's own per-process sampling, so the parts
are approximate (they can sum a little above or below the whole-GPU figure). Storage: table gpu_usage in netmon.db
(store.tl_conn), kept KEEP_DAYS. The dashboard reads it through series().
"""
import os
import re
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import store  # noqa: E402

SAMPLE_S = 5
KEEP_DAYS = 30
RUN_S = 3600
NVSMI = shutil.which("nvidia-smi", path="/usr/bin:/usr/local/bin:/usr/local/nvidia/bin") or "/usr/bin/nvidia-smi"  # fixed locations: never from the environment
DDL = """CREATE TABLE IF NOT EXISTS gpu_usage (
  ts INTEGER PRIMARY KEY, n INTEGER NOT NULL, decision REAL NOT NULL, reviewer REAL NOT NULL, other REAL NOT NULL,
  util REAL, power REAL, decision_mb REAL, reviewer_mb REAL) WITHOUT ROWID"""
PARTS = ("decision", "reviewer", "planner", "other")


def init(c):
    c.execute(DDL)
    cols = {r[1] for r in c.execute("PRAGMA table_info(gpu_usage)")}
    for col in ("planner REAL", "planner_mb REAL"):
        if col.split()[0] not in cols:
            c.execute(f"ALTER TABLE gpu_usage ADD COLUMN {col}")
    c.execute("CREATE TABLE IF NOT EXISTS gpu_models (part TEXT, model TEXT, last_seen INTEGER, PRIMARY KEY (part, model))")
    return c


def conn():
    return store.tl_conn("gpustat", init)


_kind = {}
_names = {}  # part -> served model name seen this run (written to gpu_models with each flush)
_planner = [None, 0.0]  # configured Elasticsearch planner model name, re-read every 5 min


def _planner_model():
    if time.time() - _planner[1] > 300:
        _planner[1] = time.time()
        try:
            _planner[0] = ((store.jload(os.path.join(os.environ.get("STATE_DIR") or os.path.join(HERE, "dashboard", "state"), "llm_config.json"), {}) or {}).get("es_planner") or {}).get("model") or None
        except Exception:  # noqa: BLE001 - no config: name heuristics only
            _planner[0] = None
    return _planner[0]


def _cmd(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


def _ppid(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def classify(cmd, planner=None):
    """Command line of a model server -> (part, served model name or "")."""
    m = re.search(r"--served-model-name[= ]+(\S+)", cmd)
    name = m.group(1) if m else ""
    low = cmd.lower()
    if not (name or "sglang" in low or "vllm" in low):
        return "other", ""
    if name and ((planner and name == planner) or "esquery" in name.lower()):
        return "planner", name
    if "correlation" in name.lower() or ("sglang" in low and not name):
        return "decision", name
    return "reviewer", name


def kind_of(pid, name=""):
    """decision / reviewer / planner / other for a host pid (cached; pids are not reused within an hourly run in practice).
    vLLM's GPU process is an EngineCore child: walk up to the parent that carries the server's command line."""
    k = _kind.get(pid)
    if k:
        return k
    k, served, p, first = "other", "", pid, ""
    for _ in range(7):
        cmd = _cmd(p)
        first = first or cmd
        if "--served-model-name" in cmd or " serve " in cmd or "sglang.launch_server" in cmd:
            k, served = classify(cmd, _planner_model())
            break
        p = _ppid(p)
        if p <= 1:
            break
    if k == "other" and not served:
        low = (first or str(name)).lower()
        k = "decision" if "sglang" in low else "reviewer" if "vllm" in low else "other"
    if served:
        _names[k] = served
    _kind[pid] = k
    return k


def parse_pmon(line):
    """One `nvidia-smi pmon -o DT -s um` row -> (stamp, pid, part, sm %, fb MB) or None (headers, blank)."""
    f = line.split()
    if len(f) < 14 or line.lstrip().startswith("#"):
        return None
    try:
        pid = int(f[3])
    except ValueError:
        return None
    num = lambda v: float(v) if v not in ("-", "") else 0.0  # noqa: E731
    try:
        return f[0] + f[1], pid, kind_of(pid, f[13]), num(f[5]), num(f[11])
    except ValueError:
        return None


class Minute:
    """Accumulates samples of the current minute; row() averages them."""
    def __init__(self, ts):
        self.ts, self.stamps, self.sm, self.mb, self.util, self.power = ts, set(), dict.fromkeys(PARTS, 0.0), {}, [], []

    def add_proc(self, stamp, pid, part, sm, mb):
        self.stamps.add(stamp)
        self.sm[part] += sm
        self.mb.setdefault(stamp, dict.fromkeys(PARTS, 0.0))[part] += mb

    def row(self):
        n = max(1, len(self.stamps))
        mbs = list(self.mb.values())
        avg_mb = {p: (sum(m[p] for m in mbs) / len(mbs)) if mbs else None for p in PARTS}
        return (self.ts, len(self.stamps), round(min(100.0, self.sm["decision"] / n), 2), round(min(100.0, self.sm["reviewer"] / n), 2),
                round(min(100.0, self.sm["other"] / n), 2), round(sum(self.util) / len(self.util), 2) if self.util else None,
                round(sum(self.power) / len(self.power), 2) if self.power else None, avg_mb["decision"], avg_mb["reviewer"],
                round(min(100.0, self.sm["planner"] / n), 2), avg_mb["planner"])


def _write(rows):
    c = conn()
    c.executemany("INSERT OR REPLACE INTO gpu_usage (ts, n, decision, reviewer, other, util, power, decision_mb, reviewer_mb, planner, planner_mb) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?,?)", [tuple(r) + (None,) * (11 - len(r)) for r in rows])
    now = int(time.time())
    c.executemany("INSERT OR REPLACE INTO gpu_models (part, model, last_seen) VALUES (?,?,?)", [(k, v, now) for k, v in list(_names.items())])
    c.execute("DELETE FROM gpu_usage WHERE ts < ?", (int(time.time()) - KEEP_DAYS * 86400,))


def _stamp_ts(stamp):
    """pmon's local "YYYYMMDDHH:MM:SS" -> epoch seconds (None when unreadable)."""
    try:
        return int(time.mktime(time.strptime(stamp, "%Y%m%d%H:%M:%S")))
    except ValueError:
        return None


def run(seconds=RUN_S):
    lock = threading.Lock()
    mins = {}  # minute start -> Minute; a pmon sample goes to the minute of its own time stamp (never split)
    stop = time.time() + seconds

    def minute(ts):
        ts = int(ts) // 60 * 60
        m = mins.get(ts)
        if m is None:
            m = mins[ts] = Minute(ts)
        return m

    def flush(final=False):
        cut = int(time.time()) // 60 * 60 - 60  # keep the current and previous minute open (late lines)
        done = [mins.pop(t) for t in sorted(mins) if final or t < cut]
        rows = [m.row() for m in done if m.stamps or m.util]
        if rows:
            try:
                _write(rows)
            except Exception as e:  # noqa: BLE001
                print(f"gpustat: write failed: {e}", file=sys.stderr, flush=True)

    pm = subprocess.Popen([NVSMI, "pmon", "-o", "DT", "-s", "um", "-d", str(SAMPLE_S)], stdout=subprocess.PIPE, text=True)  # noqa: S603
    qg = subprocess.Popen([NVSMI, "--query-gpu=utilization.gpu,power.draw", "--format=csv,noheader,nounits", "-l", str(SAMPLE_S)],  # noqa: S603
                          stdout=subprocess.PIPE, text=True)

    def read_q():
        for line in qg.stdout or []:
            p = [x.strip() for x in line.split(",")]
            with lock:
                m = minute(time.time())
                try:
                    m.util.append(float(p[0]))
                except (ValueError, IndexError):
                    pass
                try:
                    m.power.append(float(p[1]))
                except (ValueError, IndexError):
                    pass
    threading.Thread(target=read_q, daemon=True).start()
    last = time.time()
    try:
        for line in pm.stdout or []:
            r = parse_pmon(line)
            if r:
                ts = _stamp_ts(r[0]) or time.time()
                with lock:
                    minute(ts).add_proc(*r)
            if time.time() - last >= 20:
                last = time.time()
                with lock:
                    flush()
            if time.time() >= stop:
                break
    finally:
        for p in (pm, qg):
            p.terminate()
        with lock:
            flush(final=True)
    return 0 if time.time() >= stop else 1


def series(days=7, step_min=15, tz_min=0, c=None):
    """Chart data: average busy % per step_min bucket for the last `days` days (buckets aligned in the browser's zone)."""
    days = max(1, min(int(days), KEEP_DAYS))
    step = max(1, min(int(step_min), 240)) * 60
    off = max(-14 * 60, min(int(tz_min), 14 * 60)) * 60
    c = c or conn()
    since = int(time.time()) - days * 86400
    rows = c.execute("""SELECT ((ts + ?) / ?) * ? - ? AS b, COUNT(*), AVG(decision), AVG(reviewer), AVG(other), AVG(util), AVG(power),
                        AVG(decision_mb), AVG(reviewer_mb), AVG(COALESCE(planner, 0)), AVG(planner_mb) FROM gpu_usage WHERE ts >= ? GROUP BY b ORDER BY b""",
                     (off, step, step, off, since)).fetchall()
    pts = [{"t": r[0], "minutes": r[1], "decision": round(r[2], 2), "reviewer": round(r[3], 2), "other": round(r[4], 2),
            "util": None if r[5] is None else round(r[5], 2), "power": None if r[6] is None else round(r[6], 1),
            "decision_gb": None if r[7] is None else round(r[7] / 1024, 1), "reviewer_gb": None if r[8] is None else round(r[8] / 1024, 1),
            "planner": round(r[9] or 0, 2), "planner_gb": None if r[10] is None else round(r[10] / 1024, 1)} for r in rows]
    tot = c.execute("SELECT COUNT(*), AVG(decision), AVG(reviewer), AVG(other), AVG(util), AVG(power), MIN(ts), AVG(COALESCE(planner, 0)) FROM gpu_usage WHERE ts >= ?", (since,)).fetchone()
    first = c.execute("SELECT MIN(ts) FROM gpu_usage").fetchone()[0]
    planner_since = c.execute("SELECT MIN(ts) FROM gpu_usage WHERE planner IS NOT NULL").fetchone()[0]
    models = {}
    for part, model in c.execute("SELECT part, model FROM gpu_models WHERE last_seen >= ? ORDER BY last_seen", (since,)):
        models.setdefault(part, [])
        if model not in models[part]:
            models[part].append(model)
    return {"points": pts, "step_min": step // 60, "days": days, "first": first, "planner_since": planner_since, "models": models,
            "avg": {"minutes": tot[0], "decision": tot[1], "reviewer": tot[2], "other": tot[3], "util": tot[4], "power": tot[5], "planner": tot[7]}}


def main(argv):
    if argv[1:2] == ["show"]:
        for r in conn().execute("SELECT * FROM gpu_usage WHERE ts >= ? ORDER BY ts", (int(time.time()) - 3600,)):
            print(tuple(r))
        return 0
    return run(int(argv[1]) if len(argv) > 1 else RUN_S)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
