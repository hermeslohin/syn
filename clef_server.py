"""Decision-model server (clef) as seen from the host: settings, status and control.

Whatever serves it must answer on loopback (GET /health): syn-correlation-flash via OpenAI-compatible chat, or a
System One server (POST /v1/systemone).
Two managed backends (setting `backend`; the stored value "patapsco" is kept for compatibility):
  patapsco (default) = Kubernetes: syn-correlation-flash served by Patapsco AI's vLLM engine as ModelDeployment
            default/syn-correlation-flash (stack netmon-ai, k8s/syn-flash-patapsco.yaml), reached only on loopback through
            the syn-ai-loopback bridge (127.0.0.1:30893 -> Patapsco central-gateway; no NodePort, never reachable from the LAN).
            Start/stop scale the ModelDeployment's replicas; restart replaces the pod (kubectl).
  host:     llama.cpp llama-server under systemd user unit netmon-clef (clef.sh) on port `port`.
Any other server: set NETMON_CLEF_URL (dashboard/.env) to its loopback URL; it is then only health-checked.

Used by host_broker.py (POST /clef, for the dashboard's AI pipeline configuration > Decision model server box) and by clef.sh
(`python3 clef_server.py env` prints the saved settings as shell assignments). Settings live in the Syn database
(docs table, document "clef_server") - never in a file. Environment variables CLEF_* still override them.
"""
import glob
import json
import os
import shlex
import subprocess
import sys
import urllib.request

NM = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, NM)
import store  # noqa: E402

UNIT = "netmon-clef"
DOC = "clef_server"
HOME = os.path.expanduser("~")
# where GGUF model files and llama-server binaries are looked for: CLEF_MODELS_DIR / CLEF_SERVER_DIRS (colon-separated)
# first, then common locations (~/models, an LM Studio install). llama-server on PATH is always offered.
MODEL_DIRS = [d for d in os.environ.get("CLEF_MODELS_DIR", "").split(":") if d] + [os.path.join(HOME, "models"), os.path.join(HOME, ".lmstudio", "models")]
SERVER_DIRS = [d for d in os.environ.get("CLEF_SERVER_DIRS", "").split(":") if d] + [os.path.join(HOME, ".lmstudio", "extensions", "backends")]
DEFAULTS = {"backend": "patapsco", "gguf": "", "server": "", "port": 8091, "ctx": 32768, "parallel": 4, "batch": 8192}
BACKENDS_ALLOWED = ("patapsco", "host")
PAI_NS, PAI_MODEL, PAI_STACK, PAI_PORT = "default", "syn-correlation-flash", "netmon-ai", 30893
PAI_URL = f"http://127.0.0.1:{PAI_PORT}"
LIMITS = {"port": (1024, 65535), "ctx": (2048, 262144), "parallel": (1, 16), "batch": (512, 32768)}


def models():
    """clef GGUFs on disk (mmproj projector files excluded), largest model family first."""
    out, seen = [], set()
    found = []
    for d in MODEL_DIRS:
        for pat in ("*clef*.gguf", os.path.join("*", "*clef*.gguf"), os.path.join("*", "*", "*clef*.gguf")):
            found += glob.glob(os.path.join(d, pat))
    for p in sorted(found):
        if os.path.realpath(p) in seen or os.path.basename(p).startswith("mmproj"):
            continue
        seen.add(os.path.realpath(p))
        out.append({"path": p, "name": os.path.basename(p), "gb": round(os.path.getsize(p) / 1e9, 2),
                    "flash": "flash" in os.path.basename(p).lower()})
    return out


def servers():
    """llama-server binaries (PATH, CLEF_SERVER_DIRS, an LM Studio install's llama.cpp backends), newest version last."""
    import re
    import shutil

    def ver(p):  # "...-cuda13-2.65.1/llama-server" -> (cuda first, (2, 65, 1))
        m = re.search(r"-(\d+(?:\.\d+)+)/llama-server$", p)
        return ("cuda" in p, tuple(int(x) for x in m.group(1).split(".")) if m else ())
    found = set()
    for d in SERVER_DIRS:
        found.update(glob.glob(os.path.join(d, "llama-server")) + glob.glob(os.path.join(d, "*", "llama-server")))
    on_path = shutil.which("llama-server")
    if on_path:
        found.add(os.path.realpath(on_path))
    return sorted((p for p in found if os.access(p, os.X_OK)), key=ver)


def settings():
    s = {**DEFAULTS, **(store.doc_get(DOC, {}) or {})}
    return {k: s.get(k, v) for k, v in DEFAULTS.items()} | {"by": s.get("by"), "at": s.get("at")}


def validate(b):
    """Checked settings from a request (raises ValueError). Only files clef_server itself lists may be chosen."""
    s = {k: v for k, v in settings().items() if k in DEFAULTS}
    if "backend" in b and b["backend"] not in (None, ""):
        if b["backend"] not in BACKENDS_ALLOWED:
            raise ValueError("backend must be patapsco or host")
        s["backend"] = b["backend"]
    if "gguf" in b:
        g = str(b["gguf"] or "")
        if g and g not in {m["path"] for m in models()}:
            raise ValueError("unknown model file - pick one from the list")
        s["gguf"] = g
    if "server" in b:
        v = str(b["server"] or "")
        if v and v not in servers():
            raise ValueError("unknown llama-server - pick one from the list")
        s["server"] = v
    for k, (lo, hi) in LIMITS.items():
        if k in b and b[k] not in (None, ""):
            v = int(b[k])
            if not lo <= v <= hi:
                raise ValueError(f"{k} must be {lo}-{hi}")
            s[k] = v
    if int(s["batch"]) < 4096:  # a decision model reads its whole input in one micro-batch: smaller hangs on long events
        raise ValueError("batch must be at least 4096 (clef reads the whole input in one batch)")
    return s


def save(b, user):
    s = validate(b)
    store.doc_put(DOC, {**s, "by": user, "at": __import__("time").time()})
    return settings()


def _ctl(*args, timeout=30):
    r = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def url():
    """Where the decision model answers for the saved backend (always loopback)."""
    s = settings()
    return PAI_URL if s.get("backend") == "patapsco" else f"http://127.0.0.1:{s['port']}"


def _kubectl(*args, timeout=30):
    import shutil
    exe = shutil.which("kubectl") or "/usr/local/bin/kubectl"
    r = subprocess.run([exe, "-n", PAI_NS, *args], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout if r.returncode == 0 else r.stdout + r.stderr).strip()


def _pai_status(s):
    out = {"backend": "patapsco", "unit": f"Kubernetes {PAI_NS}/{PAI_MODEL} (Patapsco AI, stack {PAI_STACK})", "settings": s,
           "models": [], "servers": [], "url": PAI_URL}
    rc, raw = _kubectl("get", "modeldeployment", PAI_MODEL, "-o", "json")
    if rc:
        out.update(active="missing", enabled="unknown", running=None, probe_error=raw[:200], log=[])
        return out
    md = json.loads(raw)
    reps = int((md.get("spec") or {}).get("replicas") or 0)
    ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in (md.get("status") or {}).get("conditions") or [])
    out["active"] = "active" if reps and ready else ("activating" if reps else "inactive")
    out["enabled"] = "enabled" if reps else "disabled"
    out["replicas"] = reps
    out["image"] = ((md.get("spec") or {}).get("runtimeConfig") or {}).get("image") or "Patapsco AI LLM engine (vLLM)"
    try:  # /health is open; the API itself needs the key, which stays in clef.py
        with urllib.request.urlopen(PAI_URL + "/health", timeout=3) as r:  # noqa: S310 - loopback
            r.read()
        out["running"] = {"model": PAI_MODEL, "slots": None, "ctx_per_slot": None, "build": "vLLM (Patapsco AI)"}
    except Exception as e:  # noqa: BLE001
        out["running"] = None
        out["probe_error"] = f"{type(e).__name__}: {str(e)[:150]}"
    rc, log = _kubectl("logs", f"{PAI_STACK}-{PAI_MODEL}-lws-0", "-c", "vllm", "--tail", "400", timeout=15)
    out["log"] = [l[:300] for l in log.splitlines() if "error" in l.lower() or "supervisor" in l or "startup complete" in l][-12:] if not rc else [log[:300]]
    return out


def status():
    s = settings()
    if s.get("backend") == "patapsco":
        return _pai_status(s)
    rc, active = _ctl("is-active", UNIT)
    _, enabled = _ctl("is-enabled", UNIT)
    out = {"backend": "host", "unit": UNIT, "active": active.splitlines()[-1] if active else "unknown", "enabled": enabled.splitlines()[-1] if enabled else "unknown",
           "settings": s, "models": models(), "servers": servers(), "url": f"http://127.0.0.1:{s['port']}"}
    try:
        with urllib.request.urlopen(out["url"] + "/props", timeout=3) as r:  # noqa: S310 - loopback
            p = json.loads(r.read().decode())
        out["running"] = {"model": p.get("model_path"), "slots": p.get("total_slots"), "build": p.get("build_info"),
                          "ctx_per_slot": (p.get("default_generation_settings") or {}).get("n_ctx")}
    except Exception as e:  # noqa: BLE001
        out["running"] = None
        out["probe_error"] = f"{type(e).__name__}: {str(e)[:150]}"
    try:
        log = subprocess.run(["journalctl", "--user", "-u", UNIT, "-n", "400", "--no-pager", "-o", "cat"], capture_output=True, text=True, timeout=10).stdout
        out["log"] = [l[:300] for l in log.splitlines() if " E " in l or "error" in l.lower() or "clef.sh" in l or "listening" in l][-12:]
    except Exception:  # noqa: BLE001
        out["log"] = []
    return out


def control(action):
    if action not in ("start", "stop", "restart", "enable", "disable"):
        raise ValueError("action must be start, stop, restart, enable or disable")
    if settings().get("backend") == "patapsco":
        if action == "restart":
            rc, msg = _kubectl("delete", "pod", f"{PAI_STACK}-{PAI_MODEL}-lws-0", "--wait=false")
        else:
            n = 1 if action in ("start", "enable") else 0
            rc, msg = _kubectl("patch", "modeldeployment", PAI_MODEL, "--type", "merge", "-p", json.dumps({"spec": {"replicas": n}}))
        if rc:
            raise RuntimeError(f"kubectl {action} failed: {msg[:300]}")
        return {"ok": True, "action": action}
    args = ["enable", "--now", UNIT] if action == "enable" else ["disable", "--now", UNIT] if action == "disable" else [action, UNIT]
    rc, msg = _ctl(*args, timeout=60)
    if rc:
        raise RuntimeError(f"systemctl {' '.join(args)} failed: {msg[:300]}")
    return {"ok": True, "action": action}


def shell_env():
    """Saved settings as CLEF_* shell assignments for clef.sh (environment variables set by the caller win)."""
    s = settings()
    pairs = {"CLEF_GGUF": s["gguf"], "CLEF_SERVER": s["server"], "CLEF_PORT": s["port"], "CLEF_CTX": s["ctx"],
             "CLEF_PARALLEL": s["parallel"], "CLEF_BATCH": s["batch"]}
    return "\n".join(f': "${{{k}:={shlex.quote(str(v))}}}"' for k, v in pairs.items() if v not in ("", None))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "env":
        try:
            print(shell_env())
        except Exception as e:  # noqa: BLE001 - clef.sh falls back to its own defaults
            print(f"# clef_server: settings unavailable: {e}", file=sys.stderr)
    else:
        print(json.dumps(status(), indent=2, default=str))
