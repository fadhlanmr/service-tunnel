"""
service_tunnel.tunnels
Creates, tracks, and tears down tunnels to local services. Three methods:

  cloudflared         - `cloudflared tunnel --url` "quick tunnel". No account
                        or domain needed. Gives a *.trycloudflare.com URL that
                        IS reachable from the public internet, tunnelled out
                        over an ordinary outbound connection (works fine with
                        no public IP / behind NAT). THE DEFAULT METHOD.

  ngrok               - same idea via the ngrok agent. Reads the public URL
                        back from ngrok's local API (127.0.0.1:4040).

  nip.io / sslip.io  - no tunnel process at all, just a wildcard-DNS hostname
                        that resolves to this host's own LAN IP. Only reachable
                        by other machines on the SAME private network - use
                        this one explicitly for pure intranet-only access.

State (PID, URL, start time, optional duration) is kept in
~/.service-tunnel/tunnels.json so the CLI and the API/dashboard see the same
data no matter which one made the change.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE_DIR = Path(os.environ.get("TUNNEL_STATE_DIR", Path.home() / ".service-tunnel"))
STATE_FILE = STATE_DIR / "tunnels.json"
LOG_DIR = STATE_DIR / "logs"

# Defaults used whenever a caller (CLI, API, or a Prefect task) doesn't say
# otherwise: a public cloudflared tunnel that auto-stops after 2 hours.
# Overridable per-deployment via env vars (e.g. in docker-compose.yml) without
# touching code.
DEFAULT_METHOD = os.environ.get("SERVICE_TUNNEL_DEFAULT_METHOD", "cloudflared")
DEFAULT_DURATION_SECONDS = int(os.environ.get("SERVICE_TUNNEL_DEFAULT_DURATION_MINUTES", "120")) * 60


# --------------------------------------------------------------------------- 
# state persistence
# ---------------------------------------------------------------------------
def _ensure_dirs():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)


def load_state() -> list[dict]:
    _ensure_dirs()
    if not STATE_FILE.exists():
        return []
    try:
        return json.loads(STATE_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return []


def save_state(entries: list[dict]) -> None:
    _ensure_dirs()
    STATE_FILE.write_text(json.dumps(entries, indent=2))


# --------------------------------------------------------------------------- 
# helpers
# ---------------------------------------------------------------------------
def get_lan_ip() -> str:
    """Best-effort LAN IP of this host (no traffic actually leaves the box)."""
    try:
        out = subprocess.run(["ip", "route", "get", "1.1.1.1"],
                              capture_output=True, text=True, timeout=3)
        m = re.search(r"src (\d+\.\d+\.\d+\.\d+)", out.stdout)
        if m:
            return m.group(1)
    except Exception:
        pass
    # fallback: UDP socket trick, still sends no packets for a UDP "connect"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def is_pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ProcessLookupError):
        return False


def reap_zombie_children() -> None:
    """
    Reap any of our own child processes that have already exited.

    Matters specifically for the dashboard: it's a single long-running
    process, so every cloudflared/ngrok it spawns stays ITS child for the
    tunnel's whole lifetime. Once such a child is killed (Stop button) or
    dies on its own, the OS leaves it as a zombie - still visible to
    is_pid_alive() - until something calls wait() on it. This reaps them so
    "stopped"/"dead" tunnels are reported accurately. (Harmless/no-op for
    short-lived CLI invocations, where the OS reparents children to init and
    reaps them automatically as soon as the CLI process exits.)
    """
    try:
        while True:
            pid, _status = os.waitpid(-1, os.WNOHANG)
            if pid == 0:
                break
    except ChildProcessError:
        pass  # no children of ours left to reap


def _new_id() -> str:
    return uuid.uuid4().hex[:8]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- 
# per-method tunnel creation
# ---------------------------------------------------------------------------
def _add_nip(name: str, port: int, base: str = "nip.io") -> dict:
    ip = get_lan_ip()
    url = f"http://{ip}.{base}:{port}"
    return {"url": url, "pid": None, "log_file": None,
            "note": "DNS-only - reachable from this private network only"}


def _add_cloudflared(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("cloudflared"):
        raise RuntimeError(
            "cloudflared is not installed. Install it, e.g.:\n"
            "  curl -L https://github.com/cloudflare/cloudflared/releases/latest/"
            "download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared && "
            "chmod +x /usr/local/bin/cloudflared"
        )
    _ensure_dirs()
    log_path = LOG_DIR / f"{name}-cloudflared.log"
    log_fh = open(log_path, "w")
    proc = subprocess.Popen(
        ["cloudflared", "tunnel", "--url", f"http://localhost:{port}"],
        stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    url = _wait_for_pattern(log_path, r"https://[a-zA-Z0-9-]+\.trycloudflare\.com", wait)
    return {"url": url, "pid": proc.pid, "log_file": str(log_path),
            "note": "public URL via Cloudflare's edge - no public IP needed on this host"}


def _add_ngrok(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("ngrok"):
        raise RuntimeError("ngrok is not installed. See https://ngrok.com/download")
    _ensure_dirs()
    log_path = LOG_DIR / f"{name}-ngrok.log"
    log_fh = open(log_path, "w")
    proc = subprocess.Popen(
        ["ngrok", "http", str(port), "--log=stdout"],
        stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    url = _poll_ngrok_api(port, wait)
    return {"url": url, "pid": proc.pid, "log_file": str(log_path),
            "note": "public URL via ngrok's edge - no public IP needed on this host"}


def _wait_for_pattern(log_path: Path, pattern: str, timeout: int) -> str | None:
    deadline = time.time() + timeout
    rx = re.compile(pattern)
    while time.time() < deadline:
        try:
            text = log_path.read_text(errors="ignore")
        except OSError:
            text = ""
        m = rx.search(text)
        if m:
            return m.group(0)
        time.sleep(0.5)
    return None  # not found yet - list_tunnels() will keep trying to resolve it


def _poll_ngrok_api(port: int, timeout: int) -> str | None:
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:4040/api/tunnels", timeout=2) as r:
                data = json.loads(r.read())
            for t in data.get("tunnels", []):
                if t.get("proto") == "https" and str(port) in t.get("config", {}).get("addr", ""):
                    return t["public_url"]
        except Exception:
            pass
        time.sleep(0.5)
    return None


_ADDERS = {"nip.io": _add_nip, "sslip.io": lambda n, p: _add_nip(n, p, base="sslip.io"),
           "cloudflared": _add_cloudflared, "ngrok": _add_ngrok}


# --------------------------------------------------------------------------- 
# public API
# ---------------------------------------------------------------------------
_UNSET = object()  # sentinel so we can tell "not given" apart from "None = no expiry"


def add_tunnel(name: str, port: int, method: str = DEFAULT_METHOD,
                duration_seconds=_UNSET) -> dict:
    """
    method: defaults to DEFAULT_METHOD ("cloudflared") when not given.
    duration_seconds: defaults to DEFAULT_DURATION_SECONDS (120 minutes) when
        not given at all. Pass None explicitly to run with no auto-expiry.
    """
    if duration_seconds is _UNSET:
        duration_seconds = DEFAULT_DURATION_SECONDS
    if method not in _ADDERS:
        raise ValueError(f"unknown method '{method}', choose from {list(_ADDERS)}")
    result = _ADDERS[method](name, port)
    entry = {
        "id": _new_id(),
        "name": name,
        "port": port,
        "method": method,
        "url": result["url"],
        "pid": result["pid"],
        "log_file": result["log_file"],
        "note": result["note"],
        "started_at": _now_iso(),
        "duration_seconds": duration_seconds,
        "status": "running",
    }
    entries = load_state()
    entries.append(entry)
    save_state(entries)
    return entry


def _resolve_pending_url(entry: dict) -> dict:
    """If a cloudflared/ngrok tunnel hadn't produced a URL yet, check again."""
    if entry["url"] or entry["status"] != "running":
        return entry
    if entry["method"] == "cloudflared" and entry["log_file"]:
        url = _wait_for_pattern(Path(entry["log_file"]), r"https://[a-zA-Z0-9-]+\.trycloudflare\.com", 1)
        if url:
            entry["url"] = url
    elif entry["method"] == "ngrok":
        url = _poll_ngrok_api(entry["port"], 1)
        if url:
            entry["url"] = url
    return entry


def reap_expired() -> None:
    reap_zombie_children()
    entries = load_state()
    changed = False
    for e in entries:
        if e["status"] != "running":
            continue
        if not is_pid_alive(e["pid"]) and e["method"] != "nip.io" and e["method"] != "sslip.io":
            e["status"] = "stopped"
            changed = True
            continue
        if e["duration_seconds"]:
            started = datetime.fromisoformat(e["started_at"])
            if datetime.now(timezone.utc) >= started + timedelta(seconds=e["duration_seconds"]):
                if e["pid"]:
                    try:
                        os.kill(e["pid"], 15)
                    except OSError:
                        pass
                e["status"] = "expired"
                changed = True
    if changed:
        save_state(entries)


def list_tunnels() -> list[dict]:
    reap_expired()
    entries = [ _resolve_pending_url(e) for e in load_state() ]
    save_state(entries)
    out = []
    for e in entries:
        e = dict(e)
        started = datetime.fromisoformat(e["started_at"])
        elapsed = datetime.now(timezone.utc) - started
        e["elapsed_seconds"] = int(elapsed.total_seconds())
        if e["duration_seconds"]:
            remaining = e["duration_seconds"] - e["elapsed_seconds"]
            e["remaining_seconds"] = max(0, remaining)
        else:
            e["remaining_seconds"] = None
        e["alive"] = e["status"] == "running"
        out.append(e)
    return out


def stop_tunnel(id_or_name: str) -> bool:
    entries = load_state()
    found = False
    for e in entries:
        if e["id"] == id_or_name or e["name"] == id_or_name:
            if e["status"] == "running" and e["pid"]:
                try:
                    os.kill(e["pid"], 15)
                except OSError:
                    pass
            e["status"] = "stopped"
            found = True
    save_state(entries)
    return found


def remove_tunnel(id_or_name: str) -> bool:
    entries = load_state()
    new_entries = [e for e in entries if e["id"] != id_or_name and e["name"] != id_or_name]
    save_state(new_entries)
    return len(new_entries) != len(entries)
