"""
service_tunnel.tunnels
Creates, tracks, and tears down tunnels to local services. Six methods:

  cloudflared         - `cloudflared tunnel --url` "quick tunnel". No account
                        or domain needed. Gives a *.trycloudflare.com URL that
                        IS reachable from the public internet, tunnelled out
                        over an ordinary outbound connection (works fine with
                        no public IP / behind NAT). THE DEFAULT METHOD.

  ngrok               - same idea via the ngrok agent. Reads the public URL
                        back from ngrok's local API (127.0.0.1:4040).

  localhost.run     - plain `ssh -R 80:localhost:<port> nokey@localhost.run`
                      remote port forward - the system's OpenSSH client is the
                      whole tool. No account, no download; the free hostname
                      is ephemeral and may rotate every few hours.

  runlocal.eu       - the `runlocal` npm CLI (`runlocal <port>`). No account;
                      the free tier has a session TTL.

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
        # A corrupt file must never be silently read as "no tunnels" - with
        # list_tunnels() saving state on every call that would wipe the
        # records of every live tunnel. Park it aside so it can be
        # inspected, then start from a clean slate.
        if STATE_FILE.exists():
            STATE_FILE.replace(STATE_FILE.with_name(STATE_FILE.name + ".corrupt"))
        return []


def save_state(entries: list[dict]) -> None:
    """
    Atomic write: a torn file (crash mid-write) would be read back as "no
    tunnels" and then saved again, silently destroying the records of every
    running tunnel. Write to a temp file in the same directory and
    os.replace() it into place so STATE_FILE is only ever a complete file.
    """
    _ensure_dirs()
    tmp = STATE_FILE.with_name(STATE_FILE.name + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(entries, indent=2))
    os.replace(tmp, STATE_FILE)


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


_TUNNEL_BINARIES = ("cloudflared", "ngrok", "ssh", "runlocal")

# method name -> regex that matches its public URL in the child's log
_URL_PATTERNS = {
    "cloudflared": r"https://[a-zA-Z0-9-]+\.trycloudflare\.com",
    "localhost.run": r"https://[a-zA-Z0-9-]+\.(?:localhost\.run|lhr\.life|lhr\.rocks)",
    "runlocal.eu": r"https://[a-zA-Z0-9-]+\.runlocal\.eu",
}


def _proc_cmdline(pid: int) -> list[str] | None:
    """argv of /proc/<pid>, or None when /proc is unavailable/unreadable."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    return [a for a in (part.decode("utf-8", "replace") for part in raw.split(b"\0")) if a]


def _kill_entry(entry: dict) -> None:
    """
    SIGTERM a tunnel entry's process - but only if that PID still belongs to
    our tunnel binary. is_pid_alive() alone is a TOCTOU check on a bare
    integer: if the tunnel died and the kernel recycled the PID, a plain
    kill would SIGTERM an innocent unrelated process. Entries with pid=None
    (nip.io/sslip.io) have no process and are never signalled.
    """
    pid = entry.get("pid")
    if not pid:
        return
    argv = _proc_cmdline(pid)
    if argv is not None:
        exe = Path(argv[0]).name
        if exe not in _TUNNEL_BINARIES:
            return  # PID no longer ours - never signal it
    try:
        os.kill(pid, 15)
    except OSError:
        pass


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
    url = _wait_for_pattern(log_path, _URL_PATTERNS["cloudflared"], wait)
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


def _add_localhostrun(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("ssh"):
        raise RuntimeError(
            "localhost.run needs the OpenSSH client ('ssh') but it was not "
            "found. It is normally preinstalled on Linux - e.g. "
            "'apt-get install openssh-client'."
        )
    _ensure_dirs()
    log_path = LOG_DIR / f"{name}-localhost-run.log"
    log_fh = open(log_path, "w")
    proc = subprocess.Popen(
        ["ssh", "-T", "-o", "StrictHostKeyChecking=accept-new",
         "-o", "ServerAliveInterval=30",
         "-R", f"80:localhost:{port}", "nokey@localhost.run"],
        stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    url = _wait_for_pattern(log_path, _URL_PATTERNS["localhost.run"], wait)
    return {"url": url, "pid": proc.pid, "log_file": str(log_path),
            "note": "public URL via localhost.run over SSH - no account needed; "
                    "free hostnames are ephemeral and may rotate every few hours"}


def _add_runlocal(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("runlocal"):
        raise RuntimeError(
            "runlocal is not installed. Install it with: "
            "npm install -g runlocal "
            "('npx runlocal <port>' also works, but a global install is "
            "preferred so the process we track is the real one, not an npx wrapper)"
        )
    _ensure_dirs()
    log_path = LOG_DIR / f"{name}-runlocal.log"
    log_fh = open(log_path, "w")
    proc = subprocess.Popen(
        ["runlocal", str(port)],
        stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True,
    )
    url = _wait_for_pattern(log_path, _URL_PATTERNS["runlocal.eu"], wait)
    return {"url": url, "pid": proc.pid, "log_file": str(log_path),
            "note": "public URL via RunLocal - no account needed; "
                    "the free tier has a session TTL"}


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
                if t.get("proto") != "https":
                    continue
                # addr is "host:port" - compare the port as an integer so
                # port 80 never matches "localhost:8080"/":18080" (substring)
                addr = t.get("config", {}).get("addr", "")
                try:
                    tport = int(addr.rsplit(":", 1)[-1])
                except ValueError:
                    continue
                if tport == port:
                    return t["public_url"]
        except Exception:
            pass
        time.sleep(0.5)
    return None


_ADDERS = {"nip.io": _add_nip, "sslip.io": lambda n, p: _add_nip(n, p, base="sslip.io"),
           "cloudflared": _add_cloudflared, "ngrok": _add_ngrok,
           "localhost.run": _add_localhostrun, "runlocal.eu": _add_runlocal}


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
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) or ".." in name:
        raise ValueError(
            f"invalid tunnel name {name!r}: must be 1-64 characters of "
            "letters, digits, dot, underscore or dash "
            "(no spaces, slashes, dots-only, or other path characters)"
        )
    if any(e["name"] == name for e in load_state()):
        raise ValueError(f"tunnel name {name!r} is already in use")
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
    """If a tunnel hadn't produced a URL yet, check its log again."""
    if entry["url"] or entry["status"] != "running":
        return entry
    if entry["method"] in _URL_PATTERNS and entry["log_file"]:
        url = _wait_for_pattern(Path(entry["log_file"]), _URL_PATTERNS[entry["method"]], 1)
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
            try:
                started = datetime.fromisoformat(e["started_at"])
            except (ValueError, TypeError):
                # Unparseable timestamp: can't compute expiry - treat the
                # entry as dead instead of crashing the whole list.
                e["status"] = "stopped"
                changed = True
                continue
            if datetime.now(timezone.utc) >= started + timedelta(seconds=e["duration_seconds"]):
                _kill_entry(e)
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
        try:
            started = datetime.fromisoformat(e["started_at"])
        except (ValueError, TypeError):
            # reap_expired() marks these dead, but never assume it ran first
            # (or that the entry reappears): report zero elapsed, not a crash.
            e["elapsed_seconds"] = 0
            if e["duration_seconds"]:
                e["remaining_seconds"] = 0
            else:
                e["remaining_seconds"] = None
            e["alive"] = False
            out.append(e)
            continue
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
            if e["status"] == "running":
                _kill_entry(e)
            e["status"] = "stopped"
            found = True
    save_state(entries)
    return found


def remove_tunnel(id_or_name: str) -> bool:
    """Stop (if needed) and forget: tunnels run in their own session, so a
    removed running entry would otherwise survive as an orphan process."""
    entries = load_state()
    for e in entries:
        if e["id"] == id_or_name or e["name"] == id_or_name:
            if e["status"] == "running":
                _kill_entry(e)
    new_entries = [e for e in entries if e["id"] != id_or_name and e["name"] != id_or_name]
    save_state(new_entries)
    return len(new_entries) != len(entries)
