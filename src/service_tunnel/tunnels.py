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
import contextlib
import fcntl
import json
import math
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE_DIR = Path(os.environ.get("TUNNEL_STATE_DIR", Path.home() / ".service-tunnel"))
STATE_FILE = STATE_DIR / "tunnels.json"
LOCK_FILE = STATE_DIR / "tunnels.lock"
LOG_DIR = STATE_DIR / "logs"
PROC_ROOT = Path("/proc")

# Defaults used whenever a caller (CLI, API, or a Prefect task) doesn't say
# otherwise: a public cloudflared tunnel that auto-stops after 2 hours.
# Overridable per-deployment via env vars (e.g. in docker-compose.yml) without
# touching code.
DEFAULT_METHOD = os.environ.get("SERVICE_TUNNEL_DEFAULT_METHOD", "cloudflared")
DEFAULT_DURATION_SECONDS = int(os.environ.get("SERVICE_TUNNEL_DEFAULT_DURATION_MINUTES", "120")) * 60

# Configurable timeouts for termination escalation and polling
WAIT_TERM_TIMEOUT = 2.0
WAIT_KILL_TIMEOUT = 2.0
POLL_INTERVAL = 0.1

_STATE_LOCK = threading.RLock()
_LOCK_LOCAL = threading.local()
_CHILDREN_LOCK = threading.Lock()


def _is_valid_pid(val: object) -> bool:
    """True only for strictly positive integers (explicitly rejecting bool)."""
    return type(val) is int and val > 0


def _ps_env() -> dict[str, str]:
    """Locale-invariant environment for parsing `ps` output reliably."""
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return env


# --------------------------------------------------------------------------- 
# state persistence & locking
# ---------------------------------------------------------------------------
def _ensure_dirs():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    for d in (STATE_DIR, LOG_DIR):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


@contextlib.contextmanager
def state_lock():
    """
    Acquires both thread-level RLock and POSIX flock on LOCK_FILE.
    Nested calls in the same thread are safe and reentrant: depth is tracked
    per thread, flock is acquired once on the outer entry using a single file
    descriptor, and flock errors propagate immediately (never silently operate unlocked).
    """
    _ensure_dirs()
    lock_path = LOCK_FILE if LOCK_FILE.parent == STATE_DIR else STATE_DIR / "tunnels.lock"
    with _STATE_LOCK:
        depth = getattr(_LOCK_LOCAL, "depth", 0)
        if depth == 0:
            lock_file = open(lock_path, "a")
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            except BaseException:
                lock_file.close()
                raise
            _LOCK_LOCAL.file = lock_file
            _LOCK_LOCAL.depth = 1
        else:
            _LOCK_LOCAL.depth = depth + 1

        try:
            yield
        finally:
            _LOCK_LOCAL.depth -= 1
            if _LOCK_LOCAL.depth == 0:
                f = getattr(_LOCK_LOCAL, "file", None)
                _LOCK_LOCAL.file = None
                if f is not None:
                    try:
                        try:
                            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
                    finally:
                        f.close()


def load_state() -> list[dict]:
    _ensure_dirs()
    with state_lock():
        if not STATE_FILE.exists():
            return []
        try:
            data = json.loads(STATE_FILE.read_text())
            if not isinstance(data, list):
                raise json.JSONDecodeError("expected list", "", 0)
            return data
        except FileNotFoundError:
            return []
        except json.JSONDecodeError:
            # A corrupt file must never be silently read as "no tunnels" - with
            # list_tunnels() saving state on every call that would wipe the
            # records of every live tunnel. Park it aside so it can be
            # inspected, then start from a clean slate.
            if STATE_FILE.exists():
                try:
                    STATE_FILE.replace(STATE_FILE.with_name(STATE_FILE.name + ".corrupt"))
                except OSError:
                    pass
            return []


def save_state(entries: list[dict]) -> None:
    """
    Atomic write: a torn file (crash mid-write) would be read back as "no
    tunnels" and then saved again, silently destroying the records of every
    running tunnel. Write to a temp file in the same directory and
    os.replace() it into place so STATE_FILE is only ever a complete file.
    Thread-safe and process-safe under state_lock().
    """
    _ensure_dirs()
    with state_lock():
        tmp = STATE_FILE.with_name(STATE_FILE.name + f".tmp.{os.getpid()}.{threading.get_ident()}")
        try:
            tmp.write_text(json.dumps(entries, indent=2))
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, STATE_FILE)
        except BaseException:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise


# --------------------------------------------------------------------------- 
# helpers & process identity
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
    """
    Returns True if pid refers to an existing, non-zombie process.
    Rejects nonpositive / invalid / boolean PIDs safely.
    PermissionError indicates the process is alive (never swallowed as dead).
    Zombies (state Z) are treated as non-live.
    """
    if not _is_valid_pid(pid):
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # Permission denied means process exists and is alive!
        return True
    except OSError:
        return True  # An unexpected probe error is not proof of exit.

    # Check Linux /proc/<pid>/stat if available
    proc_stat = PROC_ROOT / str(pid) / "stat"
    if proc_stat.exists():
        try:
            content = proc_stat.read_text()
            idx = content.rfind(")")
            if idx != -1:
                state = content[idx + 1:].strip().split()[0]
                if state in ("Z", "X"):
                    return False
        except PermissionError:
            # Cannot read stat due to permissions: process is alive
            return True
        except OSError:
            pass

    # Check macOS / BSD ps state if /proc does not exist
    if not PROC_ROOT.exists():
        try:
            res = subprocess.run(["ps", "-p", str(pid), "-o", "state="],
                                 capture_output=True, text=True, timeout=1,
                                 env=_ps_env())
            if res.returncode == 0:
                state = res.stdout.strip()
                if "Z" in state:
                    return False
        except Exception:
            pass

    return True


_TUNNEL_BINARIES = ("cloudflared", "ngrok", "ssh", "runlocal")

# method name -> regex that matches its public URL in the child's log
_URL_PATTERNS = {
    "cloudflared": r"https://[a-zA-Z0-9-]+\.trycloudflare\.com",
    "localhost.run": r"https://[a-zA-Z0-9-]+\.(?:localhost\.run|lhr\.life|lhr\.rocks)",
    "runlocal.eu": r"https://[a-zA-Z0-9-]+\.runlocal\.eu",
}


def _get_system_boot_id() -> str | None:
    """Returns a boot identifier (e.g. Linux /proc/sys/kernel/random/boot_id or macOS kern.boottime)."""
    boot_id_file = PROC_ROOT / "sys" / "kernel" / "random" / "boot_id"
    try:
        if boot_id_file.exists():
            return boot_id_file.read_text().strip()
    except OSError:
        pass
    # macOS sysctl fallback
    try:
        res = subprocess.run(["sysctl", "-n", "kern.boottime"], capture_output=True, text=True, timeout=1)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except Exception:
        pass
    return None


def _proc_cmdline(pid: int) -> list[str] | None:
    """argv of /proc/<pid>, or None when /proc is unavailable/unreadable."""
    if not _is_valid_pid(pid):
        return None
    try:
        raw = (PROC_ROOT / str(pid) / "cmdline").read_bytes()
    except OSError:
        return None
    if not raw:
        return []
    return [a for a in (part.decode("utf-8", "replace") for part in raw.split(b"\0")) if a]


def _proc_stat_starttime(pid: int) -> int | None:
    """Reads starttime field (field 22, 1-indexed) from /proc/<pid>/stat if available."""
    if not _is_valid_pid(pid):
        return None
    try:
        content = (PROC_ROOT / str(pid) / "stat").read_text()
        idx = content.rfind(")")
        if idx == -1:
            return None
        rest = content[idx + 1:].strip().split()
        if len(rest) >= 20:
            return int(rest[19])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _ps_pid_identity(pid: int) -> dict | None:
    """Fallback using ps -p <pid> on systems without /proc (macOS / BSD)."""
    if not _is_valid_pid(pid):
        return None
    try:
        res = subprocess.run(["ps", "-p", str(pid), "-o", "pid=,pgid=,lstart=,command="],
                             capture_output=True, text=True, timeout=2,
                             env=_ps_env())
        if res.returncode != 0:
            return None
        line = res.stdout.strip()
        if not line:
            return None
        parts = line.split(None, 7)
        if len(parts) >= 8:
            lstart_str = f"{parts[2]} {parts[3]} {parts[4]} {parts[5]} {parts[6]}"
            pgid = int(parts[1])
            cmd = parts[7]
            return {"pgid": pgid, "lstart": lstart_str, "cmd": cmd}
    except Exception:
        pass
    return None


def _get_process_pgid(pid: int) -> int | None:
    if not _is_valid_pid(pid):
        return None
    try:
        return os.getpgid(pid)
    except OSError:
        pass
    stat_file = PROC_ROOT / str(pid) / "stat"
    if stat_file.exists():
        try:
            content = stat_file.read_text()
            idx = content.rfind(")")
            if idx != -1:
                rest = content[idx + 1:].strip().split()
                if len(rest) >= 3:
                    return int(rest[2])
        except Exception:
            pass
    ps_info = _ps_pid_identity(pid)
    if ps_info and ps_info.get("pgid"):
        return ps_info["pgid"]
    return None


def get_process_identity(pid: int | None) -> dict | None:
    """
    Captures process identity immediately after spawn or for an existing process.
    Returns dict with keys: 'pid', 'pgid', 'starttime', 'boot_id', 'lstart', 'creation_token'.
    On Linux where /proc starttime is available, avoids recording NTP/DST-sensitive ps lstart.
    """
    if not _is_valid_pid(pid):
        return None
    pgid = _get_process_pgid(pid)

    boot_id = _get_system_boot_id()
    ident: dict = {
        "pid": pid,
        "pgid": pgid,
        "boot_id": boot_id,
    }

    st = _proc_stat_starttime(pid)
    if st is not None:
        ident["starttime"] = st

    # Only fall back to `ps` when /proc didn't already provide starttime or pgid
    if st is None or ident["pgid"] is None:
        ps_id = _ps_pid_identity(pid)
        if ps_id:
            if ident["pgid"] is None and ps_id.get("pgid"):
                ident["pgid"] = ps_id["pgid"]
            if st is None and "lstart" in ps_id:
                ident["lstart"] = ps_id["lstart"]

    token_part = ident["starttime"] if ident.get("starttime") is not None else ident.get("lstart")
    if token_part is not None:
        ident["creation_token"] = f"{boot_id or 'noboot'}:{pid}:{token_part}"

    return ident


def _matches_expected_method_cmd(argv: list[str], method: str, port: int) -> bool:
    """
    Strict validation of command line arguments for method and port/destination.
    Guards against substring collisions and generic commands.
    """
    if not argv:
        return False
    exe = Path(argv[0]).name
    port_str = str(port)

    if method == "cloudflared":
        if exe != "cloudflared" or len(argv) < 2 or argv[1] != "tunnel":
            return False
        # Expected exact arguments: cloudflared tunnel --url http://localhost:<port> or http://127.0.0.1:<port>
        target1 = f"http://localhost:{port_str}"
        target2 = f"http://127.0.0.1:{port_str}"
        for i, arg in enumerate(argv):
            if arg in ("--url", "-url"):
                if i + 1 < len(argv) and argv[i + 1] in (target1, target2):
                    return True
            if arg == f"--url={target1}" or arg == f"--url={target2}":
                return True
        return False

    elif method == "ngrok":
        if exe != "ngrok":
            return False
        # Expected: ngrok http <port>
        for i, arg in enumerate(argv):
            if arg == "http" and i + 1 < len(argv) and argv[i + 1] == port_str:
                return True
        return False

    elif method == "localhost.run":
        if exe != "ssh":
            return False
        # Expected: ssh ... -R 80:localhost:<port> nokey@localhost.run
        forward_target = f"80:localhost:{port_str}"
        has_forward = False
        has_dest = False
        for i, arg in enumerate(argv):
            if arg == "-R" and i + 1 < len(argv) and argv[i + 1] == forward_target:
                has_forward = True
            elif arg == f"-R{forward_target}":
                has_forward = True
            elif arg == "nokey@localhost.run":
                has_dest = True
        return has_forward and has_dest

    elif method == "runlocal.eu":
        # May be run as 'runlocal <port>' or 'node /path/to/runlocal <port>'
        if exe == "runlocal":
            return len(argv) >= 2 and argv[1] == port_str
        if exe in ("node", "nodejs") and len(argv) >= 3:
            script_path = argv[1]
            installed = shutil.which("runlocal")
            is_runlocal = Path(script_path).name == "runlocal"
            if installed:
                try:
                    is_runlocal = is_runlocal or Path(script_path).resolve() == Path(installed).resolve()
                except OSError:
                    pass
            if is_runlocal:
                return argv[2] == port_str
        return False

    return False


def _get_process_lstart_dt(pid: int) -> datetime | None:
    """Retrieves datetime of process start via /proc or ps."""
    # Try Linux /proc
    stat_file = PROC_ROOT / str(pid) / "stat"
    if stat_file.exists():
        try:
            st = _proc_stat_starttime(pid)
            if st is not None:
                # Read /proc/stat for btime
                proc_stat_all = PROC_ROOT / "stat"
                if proc_stat_all.exists():
                    for line in proc_stat_all.read_text().splitlines():
                        if line.startswith("btime "):
                            btime = int(line.split()[1])
                            ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
                            proc_epoch = btime + (st / ticks)
                            return datetime.fromtimestamp(proc_epoch, tz=timezone.utc)
        except Exception:
            pass

    # Fallback to ps
    ps_info = _ps_pid_identity(pid)
    if ps_info and ps_info.get("lstart"):
        try:
            return datetime.strptime(ps_info["lstart"], "%a %b %d %H:%M:%S %Y").astimezone()
        except Exception:
            pass
    return None


def _verify_process_identity(pid: int, entry: dict) -> tuple[bool, str | None]:
    """
    Verifies that the live process at `pid` truly belongs to `entry`.
    Fails closed when expected identity fields exist but current values are unreadable.
    Returns (verified: bool, error_msg_if_failed: str | None).
    """
    if not _is_valid_pid(pid):
        return False, "invalid nonpositive pid"

    # Liveness check first
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False, "process gone"
    except PermissionError:
        return False, f"permission denied probing pid {pid}"
    except OSError as e:
        return False, f"os error probing pid {pid}: {e}"

    expected_boot = entry.get("boot_id")
    expected_start = entry.get("starttime")
    expected_lstart = entry.get("lstart")
    expected_token = entry.get("creation_token")
    expected_pgid = entry.get("pgid")

    # 1. Boot ID check
    current_boot = _get_system_boot_id()
    if expected_boot:
        if not current_boot:
            return False, f"current boot_id unreadable to verify pid {pid}"
        if expected_boot != current_boot:
            return False, f"system boot_id changed (pid {pid} is recycled across reboot)"

    # 2. Linux starttime check
    if expected_start is not None:
        current_start = _proc_stat_starttime(pid)
        if current_start is None:
            return False, f"/proc unavailable to verify starttime for pid {pid}"
        if current_start != expected_start:
            return False, f"pid {pid} starttime mismatch ({current_start} != {expected_start})"

    # 3. macOS / ps lstart check
    if expected_lstart is not None:
        ps_info = _ps_pid_identity(pid)
        if not ps_info or not ps_info.get("lstart"):
            return False, f"ps lstart unreadable to verify pid {pid}"
        if ps_info["lstart"] != expected_lstart:
            return False, f"pid {pid} lstart mismatch ({ps_info['lstart']} != {expected_lstart})"

    # 4. Creation token check
    has_strong_birth = (expected_start is not None or expected_lstart is not None or expected_token is not None)
    if expected_token is not None:
        curr_ident = get_process_identity(pid)
        if not curr_ident or curr_ident.get("creation_token") != expected_token:
            return False, f"pid {pid} creation token mismatch"

    # 5. Check pgid if recorded
    if expected_pgid is not None:
        curr_pgid = _get_process_pgid(pid)
        if curr_pgid is None:
            return False, f"pgid unreadable to verify pid {pid}"
        if curr_pgid != expected_pgid:
            return False, f"pid {pid} pgid mismatch ({curr_pgid} != {expected_pgid})"

    # If strong birth identity matches, process ownership is proven regardless of argv executable naming
    if has_strong_birth:
        if not expected_boot:
            return False, f"recorded boot_id missing to verify birth identity for pid {pid}"
        return True, None

    # Legacy entries: no strong birth recorded. Validate cmdline and timestamp strictly.
    argv = _proc_cmdline(pid)
    if argv is None:
        ps_info = _ps_pid_identity(pid)
        if ps_info and ps_info.get("cmd"):
            import shlex
            try:
                argv = shlex.split(ps_info["cmd"])
            except Exception:
                argv = ps_info["cmd"].split()

    if argv is None:
        return False, f"cannot determine cmdline for pid {pid} (identity unverifiable)"

    if not argv:
        return False, f"pid {pid} has empty cmdline (zombie or kernel task)"

    method = entry.get("method")
    port = entry.get("port")
    if method and port:
        if not _matches_expected_method_cmd(argv, method, port):
            return False, f"pid {pid} cmdline does not match expected method {method} on port {port}"
    else:
        exe = Path(argv[0]).name
        if exe not in _TUNNEL_BINARIES:
            return False, f"pid {pid} executable '{exe}' is not a known tunnel binary"

    # Legacy timestamp check: must be verifiable and sane
    started_at_str = entry.get("started_at")
    if not started_at_str:
        return False, f"legacy entry has no verifiable timestamp for pid {pid}"

    try:
        started_dt = datetime.fromisoformat(started_at_str)
        if started_dt.tzinfo is None:
            started_dt = started_dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return False, f"invalid started_at timestamp in entry for pid {pid}"

    proc_dt = _get_process_lstart_dt(pid)
    if proc_dt is None:
        return False, f"cannot determine start time for legacy pid {pid}"

    # Strict: process must not be newer than tunnel creation record
    proc_utc = proc_dt.astimezone(timezone.utc)
    started_utc = started_dt.astimezone(timezone.utc)
    if proc_utc > started_utc:
        return False, f"pid {pid} started after tunnel creation ({proc_utc} > {started_utc})"

    return True, None


def _enumerate_group_members(pgid: int) -> tuple[list[tuple[int, str]], bool]:
    """
    Enumerates members of process group pgid.
    Returns (members, success_bool) where members is list of (pid, state_char).
    Distinguishes empty enumeration ([], True) from failed enumeration ([], False).
    """
    if not _is_valid_pid(pgid):
        return [], True

    members: list[tuple[int, str]] = []

    # 1. Try Linux /proc
    if PROC_ROOT.exists():
        try:
            entries = list(PROC_ROOT.iterdir())
            failed_reads = False
            for p in entries:
                if p.name.isdigit():
                    pid = int(p.name)
                    stat_file = p / "stat"
                    try:
                        content = stat_file.read_text()
                        idx = content.rfind(")")
                        if idx != -1:
                            rest = content[idx + 1:].strip().split()
                            if len(rest) >= 3:
                                state = rest[0]
                                pgrp = int(rest[2])
                                if pgrp == pgid:
                                    members.append((pid, state))
                    except (ProcessLookupError, FileNotFoundError):
                        continue
                    except PermissionError:
                        try:
                            if os.getpgid(pid) == pgid:
                                members.append((pid, "UNKNOWN"))
                        except ProcessLookupError:
                            continue
                        except OSError:
                            failed_reads = True
                    except OSError:
                        failed_reads = True
            if failed_reads:
                # Fail closed rather than falling through to `ps`, which reads
                # the same /proc and silently omits unreadable entries.
                return [], False
            return members, True
        except OSError:
            return [], False

    # 2. Try ps -ax -o pid=,pgid=,state= (macOS / BSD without /proc)
    try:
        res = subprocess.run(["ps", "-ax", "-o", "pid=,pgid=,state="],
                             capture_output=True, text=True, timeout=2,
                             env=_ps_env())
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                    m_pid = int(parts[0])
                    m_pgid = int(parts[1])
                    state = parts[2] if len(parts) >= 3 else "UNKNOWN"
                    if m_pgid == pgid:
                        members.append((m_pid, state))
            return members, True
    except Exception:
        pass

    return [], False


def _get_process_group_members(pgid: int) -> list[int]:
    """Finds all live/non-zombie process IDs belonging to process group pgid."""
    if not _is_valid_pid(pgid):
        return []
    members, ok = _enumerate_group_members(pgid)
    if not ok:
        return []
    return [pid for pid, state in members if "Z" not in state and "X" not in state]


def _is_group_alive(pgid: int) -> bool:
    """
    Returns True if any non-zombie process in process group pgid is alive.
    Treats all-Z group as gone. Distinguishes failed enumeration to fail closed.
    """
    if not _is_valid_pid(pgid):
        return False

    group_exists = False
    try:
        os.kill(-pgid, 0)
        group_exists = True
    except ProcessLookupError:
        return False
    except PermissionError:
        group_exists = True
    except OSError:
        group_exists = True  # Unknown probe failures must not imply shutdown.

    members, ok = _enumerate_group_members(pgid)
    if not ok:
        # Failed enumeration: fail closed if group_exists
        return group_exists

    if not members:
        # Hidden PIDs (e.g. hidepid proc mounts) can produce an empty scan
        # despite a successful kernel probe. Recheck on the next sweep.
        return group_exists

    # Group has members: check if any is not a zombie
    has_live = False
    for pid, state in members:
        if state == "UNKNOWN":
            has_live = True
            break
        if "Z" not in state and "X" not in state:
            has_live = True
            break

    return has_live


def _snapshot_group_members(pgid: int) -> list[dict]:
    """Snapshots identities of current non-zombie members of process group."""
    if pgid <= 0:
        return []
    members, ok = _enumerate_group_members(pgid)
    if not ok:
        return []
    snapshots = []
    for pid, state in members:
        if "Z" in state or "X" in state:
            continue
        ident = get_process_identity(pid)
        if ident and ident.get("pgid") == pgid and _member_matches_snapshot(ident, ident):
            snapshots.append(ident)
    return snapshots


def _track_child(proc: subprocess.Popen) -> None:
    with _CHILDREN_LOCK:
        _TRACKED_CHILDREN.add(proc)


def reap_tracked_children() -> None:
    """
    Safely reaps known Popen child instances without waitpid(-1) racing unrelated subprocesses.
    Thread-safe across concurrent request and supervisor threads.
    """
    with _CHILDREN_LOCK:
        snapshot = list(_TRACKED_CHILDREN)
    finished = []
    for proc in snapshot:
        try:
            ret = proc.poll()
            if ret is not None:
                finished.append(proc)
        except Exception:
            pass
    if finished:
        with _CHILDREN_LOCK:
            for proc in finished:
                _TRACKED_CHILDREN.discard(proc)


def reap_zombie_children() -> None:
    """Legacy alias / periodic cleanup for child processes."""
    reap_tracked_children()


def _member_matches_snapshot(member_ident: dict, snapshot: dict) -> bool:
    """Validates live member identity against recorded snapshot anchor."""
    pid, pgid = snapshot.get("pid"), snapshot.get("pgid")
    if type(pid) is not int or pid <= 0 or member_ident.get("pid") != pid:
        return False
    if type(pgid) is not int or pgid <= 0 or member_ident.get("pgid") != pgid:
        return False
    if not snapshot.get("boot_id") or member_ident.get("boot_id") != snapshot["boot_id"]:
        return False
    birth_fields = [key for key in ("starttime", "creation_token", "lstart")
                    if snapshot.get(key) is not None]
    return bool(birth_fields) and all(
        member_ident.get(key) is not None and member_ident[key] == snapshot[key]
        for key in birth_fields
    )


def _has_verified_anchor(entry: dict) -> tuple[bool, str | None]:
    """
    Checks whether a verified ownership anchor exists to permit signalling.
    Returns (has_anchor, error_msg).
    """
    pid = entry.get("pid")
    pgid = entry.get("pgid")

    # If leader process is alive and verified, that's an active anchor
    if pid and pid > 0 and is_pid_alive(pid):
        v, err = _verify_process_identity(pid, entry)
        if v:
            return True, None

    # Leader is absent or recycled. Check persisted member identity snapshots.
    persisted_members = entry.get("process_members") or []
    if not persisted_members:
        # Check if leader identity itself can serve as a snapshot for member matching
        leader_snap = {}
        for k in ("pid", "pgid", "starttime", "lstart", "boot_id", "creation_token"):
            if k in entry and entry[k] is not None:
                leader_snap[k] = entry[k]
        if leader_snap.get("pid"):
            persisted_members = [leader_snap]

    current_agent_pgid = os.getpgrp()
    if pgid and pgid > 0 and pgid != current_agent_pgid:
        members, ok = _enumerate_group_members(pgid)
        if not ok:
            return False, "group introspection unavailable"
        if not members:
            return False, "group is empty"

        if not persisted_members:
            return False, f"no verified member snapshots recorded for group {pgid} (manual verification required)"

        for m_pid, state in members:
            if "Z" in state or "X" in state:
                continue
            m_ident = get_process_identity(m_pid)
            if not m_ident or m_ident.get("pgid") != pgid:
                continue
            for snap in persisted_members:
                if _member_matches_snapshot(m_ident, snap):
                    return True, None

        return False, f"no known member anchor found in group {pgid} (manual verification required)"

    return False, "no verified ownership anchor found"


def _kill_entry(entry: dict) -> bool:
    """
    Terminates the tunnel process and its process group safely.
    Escalates from SIGTERM to SIGKILL if processes remain.
    Returns True ONLY when owned live processes are confirmed gone or demonstrable not ours.
    Returns False and sets entry['cleanup_error'] on failure or incomplete cleanup.
    """
    pid = entry.get("pid")
    pgid = entry.get("pgid")

    def completed() -> bool:
        entry.pop("cleanup_error", None)
        entry["cleanup_complete"] = True
        return True

    # Confirmed shutdown is final; saved numeric PIDs may since have been reused.
    if entry.get("cleanup_complete"):
        return completed()
    if pid is None:
        return completed()
    if type(pid) is not int or pid <= 0:
        entry["cleanup_error"] = "invalid tunnel PID; manual verification required"
        return False
    if pgid is not None and (type(pgid) is not int or pgid <= 0):
        entry["cleanup_error"] = "invalid tunnel process group; manual verification required"
        return False

    current_agent_pid = os.getpid()
    current_agent_pgid = os.getpgrp()
    if pid == current_agent_pid or pgid == current_agent_pgid:
        entry["cleanup_error"] = f"refused to signal self/agent PID {pid} or PGID {pgid}"
        return False

    leader_alive = is_pid_alive(pid)
    use_group = pgid is not None and pgid > 0 and pgid != current_agent_pgid
    group_alive = _is_group_alive(pgid) if use_group else False

    # Process & group already gone?
    if not leader_alive and not group_alive:
        reap_tracked_children()
        return completed()

    # Validate the leader, or a surviving member if the leader has exited/recycled.
    verified = False
    if leader_alive:
        verified, verify_err = _verify_process_identity(pid, entry)
        if not verified:
            # If demonstrably unrelated binary, gone, or rebooted, consider detached/gone when group is also dead
            if not group_alive:
                if (
                    verify_err == "process gone"
                    or (verify_err and "cmdline does not match" in verify_err)
                    or (verify_err and "is not a known tunnel binary" in verify_err)
                    or (verify_err and "system boot_id changed" in verify_err)
                ):
                    return completed()
            has_anchor = use_group and _has_verified_anchor(entry)[0]
            if not has_anchor:
                entry["cleanup_error"] = f"refused to signal recycled or unverifiable pid {pid}: {verify_err}"
                return False
        elif pgid is None:
            # Older entries predate persisted group IDs, but were also launched
            # with start_new_session=True. Adopt only a verified session leader.
            actual_pgid = _get_process_pgid(pid)
            if actual_pgid == pid and actual_pgid != current_agent_pgid:
                pgid = entry["pgid"] = actual_pgid
                use_group = True
        # Leader is verified: snapshot current non-zombie group members before signalling
        if verified and use_group:
            snaps = _snapshot_group_members(pgid)
            if snaps and _has_verified_anchor(entry)[0]:
                existing_snaps = entry.get("process_members") or []
                by_pid = {s["pid"]: s for s in existing_snaps}
                for s in snaps:
                    by_pid[s["pid"]] = s
                entry["process_members"] = list(by_pid.values())
    else:
        # Leader is gone: must have a verified member anchor in group to signal
        if not use_group:
            reap_tracked_children()
            return completed()

        has_anchor, anchor_err = _has_verified_anchor(entry)
        if not has_anchor:
            entry["cleanup_error"] = f"refused to signal unverified group {pgid}: {anchor_err}"
            return False

    def _still_alive() -> bool:
        # A recycled leader PID outside the owned group is not our process.
        return _is_group_alive(pgid) if use_group else is_pid_alive(pid)

    def _send_signal(sig: int) -> None:
        if use_group:
            anchored, error = _has_verified_anchor(entry)
            if not anchored:
                if error == "group is empty" and not _is_group_alive(pgid):
                    raise ProcessLookupError(f"group {pgid} already exited")
                raise OSError(f"ownership verification failed for group {pgid}: {error}")
            os.kill(-pgid, sig)
        else:
            owned, error = _verify_process_identity(pid, entry)
            if not owned:
                if error == "process gone" and not is_pid_alive(pid):
                    raise ProcessLookupError(f"pid {pid} already exited")
                raise OSError(f"ownership verification failed for pid {pid}: {error}")
            os.kill(pid, sig)

    # 1. Send SIGTERM
    try:
        _send_signal(15)
    except ProcessLookupError:
        pass
    except PermissionError as e:
        entry["cleanup_error"] = f"permission denied sending SIGTERM: {e}"
        return False
    except OSError as e:
        entry["cleanup_error"] = f"error signalling target: {e}"
        return False

    reap_tracked_children()

    # Bounded wait for SIGTERM using monotonic clock
    deadline = time.monotonic() + WAIT_TERM_TIMEOUT
    while time.monotonic() < deadline:
        if not _still_alive():
            break
        reap_tracked_children()
        # While anchor survives, capture any new non-zombie children so late forks are recognized
        if use_group and _has_verified_anchor(entry)[0]:
            snaps = _snapshot_group_members(pgid)
            if snaps and _has_verified_anchor(entry)[0]:
                existing_snaps = entry.get("process_members") or []
                by_pid = {s["pid"]: s for s in existing_snaps}
                for s in snaps:
                    by_pid[s["pid"]] = s
                entry["process_members"] = list(by_pid.values())
        time.sleep(POLL_INTERVAL)

    # 2. Escalate to SIGKILL if still alive
    if _still_alive():
        # Re-validate anchor before escalation
        if use_group:
            has_anchor, anchor_err = _has_verified_anchor(entry)
            if not has_anchor:
                entry["cleanup_error"] = f"refused escalation to SIGKILL on unverified group {pgid}: {anchor_err}"
                return False
        elif is_pid_alive(pid):
            v, err = _verify_process_identity(pid, entry)
            if not v and err != "process gone":
                entry["cleanup_error"] = f"refused escalation to SIGKILL on pid {pid}: {err}"
                return False

        try:
            _send_signal(9)
        except ProcessLookupError:
            pass
        except PermissionError as e:
            entry["cleanup_error"] = f"permission denied sending SIGKILL: {e}"
            return False
        except OSError as e:
            entry["cleanup_error"] = f"error sending SIGKILL: {e}"
            return False

        reap_tracked_children()

        deadline = time.monotonic() + WAIT_KILL_TIMEOUT
        while time.monotonic() < deadline:
            if not _still_alive():
                break
            reap_tracked_children()
            time.sleep(POLL_INTERVAL)

    if _still_alive():
        entry["cleanup_error"] = f"pid {pid} or process group {pgid} survived SIGKILL"
        return False

    reap_tracked_children()
    return completed()


_TRACKED_CHILDREN: set[subprocess.Popen] = set()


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


def _spawn_tunnel_process(cmd: list[str], log_path: Path) -> tuple[subprocess.Popen, dict | None]:
    """Spawns a detached tunnel child process, tracks it, and captures identity."""
    _ensure_dirs()
    log_fh = open(log_path, "w")
    try:
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    finally:
        log_fh.close()
    _track_child(proc)
    try:
        ident = get_process_identity(proc.pid)
    except BaseException:
        _terminate_untracked_spawn(proc)
        raise
    return proc, ident


def _terminate_untracked_spawn(proc: subprocess.Popen) -> None:
    """Best-effort cleanup if an exception aborts tunnel creation before state save."""
    try:
        pgid = os.getpgid(proc.pid)
        if pgid != os.getpgrp():
            os.kill(-pgid, 15)
        else:
            proc.terminate()
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=1.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass
    reap_tracked_children()


def _attach_identity(res: dict, ident: dict | None) -> dict:
    if ident:
        for k in ("pgid", "starttime", "boot_id", "lstart", "creation_token"):
            if k in ident and ident[k] is not None:
                res[k] = ident[k]
        res["process_members"] = [ident]
    return res


def _add_cloudflared(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("cloudflared"):
        raise RuntimeError(
            "cloudflared is not installed. Install it, e.g.:\n"
            "  curl -L https://github.com/cloudflare/cloudflared/releases/latest/"
            "download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared && "
            "chmod +x /usr/local/bin/cloudflared"
        )
    log_path = LOG_DIR / f"{name}-cloudflared.log"
    proc, ident = _spawn_tunnel_process(
        ["cloudflared", "tunnel", "--url", f"http://localhost:{port}"],
        log_path,
    )
    try:
        url = _wait_for_pattern(log_path, _URL_PATTERNS["cloudflared"], wait)
    except BaseException:
        _terminate_untracked_spawn(proc)
        raise
    return _attach_identity({
        "url": url,
        "pid": proc.pid,
        "log_file": str(log_path),
        "note": "public URL via Cloudflare's edge - no public IP needed on this host",
    }, ident)


def _add_ngrok(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("ngrok"):
        raise RuntimeError("ngrok is not installed. See https://ngrok.com/download")
    log_path = LOG_DIR / f"{name}-ngrok.log"
    proc, ident = _spawn_tunnel_process(
        ["ngrok", "http", str(port), "--log=stdout"],
        log_path,
    )
    try:
        url = _poll_ngrok_api(port, wait)
    except BaseException:
        _terminate_untracked_spawn(proc)
        raise
    return _attach_identity({
        "url": url,
        "pid": proc.pid,
        "log_file": str(log_path),
        "note": "public URL via ngrok's edge - no public IP needed on this host",
    }, ident)


def _add_localhostrun(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("ssh"):
        raise RuntimeError(
            "localhost.run needs the OpenSSH client ('ssh') but it was not "
            "found. It is normally preinstalled on Linux - e.g. "
            "'apt-get install openssh-client'."
        )
    log_path = LOG_DIR / f"{name}-localhost-run.log"
    proc, ident = _spawn_tunnel_process(
        ["ssh", "-T", "-o", "StrictHostKeyChecking=accept-new",
         "-o", "ServerAliveInterval=30",
         "-R", f"80:localhost:{port}", "nokey@localhost.run"],
        log_path,
    )
    try:
        url = _wait_for_pattern(log_path, _URL_PATTERNS["localhost.run"], wait)
    except BaseException:
        _terminate_untracked_spawn(proc)
        raise
    return _attach_identity({
        "url": url,
        "pid": proc.pid,
        "log_file": str(log_path),
        "note": "public URL via localhost.run over SSH - no account needed; "
                "free hostnames are ephemeral and may rotate every few hours",
    }, ident)


def _add_runlocal(name: str, port: int, wait: int = 15) -> dict:
    if not shutil.which("runlocal"):
        raise RuntimeError(
            "runlocal is not installed. Install it with: "
            "npm install -g runlocal "
            "('npx runlocal <port>' also works, but a global install is "
            "preferred so the process we track is the real one, not an npx wrapper)"
        )
    log_path = LOG_DIR / f"{name}-runlocal.log"
    proc, ident = _spawn_tunnel_process(
        ["runlocal", str(port)],
        log_path,
    )
    try:
        url = _wait_for_pattern(log_path, _URL_PATTERNS["runlocal.eu"], wait)
    except BaseException:
        _terminate_untracked_spawn(proc)
        raise
    return _attach_identity({
        "url": url,
        "pid": proc.pid,
        "log_file": str(log_path),
        "note": "public URL via RunLocal - no account needed; "
                "the free tier has a session TTL",
    }, ident)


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
    return None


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
_UNSET = object()


def add_tunnel(name: str, port: int, method: str = DEFAULT_METHOD,
                duration_seconds=_UNSET) -> dict:
    if duration_seconds is _UNSET:
        duration_seconds = DEFAULT_DURATION_SECONDS
    if method not in _ADDERS:
        raise ValueError(f"unknown method '{method}', choose from {list(_ADDERS)}")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name) or ".." in name or name == ".":
        raise ValueError(
            f"invalid tunnel name {name!r}: must be 1-64 characters of "
            "letters, digits, dot, underscore or dash "
            "(no spaces, slashes, dots-only, or other path characters)"
        )
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError(f"invalid port {port!r}: must be an integer between 1 and 65535")
    if duration_seconds is not None:
        if (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, (int, float))
            or not math.isfinite(duration_seconds)
            or duration_seconds <= 0
        ):
            raise ValueError(
                f"invalid duration_seconds {duration_seconds!r}: must be a positive number or None"
            )
    with state_lock():
        entries = load_state()
        if any(e.get("name") == name or e.get("id") == name for e in entries):
            raise ValueError(f"tunnel name {name!r} is already in use")

    result = _ADDERS[method](name, port)
    entry = {
        "id": _new_id(),
        "name": name,
        "port": port,
        "method": method,
        "url": result.get("url"),
        "pid": result.get("pid"),
        "log_file": result.get("log_file"),
        "note": result.get("note"),
        "started_at": _now_iso(),
        "duration_seconds": duration_seconds,
        "status": "running",
    }
    for opt_k in ("pgid", "starttime", "boot_id", "lstart", "creation_token", "process_members"):
        if opt_k in result and result[opt_k] is not None:
            entry[opt_k] = result[opt_k]

    with state_lock():
        entries = load_state()
        existing_ids = {e.get("id") for e in entries} | {e.get("name") for e in entries}
        while entry["id"] in existing_ids:
            entry["id"] = _new_id()
        if any(e.get("name") == name or e.get("id") == name for e in entries):
            _kill_entry(entry)
            raise ValueError(f"tunnel name {name!r} is already in use")
        entries.append(entry)
        save_state(entries)
    return entry


def _resolve_pending_url(entry: dict) -> dict:
    if entry.get("url") or entry.get("status") != "running":
        return entry
    if entry.get("method") in _URL_PATTERNS and entry.get("log_file"):
        url = _wait_for_pattern(Path(entry["log_file"]), _URL_PATTERNS[entry["method"]], 1)
        if url:
            entry["url"] = url
    elif entry.get("method") == "ngrok":
        url = _poll_ngrok_api(entry["port"], 1)
        if url:
            entry["url"] = url
    return entry


def reap_expired() -> None:
    """
    Reaps expired and stopping tunnels, cleans up dead process leaks,
    retries pending cleanups for stopped/expired/removed entries.
    Persists all failed retry updates and changes to member snapshots/errors.
    """
    reap_zombie_children()
    with state_lock():
        entries = load_state()
        before_snapshot = json.dumps(entries, sort_keys=True)
        remaining_entries = []

        for e in entries:
            status = e.get("status")
            target = e.get("cleanup_target")
            pid = e.get("pid")
            pgid = e.get("pgid")
            is_dns = e.get("method") in ("nip.io", "sslip.io")

            if target == "removed":
                cleaned = _kill_entry(e)
                if cleaned:
                    continue
                else:
                    remaining_entries.append(e)
                    continue

            if status == "stopping" or target in ("stopped", "expired"):
                cleaned = _kill_entry(e)
                if cleaned:
                    e["status"] = target or ("stopped" if status == "stopping" else status)
                    e.pop("cleanup_target", None)
                    e.pop("cleanup_error", None)
                remaining_entries.append(e)
                continue

            if status == "running":
                bad_timestamp = False
                started = None
                try:
                    started_str = e.get("started_at")
                    if not started_str:
                        bad_timestamp = True
                    else:
                        started = datetime.fromisoformat(started_str)
                        if started.tzinfo is None:
                            started = started.replace(tzinfo=timezone.utc)
                except (ValueError, TypeError):
                    bad_timestamp = True

                if bad_timestamp:
                    cleaned = _kill_entry(e)
                    if cleaned:
                        e["status"] = "stopped"
                        e.pop("cleanup_target", None)
                        e.pop("cleanup_error", None)
                    else:
                        e["status"] = "stopping"
                        e["cleanup_target"] = "stopped"
                    remaining_entries.append(e)
                    continue

                if not is_dns and not is_pid_alive(pid):
                    if pid is not None and not _is_valid_pid(pid):
                        cleaned = _kill_entry(e)
                        if not cleaned:
                            e["status"] = "stopping"
                            e["cleanup_target"] = "stopped"
                        else:
                            e["status"] = "stopped"
                            e.pop("cleanup_target", None)
                            e.pop("cleanup_error", None)
                        remaining_entries.append(e)
                        continue
                    group_alive = _is_group_alive(pgid) if _is_valid_pid(pgid) else False
                    if not group_alive:
                        e["status"] = "stopped"
                        e["cleanup_complete"] = True
                        e.pop("cleanup_target", None)
                        e.pop("cleanup_error", None)
                        remaining_entries.append(e)
                        continue
                    else:
                        cleaned = _kill_entry(e)
                        if cleaned:
                            e["status"] = "stopped"
                            e.pop("cleanup_target", None)
                            e.pop("cleanup_error", None)
                        else:
                            e["status"] = "stopping"
                            e["cleanup_target"] = "stopped"
                        remaining_entries.append(e)
                        continue

                if e.get("duration_seconds") and started:
                    if datetime.now(timezone.utc) >= started + timedelta(seconds=e["duration_seconds"]):
                        cleaned = _kill_entry(e)
                        if cleaned:
                            e["status"] = "expired"
                            e.pop("cleanup_target", None)
                            e.pop("cleanup_error", None)
                        else:
                            e["status"] = "stopping"
                            e["cleanup_target"] = "expired"
                        remaining_entries.append(e)
                        continue

            elif status in ("stopped", "expired"):
                if not e.get("cleanup_complete"):
                    if is_dns or pid is None:
                        e["cleanup_complete"] = True
                        e.pop("cleanup_error", None)
                        e.pop("cleanup_target", None)
                    elif is_pid_alive(pid) or (_is_valid_pid(pgid) and _is_group_alive(pgid)):
                        cleaned = _kill_entry(e)
                        if not cleaned:
                            e["status"] = "stopping"
                            e["cleanup_target"] = status
                        else:
                            e.pop("cleanup_target", None)
                            e.pop("cleanup_error", None)
                    elif _is_valid_pid(pid):
                        # Leader and group are both confirmed dead -> seal record
                        # so future OS PID reuse cannot resurrect it into stopping.
                        e["cleanup_complete"] = True
                        e.pop("cleanup_error", None)
                        e.pop("cleanup_target", None)

            remaining_entries.append(e)

        after_snapshot = json.dumps(remaining_entries, sort_keys=True)
        if after_snapshot != before_snapshot:
            save_state(remaining_entries)


def list_tunnels() -> list[dict]:
    reap_expired()
    with state_lock():
        entries = load_state()

    # Resolve pending URLs outside state_lock() so log/ngrok polling does not
    # block concurrent API/CLI calls or rewrite tunnels.json unnecessarily.
    newly_resolved: dict[str, str] = {}
    resolved = []
    for e in entries:
        copy_e = dict(e)
        old_url = copy_e.get("url")
        _resolve_pending_url(copy_e)
        if not old_url and copy_e.get("url") and copy_e.get("id"):
            newly_resolved[copy_e["id"]] = copy_e["url"]
        resolved.append(copy_e)

    if newly_resolved:
        with state_lock():
            latest = load_state()
            updated = False
            for e in latest:
                eid = e.get("id")
                if eid in newly_resolved and not e.get("url") and e.get("status") == "running":
                    e["url"] = newly_resolved[eid]
                    updated = True
            if updated:
                save_state(latest)
            resolved = latest

    out = []
    for e in resolved:
        e = dict(e)
        status = e.get("status")
        pid = e.get("pid")
        pgid = e.get("pgid")
        is_dns = e.get("method") in ("nip.io", "sslip.io")

        # Alive computed independently of timestamp validity
        if is_dns:
            e["alive"] = (status == "running")
        else:
            if status in ("running", "stopping"):
                e["alive"] = is_pid_alive(pid) or (_is_valid_pid(pgid) and _is_group_alive(pgid))
            else:
                e["alive"] = False

        try:
            started_str = e.get("started_at")
            if not started_str:
                raise ValueError("empty started_at")
            started = datetime.fromisoformat(started_str)
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            elapsed = datetime.now(timezone.utc) - started
            e["elapsed_seconds"] = int(elapsed.total_seconds())
            if e.get("duration_seconds"):
                remaining = e["duration_seconds"] - e["elapsed_seconds"]
                e["remaining_seconds"] = max(0, remaining)
            else:
                e["remaining_seconds"] = None
        except (ValueError, TypeError):
            e["elapsed_seconds"] = 0
            if e.get("duration_seconds"):
                e["remaining_seconds"] = 0
            else:
                e["remaining_seconds"] = None

        out.append(e)
    return out


def stop_tunnel(id_or_name: str, force: bool = False) -> bool:
    """
    Attempts to stop a tunnel by ID or name for all statuses.
    Returns True only when the entry was found AND confirmed cleaned up / stopped.
    When `force=True`, still attempts safe verified termination first; if ownership
    cannot be verified (e.g. recycled PID / legacy record / permission error),
    safely detaches and seals the record WITHOUT signalling unverified PIDs.
    """
    with state_lock():
        entries = load_state()
        match = None
        for e in entries:
            if e.get("id") == id_or_name or e.get("name") == id_or_name:
                match = e
                break

        if not match:
            return False

        cleaned = _kill_entry(match)
        if cleaned:
            match["status"] = "stopped"
            match["cleanup_complete"] = True
            match.pop("cleanup_target", None)
            match.pop("cleanup_error", None)
            save_state(entries)
            return True
        if force:
            match["status"] = "stopped"
            match["cleanup_complete"] = True
            match["detached_force"] = True
            match.pop("cleanup_target", None)
            match.pop("cleanup_error", None)
            save_state(entries)
            return True
        match["status"] = "stopping"
        match["cleanup_target"] = "stopped"
        save_state(entries)
        return False


def remove_tunnel(id_or_name: str, force: bool = False) -> bool:
    """
    Attempts to stop (if needed) and remove a tunnel record by ID or name for all statuses.
    Returns True only when the entry was found and cleanly removed from state.
    When `force=True`, still attempts safe verified termination first; if cleanup
    fails, forgets the record WITHOUT signalling unverified processes.
    """
    with state_lock():
        entries = load_state()
        match = None
        for e in entries:
            if e.get("id") == id_or_name or e.get("name") == id_or_name:
                match = e
                break

        if not match:
            return False

        cleaned = _kill_entry(match)
        if cleaned or force:
            new_entries = [e for e in entries if e is not match]
            save_state(new_entries)
            return True
        match["status"] = "stopping"
        match["cleanup_target"] = "removed"
        save_state(entries)
        return False


def purge_stopped(force: bool = False) -> dict:
    """
    Safely cleans up and removes all non-running (stopped/expired, and when
    force=True also stuck stopping) tunnel records.
    Returns {"removed": [ids], "failed": [{"id": ..., "error": ...}]}.
    """
    removed: list[str] = []
    failed: list[dict] = []
    with state_lock():
        entries = load_state()
        kept = []
        for e in entries:
            status = e.get("status")
            if status == "running" or (status == "stopping" and not force):
                kept.append(e)
                continue
            cleaned = _kill_entry(e)
            if cleaned or force:
                removed.append(e.get("id") or e.get("name") or "")
            else:
                e["status"] = "stopping"
                e["cleanup_target"] = "removed"
                failed.append({
                    "id": e.get("id"),
                    "name": e.get("name"),
                    "error": e.get("cleanup_error") or "cleanup failure",
                })
                kept.append(e)
        if len(kept) != len(entries) or failed:
            save_state(kept)
    return {"removed": removed, "failed": failed}
