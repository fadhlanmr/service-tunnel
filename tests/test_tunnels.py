"""
One plain test per bug fixed in src/service_tunnel/tunnels.py.

tunnels.py computes STATE_DIR/STATE_FILE/LOG_DIR at import time, so each test
re-points those module attributes at tmp_path directly (plus the matching
directory) instead of reloading.
"""
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import service_tunnel.tunnels as tunnels


def _state_dirs(tunnels, tmp_path):
    tunnels.STATE_DIR = tmp_path
    tunnels.STATE_FILE = tmp_path / "tunnels.json"
    tunnels.LOG_DIR = tmp_path / "logs"
    tunnels.STATE_DIR.mkdir(parents=True, exist_ok=True)
    tunnels.LOG_DIR.mkdir(parents=True, exist_ok=True)


def _entry(pid=12345, name="app", method="cloudflared", duration=10,
           started_at="2020-01-01T00:00:00+00:00"):
    return {
        "id": "abc123",
        "name": name,
        "port": 8080,
        "method": method,
        "url": "https://x.trycloudflare.com",
        "pid": pid,
        "log_file": None,
        "note": "n",
        "started_at": started_at,
        "duration_seconds": duration,
        "status": "running",
    }


def test_recycled_pid_not_signalled(tmp_path, monkeypatch):
    """A live PID whose /proc cmdline is some other binary must not be killed."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry()])
    real_read_bytes = Path.read_bytes

    def fake_read_bytes(self):
        if str(self) == "/proc/12345/cmdline":
            return b"/usr/bin/some-other-tool\0--flag\0"
        return real_read_bytes(self)

    def fake_kill(pid, sig):
        if sig != 0:  # signal 0 is the liveness probe - allow it
            raise AssertionError(f"signalled recycled pid {pid} with {sig}")

    monkeypatch.setattr(Path, "read_bytes", fake_read_bytes)
    monkeypatch.setattr(tunnels.os, "kill", fake_kill)
    tunnels.stop_tunnel("app")
    saved = json.loads(tunnels.STATE_FILE.read_text())
    assert saved[0]["status"] == "stopped"


def test_recycled_pid_falls_back_when_proc_unreadable(tmp_path, monkeypatch):
    """When process identity cannot be verified (e.g. proc unreadable), fail closed."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry()])
    # Make sure liveness probe sees PID as alive
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: None)
    monkeypatch.setattr(tunnels, "_ps_pid_identity", lambda pid: None)
    signalled = []
    monkeypatch.setattr(tunnels.os, "kill",
                        lambda pid, sig: signalled.append((pid, sig)))
    # Failing closed on unverified identity should not signal and return False
    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert (12345, 15) not in signalled
    assert (12345, 9) not in signalled
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "identity unverifiable" in saved.get("cleanup_error", "") or "refused to signal" in saved.get("cleanup_error", "")


def test_remove_tunnel_stops_and_forgets(tmp_path, monkeypatch):
    """remove_tunnel() must signal a running tunnel, not just drop the entry."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry()])
    signalled = []

    def fake_kill_entry(e):
        signalled.append(e["pid"])
        return True

    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill_entry)
    assert tunnels.remove_tunnel("app") is True
    assert signalled == [12345]
    assert tunnels.load_state() == []



def test_corrupt_state_is_preserved_and_save_is_atomic(tmp_path, monkeypatch):
    """Corrupt tunnels.json is quarantined, never clobbered; save is replace-only."""
    _state_dirs(tunnels, tmp_path)
    tunnels.STATE_FILE.write_text("{not json")
    assert tunnels.load_state() == []
    assert tunnels.STATE_FILE.exists() is False
    assert (tmp_path / "tunnels.json.corrupt").read_text() == "{not json"

    tunnels.save_state([_entry()])
    assert json.loads(tunnels.STATE_FILE.read_text()) == [_entry()]

    # A crash mid-write must not truncate STATE_FILE in place: the final step
    # is an atomic os.replace(), so at the replace moment the destination is
    # already the complete new file and no temp file is left behind.
    original_replace = tunnels.os.replace

    def spy_replace(src, dst):
        original_replace(src, dst)
        assert json.loads(Path(dst).read_text()) == [_entry()]
        assert not list(Path(dst).parent.glob("*.tmp*"))

    monkeypatch.setattr(tunnels.os, "replace", spy_replace)
    tunnels.save_state([_entry()])
    assert json.loads(tunnels.STATE_FILE.read_text()) == [_entry()]


def test_add_tunnel_rejects_bad_names(tmp_path, monkeypatch):
    """Path traversal / collision via name is blocked at the one chokepoint."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry(name="app")])
    fake_adder = lambda name, port: {"url": "u", "pid": None,
                                     "log_file": None, "note": "n"}
    monkeypatch.setitem(tunnels._ADDERS, "nip.io", fake_adder)
    for bad in ["../evil", "a/b", "", "   ", "x" * 65, "..", "a..b", "has\nnewline",
                "n\\ul", "app"]:
        try:
            tunnels.add_tunnel(bad, 8080, method="nip.io", duration_seconds=None)
        except ValueError:
            pass
        else:
            raise AssertionError(f"name {bad!r} was accepted")
    assert [e["name"] for e in tunnels.load_state()] == ["app"]
    tunnels.add_tunnel("ok-name", 8080, method="nip.io", duration_seconds=None)
    assert [e["name"] for e in tunnels.load_state()] == ["app", "ok-name"]


def test_poll_ngrok_api_exact_port_match(monkeypatch):
    """Port 80 must not match a localhost:8080 tunnel (substring bug)."""
    payload = json.dumps({"tunnels": [
        {"proto": "https", "config": {"addr": "localhost:8080"}, "public_url": "https://8080.ngrok.io"},
        {"proto": "https", "config": {"addr": "localhost:80"}, "public_url": "https://80.ngrok.io"},
    ]}).encode()

    class _Resp:
        def read(self):
            return payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(url, timeout=None):
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    assert tunnels._poll_ngrok_api(80, 2) == "https://80.ngrok.io"
    assert tunnels._poll_ngrok_api(99, 2) is None


def test_bad_timestamp_marks_stopped_and_survives_list(tmp_path, monkeypatch):
    """One bad started_at must not crash reap_expired()/list_tunnels()."""
    _state_dirs(tunnels, tmp_path)
    bad = _entry(pid=None, method="nip.io")
    bad["started_at"] = "not-a-date"
    bad["id"] = "bad1"
    tunnels.save_state([bad, _entry()])
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    tunnels.reap_expired()
    saved = {x["id"]: x["status"] for x in tunnels.load_state()}
    assert saved["bad1"] == "stopped"
    assert saved["abc123"] == "stopped"
    out = tunnels.list_tunnels()
    assert [o["id"] for o in out] == ["bad1", "abc123"]
    by_id = {o["id"]: o for o in out}
    assert by_id["bad1"]["elapsed_seconds"] == 0
    assert by_id["bad1"]["alive"] is False


def test_localhostrun_url_regex():
    """localhost.run regex matches the three free domains, rejects http/foreign."""
    rx = re.compile(tunnels._URL_PATTERNS["localhost.run"])
    assert rx.search("Your free host: https://abcd1234.localhost.run").group(0) \
        == "https://abcd1234.localhost.run"
    assert rx.search("https://xxxx.lhr.life").group(0) == "https://xxxx.lhr.life"
    assert rx.search("https://xxxx.lhr.rocks").group(0) == "https://xxxx.lhr.rocks"
    assert rx.search("https://evil.example.com") is None
    assert rx.search("http://abcd1234.localhost.run") is None


def test_runlocal_url_regex():
    """runlocal.eu regex matches the CLI's Forwarding line, rejects http/foreign."""
    rx = re.compile(tunnels._URL_PATTERNS["runlocal.eu"])
    assert rx.search("Forwarding https://fuzzy-tiger.runlocal.eu → http://localhost:3000").group(0) \
        == "https://fuzzy-tiger.runlocal.eu"
    assert rx.search("https://evil.example.com") is None
    assert rx.search("http://fuzzy-tiger.runlocal.eu") is None


def test_add_localhostrun_spawns_ssh_and_reads_url(tmp_path, monkeypatch):
    """ssh is spawned with -R forward; the real regex reads the URL from its log."""
    _state_dirs(tunnels, tmp_path)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/bin/ssh")
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pgid": 777})

    class _Proc:
        pid = 777

    argv_seen = []

    def fake_popen(argv, **kw):
        argv_seen.append(argv)
        kw["stdout"].write("Your free host: https://abcd1234.localhost.run\n")
        kw["stdout"].flush()
        return _Proc()

    monkeypatch.setattr(tunnels.subprocess, "Popen", fake_popen)
    r = tunnels._add_localhostrun("app", 3000)
    assert {"url", "pid", "log_file", "note"}.issubset(set(r))
    assert r["pid"] == 777
    assert r["url"] == "https://abcd1234.localhost.run"
    assert r["log_file"] == str(tmp_path / "logs" / "app-localhost-run.log")
    assert argv_seen == [["ssh", "-T", "-o", "StrictHostKeyChecking=accept-new",
                          "-o", "ServerAliveInterval=30",
                          "-R", "80:localhost:3000", "nokey@localhost.run"]]


def test_add_runlocal_spawns_cli_and_reads_url(tmp_path, monkeypatch):
    """runlocal <port> is spawned; the real regex reads the URL from its log."""
    _state_dirs(tunnels, tmp_path)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/local/bin/runlocal")
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pgid": 888})

    class _Proc:
        pid = 888

    argv_seen = []

    def fake_popen(argv, **kw):
        argv_seen.append(argv)
        kw["stdout"].write("Forwarding https://fuzzy-tiger.runlocal.eu → http://localhost:3000\n")
        kw["stdout"].flush()
        return _Proc()

    monkeypatch.setattr(tunnels.subprocess, "Popen", fake_popen)
    r = tunnels._add_runlocal("app", 3000)
    assert {"url", "pid", "log_file", "note"}.issubset(set(r))
    assert r["pid"] == 888
    assert r["url"] == "https://fuzzy-tiger.runlocal.eu"
    assert r["log_file"] == str(tmp_path / "logs" / "app-runlocal.log")
    assert argv_seen == [["runlocal", "3000"]]


def test_new_methods_registered():
    """Both adders are in _ADDERS and their binaries pass the PID-reuse guard."""
    assert tunnels._ADDERS["localhost.run"] is tunnels._add_localhostrun
    assert tunnels._ADDERS["runlocal.eu"] is tunnels._add_runlocal
    assert "ssh" in tunnels._TUNNEL_BINARIES
    assert "runlocal" in tunnels._TUNNEL_BINARIES


# ---------------------------------------------------------------------------
# Core lifecycle & process safety regression tests
# ---------------------------------------------------------------------------

def test_node_runlocal_args_vs_generic_node_safety():
    """Runlocal command check accepts 'node /path/runlocal 3000' but rejects generic node commands."""
    # Valid global runlocal
    assert tunnels._matches_expected_method_cmd(["runlocal", "3000"], "runlocal.eu", 3000)
    # Valid node script runlocal
    assert tunnels._matches_expected_method_cmd(["node", "/usr/local/lib/node_modules/runlocal/bin/runlocal", "3000"], "runlocal.eu", 3000)
    assert tunnels._matches_expected_method_cmd(["nodejs", "/usr/bin/runlocal", "3000"], "runlocal.eu", 3000)

    # Rejection of other ports
    assert not tunnels._matches_expected_method_cmd(["runlocal", "8080"], "runlocal.eu", 3000)
    assert not tunnels._matches_expected_method_cmd(["node", "runlocal", "8080"], "runlocal.eu", 3000)

    # Rejection of generic node scripts / servers (e.g. server.js running on 3000)
    assert not tunnels._matches_expected_method_cmd(["node", "server.js", "3000"], "runlocal.eu", 3000)
    assert not tunnels._matches_expected_method_cmd(["node", "-e", "console.log(3000)"], "runlocal.eu", 3000)
    assert not tunnels._matches_expected_method_cmd(["node"], "runlocal.eu", 3000)


def test_empty_cmdline_zombie_rejected(tmp_path, monkeypatch):
    """Empty cmdline (zombie / unreadable / kernel process) must be rejected and not signalled."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=22222, method="cloudflared")
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: [])
    monkeypatch.setattr(tunnels, "_ps_pid_identity", lambda pid: None)

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: signalled.append((pid, sig)))

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert (22222, 15) not in signalled
    assert (22222, 9) not in signalled

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "empty cmdline" in saved.get("cleanup_error", "")


def test_pid_reuse_same_binary_different_starttime(tmp_path, monkeypatch):
    """If PID was recycled by the same binary but starttime differs, reject kill and record error."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=33333, method="cloudflared")
    entry["starttime"] = 1000
    entry["boot_id"] = "boot-1"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-1")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 2000)  # different starttime!
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: ["cloudflared", "tunnel", "--url", "http://localhost:8080"])

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: signalled.append((pid, sig)))

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert (33333, 15) not in signalled
    assert (33333, 9) not in signalled

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "starttime mismatch" in saved.get("cleanup_error", "")


def test_fail_closed_when_identity_unavailable(tmp_path, monkeypatch):
    """When /proc and ps identity unavailable, fail closed without killing blindly."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=44444, method="cloudflared")
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: None)
    monkeypatch.setattr(tunnels, "_ps_pid_identity", lambda pid: None)

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: signalled.append((pid, sig)))

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert (44444, 15) not in signalled
    assert (44444, 9) not in signalled

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "identity unverifiable" in saved.get("cleanup_error", "")


def test_term_kill_group_escalation(tmp_path, monkeypatch):
    """Escalates from SIGTERM to SIGKILL on group if process resists TERM."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=55555, method="cloudflared")
    entry["pgid"] = 55555
    entry["starttime"] = 5000
    entry["boot_id"] = "boot-test"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "WAIT_TERM_TIMEOUT", 0.05)
    monkeypatch.setattr(tunnels, "WAIT_KILL_TIMEOUT", 0.05)
    monkeypatch.setattr(tunnels, "POLL_INTERVAL", 0.01)

    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-test")
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 55555)
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 5000)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: ["cloudflared", "tunnel", "--url", "http://localhost:8080"])

    signalled = []
    alive_state = {"pid": True, "pgid": True}

    def fake_kill(target, sig):
        signalled.append((target, sig))
        if sig == 9:
            alive_state["pid"] = False
            alive_state["pgid"] = False

    monkeypatch.setattr(tunnels.os, "kill", fake_kill)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: alive_state["pid"])
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: alive_state["pgid"])

    ok = tunnels.stop_tunnel("app")
    assert ok is True
    # Group was signalled with SIGTERM (-55555, 15) then escalated to SIGKILL (-55555, 9)
    assert (-55555, 15) in signalled
    assert (-55555, 9) in signalled

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopped"
    assert "cleanup_error" not in saved


def test_leader_gone_unknown_group_refused(tmp_path, monkeypatch):
    """When leader PID is dead and group members do not match recorded snapshot, refuse to signal."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=66666, method="cloudflared", duration=None)
    entry["pgid"] = 66666
    entry["status"] = "running"
    # Recorded snapshot contains only child 66667
    entry["process_members"] = [{"pid": 66667, "pgid": 66666, "creation_token": "token-66667"}]
    tunnels.save_state([entry])

    # Leader PID is dead
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    # But group has an unknown process 99999
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: True)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(99999, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pid": 99999, "pgid": 66666, "creation_token": "token-99999"})

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda target, sig: signalled.append((target, sig)))

    tunnels.reap_expired()
    # Must NOT signal unknown group!
    assert signalled == []
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "manual verification required" in saved.get("cleanup_error", "") or "refused to signal" in saved.get("cleanup_error", "")


def test_leader_exits_child_survives_cleans_group(tmp_path, monkeypatch):
    """When leader PID is dead but recorded child member survives, ownership is anchored and group is cleaned."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=66666, method="cloudflared", duration=None)
    entry["pgid"] = 66666
    entry["status"] = "running"
    child_pid = 66667
    entry["process_members"] = [{"pid": child_pid, "pgid": 66666,
                                 "boot_id": "boot-test", "creation_token": "token-child"}]
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "WAIT_TERM_TIMEOUT", 0.05)
    monkeypatch.setattr(tunnels, "WAIT_KILL_TIMEOUT", 0.05)
    monkeypatch.setattr(tunnels, "POLL_INTERVAL", 0.01)

    # Leader PID is dead
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    # Group has surviving child
    group_alive = {"alive": True}

    def fake_is_group_alive(pgid):
        return group_alive["alive"]

    monkeypatch.setattr(tunnels, "_is_group_alive", fake_is_group_alive)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(child_pid, "S")], True) if group_alive["alive"] else ([], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {
        "pid": child_pid, "pgid": 66666, "boot_id": "boot-test",
        "creation_token": "token-child"} if pid == child_pid else None)

    signalled = []

    def fake_kill(target, sig):
        signalled.append((target, sig))
        if sig == 15 or sig == 9:
            group_alive["alive"] = False

    monkeypatch.setattr(tunnels.os, "kill", fake_kill)

    tunnels.reap_expired()
    # Group should have been signalled because child anchored ownership
    assert (-66666, 15) in signalled
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopped"


def test_permission_error_recorded_not_swallowed(tmp_path, monkeypatch):
    """PermissionError while signalling must not be swallowed; records cleanup_error and status stopping."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=77777, method="cloudflared")
    entry["pgid"] = 77777
    entry["starttime"] = 7000
    entry["boot_id"] = "boot-test"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-test")
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 77777)
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 7000)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: ["cloudflared", "tunnel", "--url", "http://localhost:8080"])

    def fake_kill(target, sig):
        if sig == 0:
            return
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(tunnels.os, "kill", fake_kill)

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "permission denied" in saved.get("cleanup_error", "")


def test_failed_removal_retention_and_retry(tmp_path, monkeypatch):
    """Failed removal retains entry with status stopping & target removed; subsequent reap retries and deletes."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=88888, method="cloudflared")
    tunnels.save_state([entry])

    # First attempt: _kill_entry fails
    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: False)
    ok = tunnels.remove_tunnel("app")
    assert ok is False
    saved = json.loads(tunnels.STATE_FILE.read_text())
    assert len(saved) == 1
    assert saved[0]["status"] == "stopping"
    assert saved[0]["cleanup_target"] == "removed"

    # Second attempt via reap_expired: _kill_entry succeeds
    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: True)
    tunnels.reap_expired()
    saved_after = json.loads(tunnels.STATE_FILE.read_text())
    assert len(saved_after) == 0


def test_failed_expiry_retry(tmp_path, monkeypatch):
    """Failed expiry sets target expired; subsequent reap retries termination."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=99999, method="cloudflared", duration=5, started_at="2000-01-01T00:00:00+00:00")
    tunnels.save_state([entry])

    # Keep PID alive
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)

    # Kill fails
    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: False)
    tunnels.reap_expired()
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert saved["cleanup_target"] == "expired"

    # Kill succeeds on next cycle
    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: True)
    tunnels.reap_expired()
    saved_after = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved_after["status"] == "expired"
    assert "cleanup_target" not in saved_after


def test_retired_state_leaks_reaped(tmp_path, monkeypatch):
    """Stopped entry that still has a running process is re-checked and cleaned up by reaper."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=11111, method="cloudflared")
    entry["status"] = "stopped"
    tunnels.save_state([entry])

    kill_called = []

    def fake_kill(e):
        kill_called.append(e["pid"])
        return True

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill)

    tunnels.reap_expired()
    assert 11111 in kill_called


def test_invalid_timestamp_safe_cleanup(tmp_path, monkeypatch):
    """Invalid timestamp triggers safe process termination, not just setting status stopped while PID lives."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=12121, method="cloudflared")
    entry["started_at"] = "invalid-date"
    tunnels.save_state([entry])

    killed = []
    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: (killed.append(e["pid"]), True)[1])
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)

    tunnels.reap_expired()
    assert 12121 in killed
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopped"


def test_list_tunnels_alive_reflects_stopping_and_liveness(tmp_path, monkeypatch):
    """list_tunnels reports alive=True when status is stopping but process is still running."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=13131, method="cloudflared")
    entry["status"] = "stopping"
    entry["cleanup_target"] = "stopped"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: False)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)

    res = tunnels.list_tunnels()
    assert res[0]["status"] == "stopping"
    assert res[0]["alive"] is True

    # When process is finally dead
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    res2 = tunnels.list_tunnels()
    assert res2[0]["alive"] is False


def test_concurrent_state_mutations(tmp_path):
    """Concurrent threads performing add/stop/list operations do not corrupt state or deadlock."""
    _state_dirs(tunnels, tmp_path)
    import threading

    def fake_nip(name, port):
        return {"url": f"http://127.0.0.1:{port}", "pid": None, "log_file": None, "note": "n"}

    old_nip = tunnels._ADDERS["nip.io"]
    tunnels._ADDERS["nip.io"] = fake_nip
    errors = []

    def worker(worker_id):
        for i in range(10):
            name = f"t-{worker_id}-{i}"
            try:
                tunnels.add_tunnel(name, 8000 + worker_id * 10 + i, method="nip.io", duration_seconds=None)
                tunnels.list_tunnels()
                tunnels.stop_tunnel(name)
                tunnels.remove_tunnel(name)
            except Exception as e:
                errors.append(e)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    tunnels._ADDERS["nip.io"] = old_nip
    assert not errors
    assert tunnels.load_state() == []


def test_safe_subprocess_integration(tmp_path):
    """Real subprocess spawned by test in separate session is tracked, identity recorded, and cleanly killed."""
    _state_dirs(tunnels, tmp_path)
    import sys

    # Spawn a real Python subprocess running sleep
    proc = tunnels.subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    tunnels._TRACKED_CHILDREN.add(proc)
    pid = proc.pid
    pgid = os.getpgid(pid)

    entry = {
        "id": "real001",
        "name": "real-test",
        "port": 9999,
        "method": None,  # no method filter, matches known binary
        "url": None,
        "pid": pid,
        "pgid": pgid,
        "log_file": None,
        "note": "test",
        "started_at": tunnels._now_iso(),
        "duration_seconds": None,
        "status": "running",
    }
    ident = tunnels.get_process_identity(pid)
    if ident:
        for k in ("starttime", "boot_id", "lstart"):
            if k in ident:
                entry[k] = ident[k]

    tunnels.save_state([entry])

    try:
        assert tunnels.is_pid_alive(pid) is True
        # Allow python executable for this test verification
        old_binaries = tunnels._TUNNEL_BINARIES
        tunnels._TUNNEL_BINARIES = (*old_binaries, Path(sys.executable).name, "python", "python3", "Python")
        try:
            ok = tunnels.stop_tunnel("real-test")
            assert ok is True
            # Reap to avoid zombie
            tunnels.reap_tracked_children()
            try:
                proc.wait(timeout=1)
            except Exception:
                pass
            assert tunnels.is_pid_alive(pid) is False
        finally:
            tunnels._TUNNEL_BINARIES = old_binaries
    finally:
        # Guarantee teardown
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=1)
        except Exception:
            pass



def test_resolve_pending_url_promotes_new_methods(tmp_path):
    """A url=None entry is promoted from its log once the URL appears there."""
    _state_dirs(tunnels, tmp_path)
    e_lh = _entry(pid=None, method="localhost.run")
    e_lh["url"] = None
    e_lh["log_file"] = str(tmp_path / "logs" / "app-localhost-run.log")
    e_rl = _entry(pid=None, method="runlocal.eu")
    e_rl["url"] = None
    e_rl["log_file"] = str(tmp_path / "logs" / "app-runlocal.log")
    assert tunnels._resolve_pending_url(e_lh)["url"] is None
    assert tunnels._resolve_pending_url(e_rl)["url"] is None
    Path(e_lh["log_file"]).write_text("Your free host: https://abcd1234.localhost.run\n")
    Path(e_rl["log_file"]).write_text("Forwarding https://fuzzy-tiger.runlocal.eu → http://localhost:3000\n")
    assert tunnels._resolve_pending_url(e_lh)["url"] == "https://abcd1234.localhost.run"
    assert tunnels._resolve_pending_url(e_rl)["url"] == "https://fuzzy-tiger.runlocal.eu"


def test_new_adders_raise_without_binary(tmp_path, monkeypatch):
    """Missing ssh/runlocal binary is a clear RuntimeError, not a hang."""
    _state_dirs(tunnels, tmp_path)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError):
        tunnels._add_localhostrun("app", 3000)
    with pytest.raises(RuntimeError):
        tunnels._add_runlocal("app", 3000)


# ---------------------------------------------------------------------------
# Additional comprehensive tests for hardening contracts
# ---------------------------------------------------------------------------

def test_state_lock_nested_reentrant(tmp_path):
    """state_lock allows nested reentrancy within the same thread using depth & single fd."""
    _state_dirs(tunnels, tmp_path)
    # Track depth and file fd
    assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 0

    with tunnels.state_lock():
        assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 1
        outer_file = getattr(tunnels._LOCK_LOCAL, "file", None)
        assert outer_file is not None

        with tunnels.state_lock():
            assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 2
            # Must reuse the same outer file
            assert getattr(tunnels._LOCK_LOCAL, "file", None) is outer_file

            with tunnels.state_lock():
                assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 3

            assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 2

        assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 1

    assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 0
    assert getattr(tunnels._LOCK_LOCAL, "file", None) is None


def test_state_lock_flock_error_propagated(tmp_path, monkeypatch):
    """flock error raises immediately and never runs unlocked or leaks depth."""
    _state_dirs(tunnels, tmp_path)
    import fcntl

    def broken_flock(fd, op):
        raise OSError("flock failed on network filesystem")

    monkeypatch.setattr(fcntl, "flock", broken_flock)

    executed = False
    with pytest.raises(OSError, match="flock failed"):
        with tunnels.state_lock():
            executed = True

    assert executed is False
    assert getattr(tunnels._LOCK_LOCAL, "depth", 0) == 0
    assert getattr(tunnels._LOCK_LOCAL, "file", None) is None


def test_state_lock_standalone_load_save(tmp_path):
    """load_state and save_state are safe when called standalone and nested."""
    _state_dirs(tunnels, tmp_path)
    # Standalone save & load
    e = _entry(pid=100, name="standalone")
    tunnels.save_state([e])
    loaded = tunnels.load_state()
    assert len(loaded) == 1
    assert loaded[0]["name"] == "standalone"

    # Nested inside state_lock
    with tunnels.state_lock():
        e2 = _entry(pid=101, name="nested")
        tunnels.save_state([e, e2])
        loaded_nested = tunnels.load_state()
        assert len(loaded_nested) == 2


def test_state_lock_cross_process_serialization(tmp_path):
    """Two processes competing for state_lock write atomically without corruption."""
    _state_dirs(tunnels, tmp_path)
    import subprocess
    import sys

    # Worker script that repeatedly appends its own entry
    worker_script = f"""
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parent.parent / "src")!r})
from pathlib import Path
import service_tunnel.tunnels as tunnels

tunnels.STATE_DIR = Path({str(tmp_path)!r})
tunnels.STATE_FILE = tunnels.STATE_DIR / "tunnels.json"
tunnels.LOCK_FILE = tunnels.STATE_DIR / "tunnels.lock"

worker_id = sys.argv[1]
for i in range(15):
    with tunnels.state_lock():
        entries = tunnels.load_state()
        entries.append({{"id": f"{{worker_id}}-{{i}}", "name": f"worker-{{worker_id}}-{{i}}", "status": "running"}})
        tunnels.save_state(entries)
"""
    p1 = subprocess.Popen([sys.executable, "-c", worker_script, "p1"])
    p2 = subprocess.Popen([sys.executable, "-c", worker_script, "p2"])
    p1.wait(timeout=10)
    p2.wait(timeout=10)

    assert p1.returncode == 0
    assert p2.returncode == 0
    entries = tunnels.load_state()
    assert len(entries) == 30
    ids = {e["id"] for e in entries}
    assert len(ids) == 30


def test_is_pid_alive_rejection_and_permissions(monkeypatch):
    """Nonpositive/invalid PIDs rejected; PermissionError returns alive=True."""
    assert tunnels.is_pid_alive(None) is False
    assert tunnels.is_pid_alive(0) is False
    assert tunnels.is_pid_alive(-1) is False
    assert tunnels.is_pid_alive("invalid") is False

    # ProcessLookupError -> False
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: (_ for _ in ()).throw(ProcessLookupError()))
    assert tunnels.is_pid_alive(12345) is False

    # PermissionError -> True (process exists, cannot be treated as dead!)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: (_ for _ in ()).throw(PermissionError()))
    assert tunnels.is_pid_alive(12345) is True


def test_is_pid_alive_synthetic_proc_zombie(tmp_path, monkeypatch):
    """Synthetic /proc/<pid>/stat with state Z/X treated as dead; S/R treated as alive."""
    mock_proc = tmp_path / "proc"
    mock_proc.mkdir()
    monkeypatch.setattr(tunnels, "PROC_ROOT", mock_proc)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: None)  # kill(0) succeeds

    # Create zombie process (stat field 3 is Z)
    zombie_dir = mock_proc / "1001"
    zombie_dir.mkdir()
    (zombie_dir / "stat").write_text("1001 (sleep) Z 1 1001 0 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")

    # Create sleeping process (stat field 3 is S)
    sleep_dir = mock_proc / "1002"
    sleep_dir.mkdir()
    (sleep_dir / "stat").write_text("1002 (python) S 1 1002 0 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")

    assert tunnels.is_pid_alive(1001) is False
    assert tunnels.is_pid_alive(1002) is True


def test_is_group_alive_synthetic_proc_all_zombies(tmp_path, monkeypatch):
    """_is_group_alive returns False when all group members are zombies, True if any non-zombie."""
    mock_proc = tmp_path / "proc"
    mock_proc.mkdir()
    monkeypatch.setattr(tunnels, "PROC_ROOT", mock_proc)
    monkeypatch.setattr(tunnels.os, "kill", lambda target, sig: None)

    pgid = 2000
    p1 = mock_proc / "2001"
    p1.mkdir()
    # (pid comm state ppid pgrp) -> pgrp=2000, state=Z
    (p1 / "stat").write_text(f"2001 (child1) Z 1 {pgid} 0 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")

    p2 = mock_proc / "2002"
    p2.mkdir()
    (p2 / "stat").write_text(f"2002 (child2) Z 1 {pgid} 0 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")

    # All members are zombies -> group is dead
    assert tunnels._is_group_alive(pgid) is False

    # Add a live child
    p3 = mock_proc / "2003"
    p3.mkdir()
    (p3 / "stat").write_text(f"2003 (child3) S 1 {pgid} 0 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0")
    assert tunnels._is_group_alive(pgid) is True


def test_leader_pid_recycled_before_kill_not_signalled(tmp_path, monkeypatch):
    """If leader PID is recycled after TERM, escalation to KILL must be refused."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=33333, method="cloudflared")
    entry["starttime"] = 1000
    entry["boot_id"] = "boot-abc"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "WAIT_TERM_TIMEOUT", 0.02)
    monkeypatch.setattr(tunnels, "WAIT_KILL_TIMEOUT", 0.02)
    monkeypatch.setattr(tunnels, "POLL_INTERVAL", 0.005)

    signalled = []
    # First call: alive with matching starttime 1000
    # After TERM: PID is recycled with starttime 9999
    current_start = {"val": 1000}

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-abc")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: current_start["val"])

    def fake_kill(target, sig):
        signalled.append((target, sig))
        if sig == 15:
            # PID is recycled right after TERM
            current_start["val"] = 9999

    monkeypatch.setattr(tunnels.os, "kill", fake_kill)

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert (33333, 15) in signalled
    # SIGKILL must NOT be sent to the recycled PID!
    assert (33333, 9) not in signalled

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "refused escalation to SIGKILL" in saved.get("cleanup_error", "")


def test_group_replaced_same_pgid_refused(tmp_path, monkeypatch):
    """When leader is dead and group exists with same pgid but all new/unrelated processes, refuse signal."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=44444, method="cloudflared")
    entry["pgid"] = 44444
    entry["status"] = "running"
    # Persisted member was 44445 with token 'original'
    entry["process_members"] = [{"pid": 44445, "pgid": 44444, "creation_token": "original"}]
    tunnels.save_state([entry])

    # Leader is dead
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    # Group still exists
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: True)
    # But group member is an unrelated recycled process
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(77777, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pid": 77777, "pgid": 44444, "creation_token": "foreign"})

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda target, sig: signalled.append((target, sig)))

    ok = tunnels.stop_tunnel("app")
    assert ok is False
    assert signalled == []
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert "manual verification required" in saved.get("cleanup_error", "") or "refused to signal" in saved.get("cleanup_error", "")


def test_zombies_dont_block_kill_success(tmp_path, monkeypatch):
    """If group members after kill are all zombies, cleanup considers group dead and succeeds."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=55555, method="cloudflared")
    entry["pgid"] = 55555
    entry["starttime"] = 5000
    entry["boot_id"] = "boot-test"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "WAIT_TERM_TIMEOUT", 0.02)
    monkeypatch.setattr(tunnels, "WAIT_KILL_TIMEOUT", 0.02)
    monkeypatch.setattr(tunnels, "POLL_INTERVAL", 0.005)

    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-test")
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 55555)
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 5000)

    # Leader dies on TERM, child becomes zombie (state Z)
    state = {"leader": True, "child_state": "S"}

    def fake_is_pid_alive(pid):
        return state["leader"]

    def fake_enum_group(pgid):
        return ([(55556, state["child_state"])], True)

    monkeypatch.setattr(tunnels, "is_pid_alive", fake_is_pid_alive)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", fake_enum_group)
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pid": pid, "pgid": 55555})

    def fake_kill(target, sig):
        if sig == 15:
            state["leader"] = False
            state["child_state"] = "Z"  # becomes zombie!

    monkeypatch.setattr(tunnels.os, "kill", fake_kill)

    ok = tunnels.stop_tunnel("app")
    assert ok is True
    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopped"


def test_modern_strong_birth_identity_tolerates_cli_js_exec_rename(tmp_path, monkeypatch):
    """Strong birth identity (token / starttime) proves ownership regardless of argv / script path."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=61616, method="runlocal.eu", duration=None)
    entry["starttime"] = 8888
    entry["boot_id"] = "boot-current"
    entry["creation_token"] = "boot-current:61616:8888"

    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-current")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 8888)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: None)
    # The command line has resolved cli.js path or npm wrapper argv
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: ["node", "/usr/local/lib/node_modules/runlocal/cli.js", "8080"])

    verified, err = tunnels._verify_process_identity(61616, entry)
    assert verified is True
    assert err is None


def test_missing_current_boot_or_lstart_fails_closed(tmp_path, monkeypatch):
    """When entry expects boot_id or lstart but current value is unreadable, fail closed."""
    entry_boot = _entry(pid=62626)
    entry_boot["boot_id"] = "boot-recorded"

    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: None)
    # Current boot_id unreadable
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: None)

    v1, err1 = tunnels._verify_process_identity(62626, entry_boot)
    assert v1 is False
    assert "boot_id unreadable" in err1

    entry_lstart = _entry(pid=62627)
    entry_lstart["lstart"] = "Tue Nov  3 10:00:00 2026"
    monkeypatch.setattr(tunnels, "_ps_pid_identity", lambda pid: None)

    v2, err2 = tunnels._verify_process_identity(62627, entry_lstart)
    assert v2 is False
    assert "lstart unreadable" in err2


def test_strict_port_and_destination_matching():
    """Strict method arg checks require exact ports and destinations."""
    # cloudflared
    assert tunnels._matches_expected_method_cmd(["cloudflared", "tunnel", "--url", "http://localhost:80"], "cloudflared", 80)
    assert tunnels._matches_expected_method_cmd(["cloudflared", "tunnel", "--url=http://localhost:80"], "cloudflared", 80)
    # Rejects substring matches like 8080 or foreign urls
    assert not tunnels._matches_expected_method_cmd(["cloudflared", "tunnel", "--url", "http://localhost:8080"], "cloudflared", 80)
    assert not tunnels._matches_expected_method_cmd(["cloudflared", "tunnel", "--url", "http://evil.com:80"], "cloudflared", 80)

    # ngrok
    assert tunnels._matches_expected_method_cmd(["ngrok", "http", "80"], "ngrok", 80)
    assert not tunnels._matches_expected_method_cmd(["ngrok", "http", "8080"], "ngrok", 80)

    # localhost.run
    assert tunnels._matches_expected_method_cmd(["ssh", "-R", "80:localhost:80", "nokey@localhost.run"], "localhost.run", 80)
    assert not tunnels._matches_expected_method_cmd(["ssh", "-R", "80:localhost:8080", "nokey@localhost.run"], "localhost.run", 80)
    assert not tunnels._matches_expected_method_cmd(["ssh", "-R", "80:localhost:80", "evil@evil.localhost.run"], "localhost.run", 80)

    # runlocal.eu
    assert tunnels._matches_expected_method_cmd(["runlocal", "80"], "runlocal.eu", 80)
    assert tunnels._matches_expected_method_cmd(["node", "/path/runlocal", "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["node", "/path/cli.js", "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["node", "server.js", "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["node", "runlocal", "8080"], "runlocal.eu", 80)


def test_malformed_legacy_timestamps(monkeypatch):
    """Legacy entries with missing, invalid or future timestamps fail verification."""
    entry = _entry(pid=63636)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: ["cloudflared", "tunnel", "--url", "http://localhost:8080"])

    # Invalid timestamp string
    entry["started_at"] = "not-a-timestamp"
    v1, err1 = tunnels._verify_process_identity(63636, entry)
    assert v1 is False
    assert "invalid started_at" in err1

    # Missing timestamp
    entry["started_at"] = ""
    v2, err2 = tunnels._verify_process_identity(63636, entry)
    assert v2 is False
    assert "no verifiable timestamp" in err2

    # Process started AFTER tunnel creation (recycled PID)
    entry["started_at"] = "2026-11-03T10:00:00+00:00"
    proc_time = datetime(2026, 11, 3, 11, 0, 0, tzinfo=timezone.utc)
    monkeypatch.setattr(tunnels, "_get_process_lstart_dt", lambda pid: proc_time)

    v3, err3 = tunnels._verify_process_identity(63636, entry)
    assert v3 is False
    assert "started after tunnel creation" in err3


def test_reap_expired_persists_failed_retry_mutations(tmp_path, monkeypatch):
    """reap_expired persists failed retry mutations (cleanup_error, status, snapshots) to tunnels.json."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=64646, method="cloudflared")
    entry["status"] = "stopping"
    entry["cleanup_target"] = "stopped"
    tunnels.save_state([entry])

    # Make _kill_entry fail and record error
    def failing_kill(e):
        e["cleanup_error"] = "persistent failure during retry"
        return False

    monkeypatch.setattr(tunnels, "_kill_entry", failing_kill)
    tunnels.reap_expired()

    saved = json.loads(tunnels.STATE_FILE.read_text())[0]
    assert saved["status"] == "stopping"
    assert saved.get("cleanup_error") == "persistent failure during retry"


def test_list_tunnels_retains_alive_for_stopping_with_bad_timestamp(tmp_path, monkeypatch):
    """list_tunnels computes alive independently of timestamp validity."""
    _state_dirs(tunnels, tmp_path)
    entry = _entry(pid=65656, method="cloudflared")
    entry["status"] = "stopping"
    entry["started_at"] = "garbage-date"
    tunnels.save_state([entry])

    monkeypatch.setattr(tunnels, "_kill_entry", lambda e: False)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)

    listed = tunnels.list_tunnels()
    assert len(listed) == 1
    # Process is alive and stopping: alive MUST be True even though started_at was garbage
    assert listed[0]["alive"] is True
    assert listed[0]["elapsed_seconds"] == 0
