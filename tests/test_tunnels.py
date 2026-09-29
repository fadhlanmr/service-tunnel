"""
One plain test per bug fixed in src/service_tunnel/tunnels.py.

tunnels.py computes STATE_DIR/STATE_FILE/LOG_DIR at import time, so each test
re-points those module attributes at tmp_path directly (plus the matching
directory) instead of reloading.
"""
import json
import os
import sys
import urllib.request
from pathlib import Path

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
    """No /proc (or unreadable) -> best-effort: the SIGTERM is still sent."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry()])
    real_exists = os.path.exists
    monkeypatch.setattr(tunnels.os.path, "exists",
                        lambda p: False if str(p).startswith("/proc/") else real_exists(p))
    signalled = []
    monkeypatch.setattr(tunnels.os, "kill",
                        lambda pid, sig: signalled.append((pid, sig)))
    tunnels.stop_tunnel("app")
    assert (12345, 15) in signalled
    assert json.loads(tunnels.STATE_FILE.read_text())[0]["status"] == "stopped"


def test_remove_tunnel_stops_and_forgets(tmp_path, monkeypatch):
    """remove_tunnel() must signal a running tunnel, not just drop the entry."""
    _state_dirs(tunnels, tmp_path)
    tunnels.save_state([_entry()])
    signalled = []
    monkeypatch.setattr(tunnels, "_kill_entry",
                        lambda e: signalled.append(e["pid"]))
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
