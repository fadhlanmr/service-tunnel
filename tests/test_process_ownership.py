"""Ownership checks must fail closed without signalling unrelated processes."""
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from service_tunnel import tunnels


def identity(pid=48001, pgid=48001, starttime=10):
    return {"pid": pid, "pgid": pgid, "boot_id": "test-boot", "starttime": starttime}


@pytest.fixture
def signals(monkeypatch):
    sent = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: sent.append((pid, sig)) if sig else None)
    monkeypatch.setattr(tunnels, "reap_tracked_children", lambda: None)
    monkeypatch.setattr(tunnels, "WAIT_TERM_TIMEOUT", 0.01)
    monkeypatch.setattr(tunnels, "WAIT_KILL_TIMEOUT", 0.01)
    monkeypatch.setattr(tunnels, "POLL_INTERVAL", 0.001)
    return sent


@pytest.mark.parametrize("missing", ["boot_id", "starttime", "pgid"])
def test_member_snapshot_requires_readable_identity(missing):
    recorded = identity()
    current = dict(recorded)
    del current[missing]
    assert not tunnels._member_matches_snapshot(current, recorded)
    assert not tunnels._member_matches_snapshot({"pid": 48001, "pgid": 48001}, recorded)
    assert not tunnels._member_matches_snapshot(
        {"pid": 48001, "pgid": 48001}, {"pid": 48001, "pgid": 48001})


def test_unreadable_member_birth_cannot_anchor_group(monkeypatch, signals):
    entry = {**identity(), "process_members": [identity(48002, starttime=20)]}
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: True)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(48002, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pid": pid, "pgid": 48001})
    assert not tunnels._kill_entry(entry)
    assert signals == []
    assert "unverified group" in entry["cleanup_error"]


def test_unreadable_group_or_missing_recorded_boot_refused(monkeypatch, signals):
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "test-boot")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 10)
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: None)
    ok, error = tunnels._verify_process_identity(48001, identity())
    assert not ok and "pgid unreadable" in error
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 48001)
    without_boot = identity()
    del without_boot["boot_id"]
    ok, error = tunnels._verify_process_identity(48001, without_boot)
    assert not ok and "boot_id missing" in error
    assert signals == []


def test_replaced_group_during_term_wait_is_not_adopted(monkeypatch, signals):
    phase = {"replaced": False}
    entry = identity()
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "test-boot")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 10)
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 48001)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: not phase["replaced"])
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: True)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: (
        [(48003 if phase["replaced"] else 48001, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: identity(pid, starttime=pid))

    def kill(pid, sig):
        if sig:
            signals.append((pid, sig))
        if sig == 15:
            phase["replaced"] = True

    monkeypatch.setattr(tunnels.os, "kill", kill)
    assert not tunnels._kill_entry(entry)
    assert signals == [(-48001, 15)]
    assert all(member["pid"] != 48003 for member in entry["process_members"])


@pytest.mark.parametrize("requires_kill", [False, True])
def test_recycled_leader_outside_group_is_never_signalled(monkeypatch, signals, requires_kill):
    phase = {"termed": False, "group_alive": True}
    child = identity(48002, starttime=20)
    entry = {**identity(), "process_members": [child]}
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "test-boot")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 999 if phase["termed"] else 10)
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 49001 if phase["termed"] else 48001)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: phase["group_alive"])
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: (
        ([(48002, "S")] if phase["termed"] else [(48001, "S"), (48002, "S")])
        if phase["group_alive"] else [], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: child if pid == 48002 else identity())

    def kill(pid, sig):
        if sig:
            signals.append((pid, sig))
        if sig == 15:
            phase["termed"] = True
            phase["group_alive"] = requires_kill
        elif sig == 9:
            phase["group_alive"] = False

    monkeypatch.setattr(tunnels.os, "kill", kill)
    assert tunnels._kill_entry(entry)
    expected = [(-48001, 15)] + ([(-48001, 9)] if requires_kill else [])
    assert signals == expected


def test_legacy_verified_session_leader_adopts_group(monkeypatch, signals):
    entry = {"pid": 48001, "method": "cloudflared", "port": 80,
             "started_at": "2026-11-03T12:00:00+00:00"}
    alive = {"value": True}
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: alive["value"])
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: alive["value"])
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "test-boot")
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 48001)
    monkeypatch.setattr(tunnels, "_proc_cmdline", lambda pid: [
        "cloudflared", "tunnel", "--url", "http://localhost:80"])
    monkeypatch.setattr(tunnels, "_get_process_lstart_dt", lambda pid: datetime(2026, 11, 3, 11, tzinfo=timezone.utc))
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(48001, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: identity())

    def kill(pid, sig):
        if sig:
            signals.append((pid, sig))
            alive["value"] = False

    monkeypatch.setattr(tunnels.os, "kill", kill)
    assert tunnels._kill_entry(entry)
    assert entry["pgid"] == 48001
    assert signals == [(-48001, 15)]


def test_node_script_must_be_runlocal_or_resolved_install(tmp_path, monkeypatch):
    script = tmp_path / "cli.js"
    script.write_text("// runlocal CLI")
    executable = tmp_path / "runlocal"
    executable.symlink_to(script)
    monkeypatch.setattr(tunnels.shutil, "which", lambda binary: str(executable))
    assert tunnels._matches_expected_method_cmd(["node", str(script), "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["node", "/unrelated/cli.js", "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["node", "/unrelated/notrunlocal", "80"], "runlocal.eu", 80)
    assert not tunnels._matches_expected_method_cmd(["cloudflared", "other", "--url", "http://localhost:80"], "cloudflared", 80)


def test_proc_mtime_is_not_process_birth(tmp_path, monkeypatch):
    root = tmp_path / "proc"
    (root / "48001").mkdir(parents=True)
    (root / "48001" / "stat").write_text("48001 (worker) S")
    monkeypatch.setattr(tunnels, "PROC_ROOT", root)
    monkeypatch.setattr(tunnels, "_ps_pid_identity", lambda pid: None)
    assert tunnels._get_process_lstart_dt(48001) is None


def test_inaccessible_group_members_are_not_confirmed_gone(tmp_path, monkeypatch, signals):
    root = tmp_path / "proc"
    (root / "48001").mkdir(parents=True)
    real_read = Path.read_text

    def read(path, *args, **kwargs):
        if path == root / "48001" / "stat":
            raise PermissionError("hidden")
        return real_read(path, *args, **kwargs)

    monkeypatch.setattr(tunnels, "PROC_ROOT", root)
    monkeypatch.setattr(Path, "read_text", read)
    monkeypatch.setattr(tunnels.os, "getpgid", lambda pid: (_ for _ in ()).throw(PermissionError()))
    monkeypatch.setattr(tunnels.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=1))
    assert tunnels._enumerate_group_members(48001) == ([], False)
    assert tunnels._is_group_alive(48001)
    assert signals == []


@pytest.mark.parametrize("pid", [0, -1, True, "48001"])
def test_invalid_recorded_pid_retains_cleanup_error(pid, signals):
    entry = {"pid": pid}
    assert not tunnels._kill_entry(entry)
    assert "invalid tunnel PID" in entry["cleanup_error"]
    assert signals == []


def test_empty_process_scan_does_not_override_kernel_liveness(monkeypatch, signals):
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([], True))
    assert tunnels._is_group_alive(48001)
    assert signals == []


def test_unexpected_probe_errors_do_not_mean_process_exited(monkeypatch):
    monkeypatch.setattr(tunnels.os, "kill", lambda *args: (_ for _ in ()).throw(OSError("probe failed")))
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([], False))
    assert tunnels.is_pid_alive(48001)
    assert tunnels._is_group_alive(48001)


def test_confirmed_cleanup_is_not_retried_against_reused_pids(tmp_path, monkeypatch, signals):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(tunnels, "LOG_DIR", tmp_path / "logs")
    entry = {**identity(), "id": "done", "name": "done", "status": "expired",
             "method": "cloudflared", "cleanup_complete": True}
    tunnels.save_state([entry])
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: pytest.fail("must not probe completed tunnel PID"))
    tunnels.reap_expired()
    assert tunnels._kill_entry(entry)
    assert tunnels.remove_tunnel("done")
    assert tunnels.load_state() == []
    assert signals == []
