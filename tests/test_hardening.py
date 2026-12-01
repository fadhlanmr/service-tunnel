"""
Regression tests for tunnel termination improvements, PID/bool safety,
fail-closed group scanning, force-detach, purge, and CLI subcommands.
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import api, cli, proxy, tunnels


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    monkeypatch.setattr(tunnels, "LOG_DIR", tmp_path / "logs")
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    return tmp_path


def test_bool_pid_and_pgid_never_probe_pid_1_or_neg_1(monkeypatch):
    def forbidden_kill(pid, sig):
        raise AssertionError(f"os.kill called with bool-derived pid={pid}, sig={sig}")

    monkeypatch.setattr(tunnels.os, "kill", forbidden_kill)
    assert tunnels.is_pid_alive(True) is False
    assert tunnels.is_pid_alive(False) is False
    assert tunnels._is_group_alive(True) is False
    assert tunnels._is_group_alive(False) is False
    assert tunnels.get_process_identity(True) is None


def test_naturally_exited_tunnel_sealed_against_future_pid_reuse(isolated_env, monkeypatch):
    entry = {
        "id": "nat1",
        "name": "nat-app",
        "port": 8080,
        "method": "cloudflared",
        "url": "https://nat.trycloudflare.com",
        "pid": 54321,
        "pgid": 54321,
        "boot_id": "boot-1",
        "starttime": 100,
        "started_at": "2026-11-03T00:00:00+00:00",
        "duration_seconds": None,
        "status": "running",
    }
    tunnels.save_state([entry])

    # Process exits naturally
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: False)
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: False)
    tunnels.reap_expired()

    saved = tunnels.load_state()[0]
    assert saved["status"] == "stopped"
    assert saved["cleanup_complete"] is True

    # Later OS reuses PID 54321 for an unrelated process — must NOT resurrect to stopping
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-1")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 999999)
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: (_ for _ in ()).throw(AssertionError("must not kill")))

    tunnels.reap_expired()
    saved2 = tunnels.load_state()[0]
    assert saved2["status"] == "stopped"
    assert "cleanup_error" not in saved2
    assert tunnels.remove_tunnel("nat-app") is True
    assert tunnels.load_state() == []


def test_post_reboot_dead_group_completes_without_signalling_recycled_pid(isolated_env, monkeypatch):
    entry = {
        "id": "reb1",
        "name": "rebooted-app",
        "port": 8080,
        "method": "cloudflared",
        "url": "https://reb.trycloudflare.com",
        "pid": 2000,
        "pgid": 2000,
        "boot_id": "old-boot-uuid",
        "starttime": 123,
        "started_at": "2026-11-03T00:00:00+00:00",
        "duration_seconds": None,
        "status": "running",
    }
    tunnels.save_state([entry])

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: signalled.append((pid, sig)) if sig else None)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: False)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "new-boot-uuid")

    assert tunnels.stop_tunnel("rebooted-app") is True
    assert signalled == []
    saved = tunnels.load_state()[0]
    assert saved["status"] == "stopped"
    assert saved["cleanup_complete"] is True


def test_force_stop_and_force_remove_never_signal_unverified_pids(isolated_env, monkeypatch):
    entry = {
        "id": "stuck1",
        "name": "stuck-app",
        "port": 8080,
        "method": "cloudflared",
        "url": "https://stuck.trycloudflare.com",
        "pid": 33333,
        "pgid": 33333,
        "boot_id": "boot-1",
        "starttime": 100,
        "started_at": "2026-11-03T00:00:00+00:00",
        "duration_seconds": None,
        "status": "running",
    }
    tunnels.save_state([entry])

    signalled = []
    monkeypatch.setattr(tunnels.os, "kill", lambda pid, sig: signalled.append((pid, sig)) if sig else None)
    monkeypatch.setattr(tunnels, "is_pid_alive", lambda pid: True)
    monkeypatch.setattr(tunnels, "_is_group_alive", lambda pgid: True)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "boot-1")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 9999)
    monkeypatch.setattr(tunnels, "_enumerate_group_members", lambda pgid: ([(33333, "S")], True))
    monkeypatch.setattr(tunnels, "get_process_identity", lambda pid: {"pid": pid, "pgid": 33333, "boot_id": "boot-1", "starttime": 9999})

    # Normal stop fails closed
    assert tunnels.stop_tunnel("stuck-app") is False
    assert signalled == []

    # Force stop detaches safely without signalling unverified PID
    assert tunnels.stop_tunnel("stuck-app", force=True) is True
    assert signalled == []
    saved = tunnels.load_state()[0]
    assert saved["status"] == "stopped"
    assert saved["cleanup_complete"] is True
    assert saved["detached_force"] is True

    # Reset to stuck stopping and test force remove
    saved["status"] = "stopping"
    saved.pop("cleanup_complete", None)
    tunnels.save_state([saved])
    assert tunnels.remove_tunnel("stuck-app", force=True) is True
    assert signalled == []
    assert tunnels.load_state() == []


def test_purge_stopped_and_api_endpoint(isolated_env, monkeypatch):
    entries = [
        {"id": "run1", "name": "running-app", "port": 8080, "method": "nip.io", "url": "http://x", "pid": None, "status": "running", "started_at": "2026-11-03T00:00:00+00:00", "duration_seconds": None},
        {"id": "stp1", "name": "stopped-app", "port": 8081, "method": "nip.io", "url": "http://y", "pid": None, "status": "stopped", "started_at": "2026-11-03T00:00:00+00:00", "duration_seconds": None},
        {"id": "exp1", "name": "expired-app", "port": 8082, "method": "nip.io", "url": "http://z", "pid": None, "status": "expired", "started_at": "2026-11-03T00:00:00+00:00", "duration_seconds": 10},
    ]
    tunnels.save_state(entries)

    api.app.config["TESTING"] = True
    api.app.config["AUTH_ENABLED"] = False
    with api.app.test_client() as client:
        res = client.post("/api/tunnels/purge")
        assert res.status_code == 200
        data = res.get_json()
        assert set(data["removed"]) == {"stp1", "exp1"}
        assert data["failed"] == []

    remaining = tunnels.load_state()
    assert [e["id"] for e in remaining] == ["run1"]


def test_remove_tunnel_does_not_drop_colliding_second_entry(isolated_env, monkeypatch):
    e1 = {"id": "samekey", "name": "first", "port": 8080, "method": "nip.io", "pid": None, "status": "stopped"}
    e2 = {"id": "otherid", "name": "samekey", "port": 8081, "method": "nip.io", "pid": None, "status": "running"}
    tunnels.save_state([e1, e2])

    assert tunnels.remove_tunnel("samekey") is True
    remaining = tunnels.load_state()
    assert len(remaining) == 1
    assert remaining[0]["id"] == "otherid"


def test_enumerate_group_members_proc_failure_does_not_fallthrough_to_ps(tmp_path, monkeypatch):
    root = tmp_path / "proc"
    (root / "48001").mkdir(parents=True)
    real_read = Path.read_text

    def failing_read(path, *args, **kwargs):
        if path == root / "48001" / "stat":
            raise PermissionError("hidepid")
        return real_read(path, *args, **kwargs)

    monkeypatch.setattr(tunnels, "PROC_ROOT", root)
    monkeypatch.setattr(Path, "read_text", failing_read)
    monkeypatch.setattr(tunnels.os, "getpgid", lambda pid: (_ for _ in ()).throw(PermissionError()))
    # Even if `ps -ax` would return 0 with empty stdout, must fail closed
    monkeypatch.setattr(tunnels.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout=""))
    assert tunnels._enumerate_group_members(48001) == ([], False)


def test_add_tunnel_validates_port_duration_and_dot_name(isolated_env):
    with pytest.raises(ValueError):
        tunnels.add_tunnel(".", 8080, method="nip.io", duration_seconds=None)
    for bad_port in (0, -80, 65536, True, "8080"):
        with pytest.raises(ValueError):
            tunnels.add_tunnel("ok", bad_port, method="nip.io", duration_seconds=None)
    for bad_dur in (0, -10, True, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            tunnels.add_tunnel("ok", 8080, method="nip.io", duration_seconds=bad_dur)


def test_list_tunnels_does_not_rewrite_state_when_unchanged(isolated_env, monkeypatch):
    tunnels.save_state([{
        "id": "ok1",
        "name": "stable",
        "port": 8080,
        "method": "nip.io",
        "url": "http://127.0.0.1.nip.io:8080",
        "pid": None,
        "started_at": "2026-11-03T00:00:00+00:00",
        "duration_seconds": None,
        "status": "running",
    }])
    writes = []
    orig_save = tunnels.save_state
    monkeypatch.setattr(tunnels, "save_state", lambda entries: (writes.append(entries), orig_save(entries)))
    out = tunnels.list_tunnels()
    assert len(out) == 1
    assert writes == []


def test_get_process_identity_skips_ps_when_proc_provides_starttime_and_pgid(monkeypatch):
    monkeypatch.setattr(tunnels, "_get_process_pgid", lambda pid: 4242)
    monkeypatch.setattr(tunnels, "_get_system_boot_id", lambda: "linux-boot")
    monkeypatch.setattr(tunnels, "_proc_stat_starttime", lambda pid: 98765)
    monkeypatch.setattr(
        tunnels,
        "_ps_pid_identity",
        lambda pid: (_ for _ in ()).throw(AssertionError("ps must not be called when /proc gave starttime+pgid")),
    )
    ident = tunnels.get_process_identity(4242)
    assert ident["starttime"] == 98765
    assert "lstart" not in ident
    assert ident["creation_token"] == "linux-boot:4242:98765"


def test_cli_routes_auth_and_purge(isolated_env, capsys):
    routes_file = isolated_env / "routes.txt"
    args_add = cli.build_parser().parse_args(
        ["routes", "add", "/iot", "http://127.0.0.1:13000", "--routes", str(routes_file)]
    )
    cli.cmd_routes_add(args_add)
    assert "saved route /iot" in capsys.readouterr().out

    args_list = cli.build_parser().parse_args(
        ["routes", "list", "--routes", str(routes_file), "--json"]
    )
    cli.cmd_routes_list(args_list)
    listed = json.loads(capsys.readouterr().out)
    assert listed["routes"][0]["prefix"] == "/iot"

    args_rm = cli.build_parser().parse_args(
        ["routes", "remove", "/iot", "--routes", str(routes_file)]
    )
    cli.cmd_routes_remove(args_rm)
    assert "removed route /iot" in capsys.readouterr().out
    assert proxy.load_routes(routes_file) == []

    args_pw = cli.build_parser().parse_args(
        ["auth", "set-password", "--username", "ops", "--password", "StrongPass123!"]
    )
    cli.cmd_auth_set_password(args_pw)
    assert "Updated password for user 'ops'" in capsys.readouterr().out

    args_tok = cli.build_parser().parse_args(["auth", "rotate-token", "--json"])
    cli.cmd_auth_rotate_token(args_tok)
    tok = json.loads(capsys.readouterr().out)["api_token"]
    assert len(tok) >= 32
