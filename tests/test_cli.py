"""
Tests for service_tunnel.cli.
"""
import json
from pathlib import Path
import sys
from unittest.mock import MagicMock
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import cli


def test_cli_stop_success(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "stop_tunnel", lambda target: True)
    args = cli.build_parser().parse_args(["stop", "test-tunnel"])
    cli.cmd_stop(args)
    captured = capsys.readouterr()
    assert captured.out.strip() == "stopped"


def test_cli_stop_success_json(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "stop_tunnel", lambda target: True)
    args = cli.build_parser().parse_args(["stop", "test-tunnel", "--json"])
    cli.cmd_stop(args)
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"stopped": True}


def test_cli_stop_cleanup_failure(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "stop_tunnel", lambda target: False)
    mock_state = [{
        "id": "t1",
        "name": "test-tunnel",
        "status": "stopping",
        "cleanup_error": "Kill signal refused",
    }]
    monkeypatch.setattr(cli.tunnels, "load_state", lambda: mock_state)

    args = cli.build_parser().parse_args(["stop", "test-tunnel"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_stop(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "error: failed to stop test-tunnel (Kill signal refused)" in captured.err


def test_cli_stop_cleanup_failure_json(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "stop_tunnel", lambda target: False)
    mock_state = [{
        "id": "t1",
        "name": "test-tunnel",
        "status": "stopping",
        "cleanup_error": "Kill signal refused",
    }]
    monkeypatch.setattr(cli.tunnels, "load_state", lambda: mock_state)

    args = cli.build_parser().parse_args(["stop", "test-tunnel", "--json"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_stop(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"stopped": False, "error": "Kill signal refused"}


def test_cli_stop_missing(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "stop_tunnel", lambda target: False)
    monkeypatch.setattr(cli.tunnels, "load_state", lambda: [])

    args = cli.build_parser().parse_args(["stop", "unknown"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_stop(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "not found" in captured.err


def test_cli_remove_success(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "remove_tunnel", lambda target: True)
    args = cli.build_parser().parse_args(["remove", "test-tunnel"])
    cli.cmd_remove(args)
    captured = capsys.readouterr()
    assert captured.out.strip() == "removed"


def test_cli_remove_cleanup_failure(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "remove_tunnel", lambda target: False)
    mock_state = [{
        "id": "t1",
        "name": "test-tunnel",
        "status": "stopping",
        "cleanup_error": "Process hung on remove",
    }]
    monkeypatch.setattr(cli.tunnels, "load_state", lambda: mock_state)

    args = cli.build_parser().parse_args(["remove", "test-tunnel"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_remove(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "error: failed to remove test-tunnel (Process hung on remove)" in captured.err


def test_cli_remove_missing(capsys, monkeypatch):
    monkeypatch.setattr(cli.tunnels, "remove_tunnel", lambda target: False)
    monkeypatch.setattr(cli.tunnels, "load_state", lambda: [])

    args = cli.build_parser().parse_args(["remove", "unknown"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_remove(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "not found" in captured.err


def test_cli_supervise_loop(capsys, monkeypatch):
    called = []

    def mock_run_cleanup(stop_event, interval):
        called.append((stop_event, interval))
        # simulate KeyboardInterrupt from user
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli.supervisor, "run_cleanup", mock_run_cleanup)

    args = cli.build_parser().parse_args(["supervise", "--interval", "2.5"])
    cli.cmd_supervise(args)

    assert len(called) == 1
    stop_event, interval = called[0]
    assert interval == 2.5
    assert stop_event.is_set() is True
    captured = capsys.readouterr()
    assert "Supervising tunnels" in captured.out
    assert "Supervisor stopped" in captured.out


def test_cli_supervise_invalid_interval(capsys):
    args = cli.build_parser().parse_args(["supervise", "--interval", "-1"])
    with pytest.raises(SystemExit) as exc:
        cli.cmd_supervise(args)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "error: Interval must be a positive finite number" in captured.err
