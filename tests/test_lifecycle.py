"""
tests/test_lifecycle.py
Deterministic lifecycle tests for service_tunnel.
"""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
import threading

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import api, supervisor, tunnels


@pytest.fixture(autouse=True)
def isolate_state(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(tunnels, "LOG_DIR", tmp_path / "logs")
    if hasattr(tunnels, "LOCK_FILE"):
        monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)


@pytest.fixture(autouse=True)
def forbid_os_kill(monkeypatch):
    def forbidden_kill(pid, sig):
        raise AssertionError(f"Forbidden os.kill called: pid={pid}, sig={sig}")

    monkeypatch.setattr(os, "kill", forbidden_kill)


@pytest.fixture
def client():
    api.app.config["TESTING"] = True
    with api.app.test_client() as client:
        yield client


def make_entry(
    id="test-id-1",
    name="test-tunnel",
    port=8080,
    method="cloudflared",
    url="https://test.trycloudflare.com",
    pid=99000,
    log_file=None,
    note="test note",
    started_at="2026-11-03T00:00:00+00:00",
    duration_seconds=7200,
    status="running",
    pgid=99000,
    starttime=123456,
    boot_id="boot-12345",
    lstart="Tue Nov  3 00:00:00 2026",
    **extra,
):
    if pid is None:
        pgid = None
        starttime = None
        boot_id = None
        lstart = None

    entry = {
        "id": id,
        "name": name,
        "port": port,
        "method": method,
        "url": url,
        "pid": pid,
        "log_file": log_file,
        "note": note,
        "started_at": started_at,
        "duration_seconds": duration_seconds,
        "status": status,
        "pgid": pgid,
        "starttime": starttime,
        "boot_id": boot_id,
        "lstart": lstart,
    }
    entry.update(extra)
    return entry


def test_api_stop_cleanup_failure_and_retry_success(client, monkeypatch):
    """
    (1) Flask API POST stop with REAL tunnels.stop_tunnel and fake _kill_entry that
    sets cleanup_error False -> 409 + disk status stopping target stopped.
    Retry with fake True -> 200 + disk stopped.
    """
    entry = make_entry(
        id="t-stop-1",
        name="stop-test",
        port=8080,
        method="cloudflared",
        url="https://stop-test.trycloudflare.com",
        pid=99001,
        status="running",
    )
    tunnels.save_state([entry])

    # First attempt: fake _kill_entry fails and sets cleanup_error
    def fake_kill_entry_fail(e):
        e["cleanup_error"] = "Process hung on stop"
        return False

    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill_entry_fail)

    res = client.post(f"/api/tunnels/{entry['id']}/stop")
    assert res.status_code == 409
    data = res.get_json()
    assert data["stopped"] is False
    assert data["error"] == "Process hung on stop"

    disk_entries = tunnels.load_state()
    assert len(disk_entries) == 1
    assert disk_entries[0]["id"] == entry["id"]
    assert disk_entries[0]["status"] == "stopping"
    assert disk_entries[0]["cleanup_target"] == "stopped"
    assert disk_entries[0]["cleanup_error"] == "Process hung on stop"

    # Retry attempt: fake _kill_entry succeeds
    def fake_kill_entry_success(e):
        e.pop("cleanup_error", None)
        return True

    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill_entry_success)

    res_retry = client.post(f"/api/tunnels/{entry['id']}/stop")
    assert res_retry.status_code == 200
    assert res_retry.get_json() == {"stopped": True}

    disk_entries_retry = tunnels.load_state()
    assert len(disk_entries_retry) == 1
    assert disk_entries_retry[0]["id"] == entry["id"]
    assert disk_entries_retry[0]["status"] == "stopped"
    assert "cleanup_target" not in disk_entries_retry[0]
    assert "cleanup_error" not in disk_entries_retry[0]


def test_api_delete_cleanup_failure_and_reap_retry(client, monkeypatch):
    """
    (2) DELETE real remove_tunnel fakeFalse -> 409 pending removed retained;
    then actual reap_expired fakeTrue removes record.
    """
    entry = make_entry(
        id="t-remove-1",
        name="remove-test",
        port=8081,
        method="cloudflared",
        url="https://remove-test.trycloudflare.com",
        pid=99002,
        status="running",
    )
    tunnels.save_state([entry])

    # First attempt: fake _kill_entry fails and sets cleanup_error
    def fake_kill_entry_fail(e):
        e["cleanup_error"] = "Process hung on remove"
        return False

    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill_entry_fail)

    res = client.delete(f"/api/tunnels/{entry['id']}")
    assert res.status_code == 409
    data = res.get_json()
    assert data["removed"] is False
    assert data["error"] == "Process hung on remove"

    # Pending removed record is retained on disk
    disk_entries = tunnels.load_state()
    assert len(disk_entries) == 1
    assert disk_entries[0]["id"] == entry["id"]
    assert disk_entries[0]["status"] == "stopping"
    assert disk_entries[0]["cleanup_target"] == "removed"
    assert disk_entries[0]["cleanup_error"] == "Process hung on remove"

    # Next: actual reap_expired with fake _kill_entry returning True removes record
    def fake_kill_entry_success(e):
        e.pop("cleanup_error", None)
        return True

    monkeypatch.setattr(tunnels, "_kill_entry", fake_kill_entry_success)

    tunnels.reap_expired()

    disk_entries_after_reap = tunnels.load_state()
    assert disk_entries_after_reap == []


def test_supervisor_run_cleanup_nip_expiry(monkeypatch):
    """
    (3) Actual supervisor.run_cleanup with real reap_expired on expired nip.io pid=None record,
    no list/browser calls; wrap reap_expired to execute original and set stop_event in finally
    to stop immediate loop. Assert record expired. Can call loop synchronously because wrapper
    stops it first iteration, no thread needed.
    """
    # Guard against accidental list_tunnels or browser calls
    monkeypatch.setattr(tunnels, "list_tunnels", lambda: pytest.fail("Unexpected call to list_tunnels"))

    started = datetime.now(timezone.utc) - timedelta(seconds=300)
    entry = make_entry(
        id="nip-expired-1",
        name="nip-test",
        port=8082,
        method="nip.io",
        url="http://127.0.0.1.nip.io:8082",
        pid=None,
        pgid=None,
        log_file=None,
        note="DNS-only - reachable from this private network only",
        started_at=started.isoformat(),
        duration_seconds=100,
        status="running",
    )
    tunnels.save_state([entry])

    original_reap_expired = tunnels.reap_expired
    stop_event = threading.Event()
    reap_called = []

    def wrapped_reap():
        reap_called.append(True)
        try:
            return original_reap_expired()
        finally:
            stop_event.set()

    monkeypatch.setattr(supervisor.tunnels, "reap_expired", wrapped_reap)

    # Call supervisor.run_cleanup synchronously; wrapper sets stop_event in first iteration
    supervisor.run_cleanup(stop_event, interval=60.0)

    assert len(reap_called) == 1
    assert stop_event.is_set()

    disk_entries = tunnels.load_state()
    assert len(disk_entries) == 1
    assert disk_entries[0]["id"] == entry["id"]
    assert disk_entries[0]["status"] == "expired"
    assert "cleanup_target" not in disk_entries[0]
    assert "cleanup_error" not in disk_entries[0]
