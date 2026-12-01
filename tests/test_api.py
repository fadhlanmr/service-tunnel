"""
Tests for service_tunnel.api.
"""
from pathlib import Path
import sys
from unittest.mock import MagicMock
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import api


@pytest.fixture
def client():
    api.app.config["TESTING"] = True
    with api.app.test_client() as client:
        yield client


def test_index_renders_template(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"Service Tunnels" in res.data
    assert b"Active tunnels" in res.data
    # Regression: verify non-running statuses do not claim starting or resolving
    html = res.data.decode("utf-8")
    assert "t.status === \"running\" && !t.url" in html
    assert "formatUrl" in html


def test_api_stop_success(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "stop_tunnel", lambda target: True)
    res = client.post("/api/tunnels/test-tunnel/stop")
    assert res.status_code == 200
    assert res.get_json() == {"stopped": True}


def test_api_stop_cleanup_failure_409(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "stop_tunnel", lambda target: False)
    mock_state = [{
        "id": "t1",
        "name": "test-tunnel",
        "status": "stopping",
        "cleanup_error": "Process failed to terminate after SIGTERM",
    }]
    monkeypatch.setattr(api.tunnels, "load_state", lambda: mock_state)

    res = client.post("/api/tunnels/test-tunnel/stop")
    assert res.status_code == 409
    data = res.get_json()
    assert data["stopped"] is False
    assert "Process failed to terminate" in data["error"]


def test_api_stop_missing_404(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "stop_tunnel", lambda target: False)
    monkeypatch.setattr(api.tunnels, "load_state", lambda: [])

    res = client.post("/api/tunnels/nonexistent/stop")
    assert res.status_code == 404
    data = res.get_json()
    assert data["stopped"] is False
    assert "not found" in data["error"]


def test_api_remove_success(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "remove_tunnel", lambda target: True)
    res = client.delete("/api/tunnels/test-tunnel")
    assert res.status_code == 200
    assert res.get_json() == {"removed": True}


def test_api_remove_cleanup_failure_409(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "remove_tunnel", lambda target: False)
    mock_state = [{
        "id": "t1",
        "name": "test-tunnel",
        "status": "stopping",
        "cleanup_target": "removed",
        "cleanup_error": "Process cannot be killed",
    }]
    monkeypatch.setattr(api.tunnels, "load_state", lambda: mock_state)

    res = client.delete("/api/tunnels/test-tunnel")
    assert res.status_code == 409
    data = res.get_json()
    assert data["removed"] is False
    assert "Process cannot be killed" in data["error"]


def test_api_remove_missing_404(client, monkeypatch):
    monkeypatch.setattr(api.tunnels, "remove_tunnel", lambda target: False)
    monkeypatch.setattr(api.tunnels, "load_state", lambda: [])

    res = client.delete("/api/tunnels/nonexistent")
    assert res.status_code == 404
    data = res.get_json()
    assert data["removed"] is False
    assert "not found" in data["error"]


def test_main_lifecycle(tmp_path, monkeypatch):
    """Test that main() starts a supervisor thread and stops/joins it on exit."""
    monkeypatch.setattr(api.tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(api.tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(api.tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    monkeypatch.setattr(api.tunnels, "LOG_DIR", tmp_path / "logs")
    thread_instances = []

    class MockThread:
        def __init__(self, target, args, name, daemon):
            self.target = target
            self.stop_event = args[0]
            self.interval = args[1]
            self.name = name
            self.daemon = daemon
            self.started = False
            self.joined = False
            thread_instances.append(self)

        def start(self):
            self.started = True

        def join(self, timeout=None):
            self.joined = True

    monkeypatch.setattr(api.threading, "Thread", MockThread)
    monkeypatch.setattr(api.app, "run", MagicMock())
    monkeypatch.setattr(api.tunnels, "get_lan_ip", lambda: "192.168.1.100")
    monkeypatch.setattr(sys, "argv", ["api", "--cleanup-interval", "2.0"])

    api.main()

    assert len(thread_instances) == 1
    t = thread_instances[0]
    assert t.started is True
    assert t.joined is True
    assert t.stop_event.is_set() is True
    assert t.interval == 2.0
    assert t.daemon is True


@pytest.mark.parametrize("bad_val", ["0", "-1", "nan", "inf", "-inf"])
def test_main_invalid_cleanup_interval_aborts_before_thread_or_server(monkeypatch, bad_val):
    """Ensure argparse error is raised and neither thread nor server starts on invalid interval."""
    thread_mock = MagicMock()
    app_run_mock = MagicMock()
    monkeypatch.setattr(api.threading, "Thread", thread_mock)
    monkeypatch.setattr(api.app, "run", app_run_mock)
    monkeypatch.setattr(sys, "argv", ["api", "--cleanup-interval", bad_val])

    with pytest.raises(SystemExit):
        api.main()

    assert not thread_mock.called
    assert not app_run_mock.called
