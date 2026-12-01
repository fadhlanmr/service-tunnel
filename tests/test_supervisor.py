"""
Tests for service_tunnel.supervisor.
"""
from pathlib import Path
import sys
import threading
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import supervisor


def test_validate_interval():
    assert supervisor.validate_interval(5) == 5.0
    assert supervisor.validate_interval(0.1) == 0.1
    assert supervisor.validate_interval("10") == 10.0

    for bad in [-1, 0, -0.01, float("nan"), float("inf"), float("-inf"), "invalid", None, True, False]:
        with pytest.raises(ValueError):
            supervisor.validate_interval(bad)


def test_run_cleanup_honors_stop_event(monkeypatch):
    reap_called = []
    monkeypatch.setattr(supervisor.tunnels, "reap_expired", lambda: reap_called.append(True))
    stop_event = threading.Event()
    stop_event.set()
    # Pre-set event must exit immediately without reaping
    supervisor.run_cleanup(stop_event, interval=1.0)
    assert len(reap_called) == 0


def test_run_cleanup_executes_reap_and_continues_on_exception(monkeypatch):
    calls = []
    stop_event = threading.Event()

    def mock_reap_expired():
        calls.append(True)
        if len(calls) == 1:
            raise RuntimeError("transient reap error")
        # Stop supervisor after second call to keep test bounded
        stop_event.set()

    monkeypatch.setattr(supervisor.tunnels, "reap_expired", mock_reap_expired)

    t = threading.Thread(target=supervisor.run_cleanup, args=(stop_event, 0.01))
    t.start()
    t.join(timeout=2.0)

    assert not t.is_alive()
    assert len(calls) >= 2


def test_run_cleanup_does_not_call_list_tunnels(monkeypatch):
    """Supervisor must directly run reap_expired, not list_tunnels."""
    reap_called = []
    list_called = []

    stop_event = threading.Event()

    def fake_reap():
        reap_called.append(True)
        stop_event.set()

    monkeypatch.setattr(supervisor.tunnels, "reap_expired", fake_reap)
    monkeypatch.setattr(supervisor.tunnels, "list_tunnels", lambda: list_called.append(True))

    supervisor.run_cleanup(stop_event, interval=1.0)

    assert len(reap_called) == 1
    assert len(list_called) == 0
