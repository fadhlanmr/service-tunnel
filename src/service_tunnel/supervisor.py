"""
service_tunnel.supervisor - background expiry and cleanup supervision.

Provides periodic and immediate execution of `tunnels.reap_expired()` to ensure
tunnels expire promptly, zombie processes are reaped, and pending/failed cleanups
are retried.
"""
from __future__ import annotations
import logging
import math
import threading

from . import tunnels

logger = logging.getLogger(__name__)


def validate_interval(interval: float | int | str) -> float:
    """Validate that interval is a positive finite number."""
    if isinstance(interval, bool):
        raise ValueError(f"Interval must be a positive finite number, got {interval!r}")
    try:
        val = float(interval)
    except (ValueError, TypeError):
        raise ValueError(f"Interval must be a positive finite number, got {interval!r}")
    if math.isnan(val) or math.isinf(val) or val <= 0:
        raise ValueError(f"Interval must be a positive finite number, got {interval!r}")
    return val


def run_cleanup(stop_event: threading.Event, interval: float | int = 5) -> None:
    """
    Run periodic `tunnels.reap_expired()` using `stop_event.wait` (no busy sleep).

    Continues through exceptions, logging them at warning/error level, until `stop_event` is set.
    If `stop_event` is pre-set, exits immediately without reaping.
    """
    valid_interval = validate_interval(interval)

    while not stop_event.is_set():
        try:
            tunnels.reap_expired()
        except Exception as e:
            logger.warning("Error during tunnels.reap_expired in supervisor: %s", e, exc_info=True)
        if stop_event.wait(timeout=valid_interval):
            break
