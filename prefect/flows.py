"""
prefect/flows.py
Prefect tasks/flows that drive the service-tunnel REST API over HTTP.

Deliberately talks to the API over HTTP rather than importing service_tunnel
directly: the flow can then run ANYWHERE that can reach the API (a laptop, a
Prefect worker, wherever) - it doesn't need docker/ss/host-network access
itself. Only the service-tunnel container needs that.

Point SERVICE_TUNNEL_API at wherever the API is actually running, e.g.
http://<vm-lan-ip>:5000 - defaults to http://localhost:5000, which is only
correct if this flow runs ON the same host/network as the container. See
prefect/README.md for why that matters when the target VM has no public IP.
"""
from __future__ import annotations
import os
from typing import Literal

import requests
from prefect import flow, get_run_logger, pause_flow_run, task
from prefect.input import RunInput
from pydantic import Field, create_model

API_BASE = os.environ.get("SERVICE_TUNNEL_API", "http://localhost:5000").rstrip("/")


def _headers() -> dict[str, str]:
    token = os.environ.get("SERVICE_TUNNEL_API_TOKEN", "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}

# Fixed set of tunnel methods - a real dropdown in the interactive flows below.
TunnelMethod = Literal["cloudflared", "ngrok", "nip.io", "sslip.io",
                       "localhost.run", "runlocal.eu"]


def _url(path: str) -> str:
    return f"{API_BASE}{path}"


# A Literal with exactly ONE member serializes to JSON Schema as `const`
# instead of `enum` - and Prefect's UI only renders an interactive
# dropdown/select for `enum`. With `const` the form shows a fixed value that
# can't be picked or submitted, so a single-option choice would silently
# break the form. Padding with a sentinel keeps it a real, always-submittable
# dropdown even when there's only one genuine option.
_CANCEL = "-- cancel (do nothing) --"


def _safe_choices(choices: list[str]) -> list[str]:
    return choices if len(choices) > 1 else [*choices, _CANCEL]


def _build_selection_model(field_name: str, choices: list[str], description: str, default: str | None = None):
    """
    Builds a one-off RunInput model whose `field_name` is a Literal of the
    given choices - this is what makes Prefect render it as a dropdown/select
    in the UI's "resume this flow run" form, instead of a free-text box.

    NOTE: pause_flow_run(wait_for_input=...) / prefect.input.RunInput is
    Prefect's "interactive workflows" feature (2.13+). The import path and
    exact behavior can vary slightly by Prefect version - if these imports
    fail on your installed version, check `python -c "import prefect;
    print(prefect.__version__)"` and Prefect's "interactive workflows" docs
    for the equivalent call on that version.
    """
    if not choices:
        raise ValueError(f"no choices available for '{field_name}' - nothing to select")
    literal_type = Literal.__getitem__(tuple(_safe_choices(choices)))
    field_kwargs = {"description": description}
    if default is not None and default in choices:
        field_kwargs["default"] = default
        field_spec = (literal_type, Field(**field_kwargs))
    else:
        field_spec = (literal_type, Field(..., **field_kwargs))
    return create_model("Selection", __base__=RunInput, **{field_name: field_spec})


# --------------------------------------------------------------------------- 
# tasks - one per REST call
# ---------------------------------------------------------------------------
@task(name="discover-services", retries=2, retry_delay_seconds=5)
def discover_services() -> dict:
    r = requests.get(_url("/api/discover"), headers=_headers(), timeout=10)
    r.raise_for_status()
    return r.json()


@task(name="list-tunnels", retries=2, retry_delay_seconds=5)
def list_tunnels() -> list[dict]:
    r = requests.get(_url("/api/tunnels"), headers=_headers(), timeout=10)
    r.raise_for_status()
    return r.json()


@task(name="start-tunnel", retries=1)
def start_tunnel(name: str, port: int, method: str = "cloudflared",
                  duration_minutes: int = 120, indefinite: bool = False) -> dict:
    """method/duration_minutes match the API's own defaults (cloudflared,
    120 min) - passing nothing here gets you the same result as passing
    nothing to the CLI or the API directly."""
    body = {"name": name, "port": port, "method": method}
    if indefinite:
        body["indefinite"] = True
    else:
        body["duration_minutes"] = duration_minutes
    r = requests.post(_url("/api/tunnels"), json=body, headers=_headers(), timeout=30)
    if not r.ok:
        raise RuntimeError(f"start_tunnel failed ({r.status_code}): {r.text}")
    return r.json()


@task(name="stop-tunnel")
def stop_tunnel(id_or_name: str) -> dict:
    r = requests.post(_url(f"/api/tunnels/{id_or_name}/stop"), headers=_headers(), timeout=10)
    r.raise_for_status()
    return r.json()


# --------------------------------------------------------------------------- 
# flows - list / start / stop, callable individually, plus a combined demo
# ---------------------------------------------------------------------------
@flow(name="service-tunnel-list-services")
def list_services_flow():
    """Lists what's discoverable to tunnel to (Docker first, then manual) -
    no pausing, no side effects. Good for "what are my options?" on its own,
    separate from actually starting anything."""
    logger = get_run_logger()
    services = discover_services()
    for c in services.get("docker", []):
        for p in (c.get("ports") or []):
            logger.info(f"  [docker]  {c['name']:<20} pid={c['pid']} port={p}")
    for s in services.get("manual", []):
        logger.info(f"  [manual]  {s['name']:<20} pid={s['pid']} port={s['port']}")
    return services


@flow(name="service-tunnel-list")
def list_tunnels_flow():
    logger = get_run_logger()
    current = list_tunnels()
    logger.info(f"{len(current)} tunnel(s) currently tracked")
    for t in current:
        logger.info(f"  [{t['id']}] {t['name']} ({t['method']}) -> {t['url']} [{t['status']}]")
    return current


@flow(name="service-tunnel-start")
def start_tunnel_flow(name: str, port: int, method: str = "cloudflared",
                       duration_minutes: int = 120, indefinite: bool = False):
    """Non-interactive: use this when the caller already knows exactly what
    to start (e.g. triggered programmatically from another flow/system).
    For a human picking from a dropdown in the Prefect UI, use
    start_tunnel_interactive_flow instead."""
    logger = get_run_logger()
    entry = start_tunnel(name=name, port=port, method=method,
                          duration_minutes=duration_minutes, indefinite=indefinite)
    logger.info(f"Started tunnel '{entry['name']}' -> {entry.get('url') or '(resolving...)'}")
    return entry


@flow(name="service-tunnel-start-interactive")
def start_tunnel_interactive_flow(default_method: TunnelMethod = "cloudflared",
                                   default_duration_minutes: int = 120):
    """
    First LISTS discovered services (logged, so they're visible in the run's
    logs), then PAUSES and waits for a human to pick one from a real dropdown
    in the Prefect UI (service, method, duration/indefinite) before starting
    the tunnel. Open this flow run in the UI to see and submit the form.
    """
    logger = get_run_logger()
    services = discover_services()
    choices = []
    for c in services.get("docker", []):
        for p in (c.get("ports") or []):
            choices.append(f"{c['name']}::{p}")
    for s in services.get("manual", []):
        choices.append(f"{s['name']}::{s['port']}")

    if not choices:
        logger.warning("No services discovered - nothing to offer in the dropdown.")
        return None
    logger.info(f"Discovered {len(choices)} service(s): {', '.join(choices)}")
    logger.info("Paused - open this flow run in the Prefect UI to pick a service/method/duration.")

    SelectionModel = create_model(
        "StartTunnelSelection",
        __base__=RunInput,
        service=(Literal.__getitem__(tuple(_safe_choices(choices))),
                 Field(..., description="Which discovered service should get a tunnel?")),
        method=(TunnelMethod, Field(default=default_method, description="Tunnel method")),
        duration_minutes=(int, Field(default=default_duration_minutes,
                                      description="Minutes before auto-stop (ignored if indefinite)")),
        indefinite=(bool, Field(default=False, description="Never auto-stop")),
    )
    result = pause_flow_run(wait_for_input=SelectionModel)

    if result.service == _CANCEL:
        logger.info("Cancelled - no service selected.")
        return None

    svc_name, port_str = result.service.rsplit("::", 1)
    entry = start_tunnel(name=svc_name, port=int(port_str), method=result.method,
                          duration_minutes=result.duration_minutes, indefinite=result.indefinite)
    logger.info(f"Started tunnel '{entry['name']}' -> {entry.get('url') or '(resolving...)'}")
    return entry


@flow(name="service-tunnel-stop")
def stop_tunnel_flow(id_or_name: str):
    """Non-interactive: use this when the caller already knows which tunnel
    to stop. For a human picking from a dropdown, use
    stop_tunnel_interactive_flow instead."""
    logger = get_run_logger()
    result = stop_tunnel(id_or_name)
    logger.info(f"Stop '{id_or_name}': {'ok' if result.get('stopped') else 'not found'}")
    return result


@flow(name="service-tunnel-stop-interactive")
def stop_tunnel_interactive_flow():
    """
    First LISTS which services already have a tunnel (logged), then PAUSES
    and waits for a human to pick which one to stop from a real dropdown in
    the Prefect UI. Open this flow run in the UI to see and submit the form.
    """
    logger = get_run_logger()
    current = list_tunnels()
    stoppable = [
        t for t in current
        if t.get("status") in ("running", "stopping")
        or (t["alive"] if t.get("alive") is not None else (t.get("status") == "running"))
    ]

    if not stoppable:
        logger.warning("No running or stopping tunnels - nothing to offer in the dropdown.")
        return None
    choices = [
        f"{t['id']}::{t['name']} ({t['method']}) {t.get('url') or 'pending'}"
        + (f" [{t['status']}]" if t.get("status") and t.get("status") != "running" else "")
        for t in stoppable
    ]
    logger.info(f"Currently stoppable: {' , '.join(choices)}")
    logger.info("Paused - open this flow run in the Prefect UI to pick which tunnel to stop.")

    SelectionModel = _build_selection_model("tunnel", choices, "Which tunnel should be stopped?")
    result = pause_flow_run(wait_for_input=SelectionModel)

    if result.tunnel == _CANCEL:
        logger.info("Cancelled - no tunnel selected.")
        return None

    tunnel_id = result.tunnel.split("::", 1)[0]
    stopped = stop_tunnel(tunnel_id)
    logger.info(f"Stop '{tunnel_id}': {'ok' if stopped.get('stopped') else 'not found'}")
    return stopped


@flow(name="service-tunnel-demo")
def demo_flow(name: str = "demo", port: int = 8080, method: str = "cloudflared",
              duration_minutes: int = 120):
    """
    Fully automated (no pausing) end-to-end smoke test: discover what's
    running, start a tunnel with the library defaults (cloudflared, 120
    min), then list tunnels to confirm it shows up. Run this FIRST against a
    new Prefect server, before trying the interactive flows, to confirm the
    basic wiring (Prefect -> this server -> service-tunnel API) works.
    """
    logger = get_run_logger()
    services = discover_services()
    logger.info(f"Discovered {len(services.get('docker', []))} docker service(s), "
                f"{len(services.get('manual', []))} manual service(s)")
    entry = start_tunnel(name=name, port=port, method=method, duration_minutes=duration_minutes)
    logger.info(f"Tunnel: {entry.get('url') or '(resolving...)'}")
    logger.info(f"{len(list_tunnels())} tunnel(s) now tracked")
    return entry


if __name__ == "__main__":
    # Ad hoc run: executes right here, and reports flow-run state to whatever
    # PREFECT_API_URL points at (e.g. https://dev-prefect.air.id/api) so you
    # can watch it in that server's UI. See prefect/README.md.
    demo_flow()