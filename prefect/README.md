# Prefect integration

`flows.py` is standalone - drop it into your own Prefect repo (it only
depends on `prefect` and `requests`; nothing else in this project). It's
**not** part of the Docker image or `docker-compose.yml` on purpose: Prefect
runs wherever *you* deploy it, separately from the `service-tunnel`
container, and just talks to that container's REST API over HTTP.

## What's in it

| Flow | What it does |
|---|---|
| `list_services_flow` | Lists discoverable services (Docker first, then manual). No side effects. |
| `list_tunnels_flow` | Lists currently active tunnels. No side effects. |
| `start_tunnel_flow(name, port, method=, duration_minutes=, indefinite=)` | Starts a tunnel. Non-interactive - use when the caller already knows exactly what to start. |
| `start_tunnel_interactive_flow(...)` | **Lists** discovered services, then **pauses** with a real dropdown (service / method / duration / indefinite) in the Prefect UI, then starts whatever was picked. |
| `stop_tunnel_flow(id_or_name)` | Stops a tunnel. Non-interactive. |
| `stop_tunnel_interactive_flow()` | **Lists** which services already have a tunnel, then **pauses** with a dropdown of them, then stops whichever was picked. |
| `demo_flow` | Fully automated (no pausing) smoke test - discover, start, list. Run this first to confirm the wiring works before trying the interactive ones. |

The interactive flows are the "dropdown" you asked for: each one lists
first, then calls `pause_flow_run(wait_for_input=...)` with a dynamically
built form (see `_build_selection_model` / the inline `create_model(...)`
calls) - a Literal type built from whatever was just discovered/listed, so
Prefect renders it as a select/dropdown rather than a free-text box. **Open
the paused flow run in the Prefect UI to see and submit that form** - that's
where the dropdown lives; it doesn't show up in the terminal.

> **Single-option case:** a `Literal` with only one possible value
> serializes to JSON Schema as `const` rather than `enum`, and Prefect's UI
> only renders an interactive dropdown for `enum` - with `const` the form
> shows a fixed value that can't actually be picked or submitted. So when
> there's only one real thing to choose (one discovered service, one
> running tunnel), the dropdown is padded with a
> `-- cancel (do nothing) --` option to force a real, always-submittable
> `enum`. Picking it just ends the flow without starting/stopping anything.

> This uses Prefect's "interactive workflows" feature
> (`prefect.input.RunInput` + `pause_flow_run`), added in 2.13. I don't have
> `prefect`/`pydantic` installed where I built this (no network access to
> `pip install` them), so I verified the code compiles and hand-checked it
> against Prefect's documented API, but **I haven't executed it end-to-end
> myself**. If the imports or `pause_flow_run(wait_for_input=...)` signature
> don't match your installed version, run `python -c "import prefect;
> print(prefect.__version__)"` and check Prefect's "interactive workflows"
> docs for that version - the equivalent call should be a near-identical
> shape.

## Important: where does the code actually run?

Setting `PREFECT_API_URL` to a remote server only changes **where flow-run
state, logs, and the UI live**. It does **not** relocate where the flow's
Python code executes - that's always wherever you type `python
prefect/flows.py`, or wherever a Prefect worker/agent process is running.

Since your VM has **no public IP**, that means:

- The service-tunnel API itself only needs to be reachable on your intranet
  (that's the whole point of this project).
- Whatever runs the flow (your laptop on the same VPN/LAN, a worker process
  on the VM itself, etc.) needs to be able to reach `SERVICE_TUNNEL_API` -
  i.e. it needs to be on that same private network.
- The remote Prefect server (`dev-prefect.air.id`) only needs *outbound*
  reachability from wherever the flow runs, to report state - the same
  "no public IP required" pattern as the cloudflared tunnels themselves.

In short: run the flow (or a Prefect worker) **on or near the VM**; point
`PREFECT_API_URL` at the remote server just for orchestration/visibility.

## Setup

```bash
pip install -r prefect/requirements.txt --break-system-packages

export SERVICE_TUNNEL_API="http://<vm-lan-ip>:5000"     # where the API runs
export PREFECT_API_URL="https://dev-prefect.air.id/api"  # the Prefect server
```

> The `/api` suffix is the standard path for a self-hosted Prefect server's
> API. I confirmed `https://dev-prefect.air.id/` is live and serving a
> Prefect Server UI, but **I don't have network access from where I built
> this to actually run these commands against it** - please run the setup
> below yourself and confirm; if `/api` isn't right for this instance, check
> with whoever administers it, or try `prefect config set
> PREFECT_API_URL="https://dev-prefect.air.id/api"` followed by `prefect
> version`, which will error clearly if the URL is wrong.

## Run it (ad hoc - reports to the server, executes locally)

```bash
python3 prefect/flows.py
```

This runs `demo_flow()`: discovers services, starts a tunnel (defaults:
cloudflared, 120 min) to port 8080, and lists tunnels to confirm it shows
up. Watch it live in the `dev-prefect.air.id` UI. Do this one first.

Then try the interactive ones (these will sit **Paused** until you open the
run in the UI and submit the form):

```python
from flows import start_tunnel_interactive_flow, stop_tunnel_interactive_flow

start_tunnel_interactive_flow()   # lists services, pauses for a dropdown pick, starts it
stop_tunnel_interactive_flow()    # lists active tunnels, pauses for a dropdown pick, stops it
```

## Or call the non-interactive flows directly (e.g. from other automation)

```python
from flows import start_tunnel_flow, list_tunnels_flow, stop_tunnel_flow

start_tunnel_flow(name="myapp", port=8080)                                  # cloudflared, 120 min
start_tunnel_flow(name="myapp", port=8080, method="nip.io", duration_minutes=30)
start_tunnel_flow(name="myapp", port=8080, indefinite=True)                 # never auto-stop

list_tunnels_flow()
stop_tunnel_flow("myapp")
```

## Deploying (optional - for scheduling / a work pool)

The exact deployment commands differ between Prefect 2.x and 3.x. Check
which you're on first:

```bash
prefect version
```

**Prefect 3.x** - the simplest option is a long-running `serve()` process
(no work pool needed):

```python
if __name__ == "__main__":
    start_tunnel_interactive_flow.serve(name="service-tunnel-start")
    # or run multiple flows' .serve() concurrently via prefect.serve(...)
```

**Prefect 2.19+** also supports `.serve()`; older 2.x needs
`Deployment.build_from_flow(...)` + `prefect deployment apply` instead -
see Prefect's docs for your exact version if `.serve()` isn't available.

Either way, whatever process runs the deployment (the `serve()` process, or
a worker polling a work pool) is the thing that needs network access to
`SERVICE_TUNNEL_API` - see the note above.