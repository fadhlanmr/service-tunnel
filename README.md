# service-tunnel

Discover what's running on a Linux host (Docker first, then anything started
manually) and tunnel to it - usable even when the host has **no public IP**
- via a CLI, a REST API, a live dashboard, and a Prefect integration. All
one package; one container to run it.

## Layout

```
service-tunnel/
├── pyproject.toml            # installable package -> `service-tunnel` CLI command
├── requirements.txt          # unused/legacy - the Docker build uses pyproject.toml (pip install .)
├── Dockerfile / docker-compose.yml
├── src/service_tunnel/
│   ├── discover.py           # service discovery (Docker first, then manual)
│   ├── tunnels.py            # the tunnel engine (nip.io/sslip.io/cloudflared/ngrok/...)
│   ├── supervisor.py         # background expiry, reaping, and cleanup supervisor loop
│   ├── auth.py               # web/API authentication (session + Bearer/Basic) & CSRF
│   ├── proxy.py              # /path HTTP & WebSocket reverse proxy + routes.txt manager
│   ├── api.py                # REST API + dashboard + routing UI, one Flask app
│   ├── cli.py                # `service-tunnel discover|list|start|stop|remove|purge|supervise|proxy|routes|auth`
│   └── web/                  # dashboard, login, and /path routing UI templates
├── scripts/discover.sh       # standalone bash version, no Python needed
└── prefect/
    ├── flows.py               # list/start/stop flows calling the REST API
    ├── requirements.txt
    └── README.md              # setup + testing against a Prefect server
```

## Install

```bash
pip install -e . --break-system-packages     # -> `service-tunnel` command on your PATH
```

(Or skip installing and just run everything via Docker - see below.)

## 1. See what's running

```bash
service-tunnel discover          # or: bash scripts/discover.sh
```

Docker containers first (name, image, status, real container **pid**, and
every port it's actually listening on - `-p`-published *and*
`--network host` ports are both correctly attributed to the container, never
left as a bare "docker-proxy" or silently dropped), then anything else
listening on a TCP port that isn't docker-managed.

## 2. CLI: list / start / stop

```bash
service-tunnel list
service-tunnel start --name myapp --port 8080                 # defaults: cloudflared, 120 min
service-tunnel start --name myapp --port 8080 --method nip.io --duration 30
service-tunnel start --name myapp --port 8080 --indefinite     # never auto-stop
service-tunnel stop myapp
service-tunnel stop myapp --force  # detach stuck state record without signalling unverified PIDs
service-tunnel remove myapp        # stop (if needed) + forget the entry
service-tunnel remove myapp --force
service-tunnel purge               # remove all stopped/expired entries (--force also detaches stuck stopping)
service-tunnel supervise           # persistent monitor loop (expiry & cleanup)
service-tunnel supervise --interval 10  # custom check interval in seconds (default: 5)
service-tunnel proxy --port 80     # run /path reverse proxy using routes.txt
service-tunnel routes list         # list /path -> upstream routes (with base site URLs)
service-tunnel routes set-site research-ai-lab.air.id [--strict-host]
service-tunnel routes add /iot http://127.0.0.1:13000 [--strip]
service-tunnel routes remove /iot
service-tunnel auth set-password   # set web dashboard username & password
service-tunnel auth rotate-token   # generate a Bearer API token
```

Every subcommand except `supervise` takes `--json` for machine-readable output.
`service-tunnel supervise` runs in the foreground; keep it running under a
service manager (such as systemd or a process supervisor) for continuous
background supervision.

### Headless Expiry and Supervision

Tunnels run as independent OS process sessions. In headless setups (such as pure
CLI usage without the Flask API running), **auto-expiry requires an active
monitor**:
- Run `service-tunnel supervise [--interval seconds]` in the foreground under
  a service manager or init daemon (e.g., systemd, supervisord).
- Alternatively, run `python3 -m service_tunnel.api`, which automatically runs
  a background supervisor thread during server execution.
- Note: Pure DNS methods (`nip.io` / `sslip.io`) create no background processes.
  Expiry marks their record expired in state, but DNS resolution to your host
  cannot be disabled at the network layer.

### WSGI / Custom Application Server Caveat
When running the Flask application via a custom WSGI/ASGI server (e.g.
`gunicorn -w 4 service_tunnel.api:app` or `uwsgi`), `api.main()` is bypassed and
the background supervisor thread is **not** spawned automatically. In custom
server deployments, keep `service-tunnel supervise` running as a separate
systemd unit, container, or service-manager task.

### Safe Process Termination & Migration Caveats
- **Signal Escalation**: When stopping or expiring tunnels, the system signals the tunnel process and process group first with `SIGTERM`. If processes remain after a timeout window, it escalates to `SIGKILL`.
- **Identity & PID Verification**: Before signalling a PID, the system verifies process identity (verifying `/proc` starttime, `ps` lstart, boot ID, command line matching expected method/port). If a PID was recycled by an unrelated process or identity is unverifiable, the system fails closed rather than signalling innocent processes.
- **Migration & Legacy Records**: Old tunnel records created by earlier versions that lack ownership metadata may not be safely verifiable if the original processes were terminated or recycled. In such cases, stop/remove will report a failure (`stopping` status with `cleanup_error`), preserving the state record until manually verified or cleaned.
- **Cleanup Retries**: If cleanup fails (e.g. process cannot be terminated immediately or permission issue), the record persists with status `stopping` and retains `cleanup_error`. It does not report false success. Both `stop` and `remove` actions can be retried from the CLI or dashboard, and the supervisor reaper will periodically retry pending cleanups.

**Defaults, if you don't specify `--method`/`--duration`: `cloudflared`,
`120` minutes.** Override per-deployment with env vars instead of flags:
`SERVICE_TUNNEL_DEFAULT_METHOD`, `SERVICE_TUNNEL_DEFAULT_DURATION_MINUTES`
(see `docker-compose.yml`).

## 3. REST API

Same engine as the CLI - start something from one, see/stop it from the
other. Run it with `python3 -m service_tunnel.api` or via Docker (below).

| | |
|---|---|
| `GET /healthz` | `{"status": "ok"}` (unauthenticated for healthchecks) |
| `GET/POST /login`, `POST /logout` | Web session login & logout (CSRF-protected) |
| `GET /api/auth/me` | `{"authenticated": true, "user": ..., "auth_enabled": bool}` |
| `GET /api/discover` | `{"docker": [...], "manual": [...]}` |
| `GET /api/tunnels` | list of tunnels, with live elapsed/remaining seconds, alive status, and any `cleanup_error` |
| `POST /api/tunnels` | start one. Body: `{"name", "port", "method"?, "duration_minutes"?, "indefinite"?}` - `method`/`duration_minutes` default to `cloudflared`/`120` when omitted |
| `POST /api/tunnels/<id>/stop` | `{"stopped": true}` on success (`?force=1` safely detaches stuck records without signalling unverified PIDs); `409` on cleanup failure; `404` if not found |
| `DELETE /api/tunnels/<id>` | `{"removed": true}` on success (`?force=1` safely forgets stuck records); `409` on cleanup failure; `404` if not found |
| `POST /api/tunnels/purge` | remove all stopped/expired entries (`?force=1` also detaches stuck `stopping` entries) |
| `GET /api/routes` | current `/path` routes, raw `routes.txt`, and embedded proxy status |
| `POST /api/routes` | add/update a route: `{"prefix": "/iot", "upstream": "http://127.0.0.1:13000", "strip": false}` |
| `PUT /api/routes` | replace all routes via `{"raw": "..."}` or `{"routes": [...]}` |
| `DELETE /api/routes?prefix=/iot` | delete a route by prefix |
| `PUT /api/proxy/site` | configure custom base domain/URL (`{"base_url": "https://research-ai-lab.air.id", "strict_host": false}`) |
| `POST /api/proxy/start`, `/stop` | start or stop the embedded `/path` reverse proxy |

## 3a. Authentication & Security

Web dashboard and API authentication is **enabled by default** (only `/healthz` and `/login` are public):
- On first startup, if `SERVICE_TUNNEL_AUTH_PASSWORD` / `SERVICE_TUNNEL_AUTH_PASSWORD_HASH` is not set, a strong random password is generated, saved hashed in `~/.service-tunnel/auth.json` (`0600`), and printed once on startup.
- Configure credentials via env vars (`SERVICE_TUNNEL_AUTH_USER`, `SERVICE_TUNNEL_AUTH_PASSWORD` or `SERVICE_TUNNEL_AUTH_PASSWORD_HASH`, `SERVICE_TUNNEL_API_TOKEN`, `SERVICE_TUNNEL_SECRET_KEY`) or via CLI (`service-tunnel auth set-password`, `service-tunnel auth rotate-token`).
- Browser sessions use `HttpOnly`, `SameSite=Lax` cookies, per-session CSRF tokens on all mutating requests, and per-IP login rate limiting.
- Non-browser API clients (curl, Prefect, scripts) can pass `Authorization: Bearer <token>` or HTTP Basic Auth.
- To explicitly disable auth (only for isolated local dev): set `SERVICE_TUNNEL_AUTH_DISABLED=1`.

## 4. Dashboard & Path Routing (`/path`)

Open `http://<host-lan-ip>:5000` (or `127.0.0.1:5000` if run locally) and sign in:
- **Tunnels (`/`)**: shows active tunnels with live countdown, Stop/Remove/Force Remove/Clear Stopped actions, and discovered services with one-click **+ Tunnel**.
- **Path Routing (`/routes`)**: configure `/prefix -> upstream [strip]` routes stored in `routes.txt` (default `~/.service-tunnel/routes.txt`, or override with `ROUTES_FILE`), edit routes visually or as raw `routes.txt`, and start/stop the `/path` HTTP + WebSocket reverse proxy (or run standalone via `service-tunnel proxy --port 80` / `python3 -m service_tunnel.api --proxy-port 80`).

Example `routes.txt`:
```text
# prefix  upstream [strip]
/iot http://127.0.0.1:13000
/arkiv http://127.0.0.1:13010
```

## 5. Which tunnel method to pick

| Method | Reachable from | Needs internet egress? |
|---|---|---|
| `cloudflared` *(default)* | Public internet | Yes (outbound only) - works fine with no public IP / behind NAT |
| `ngrok` | Public internet | Yes (outbound only) |
| `localhost.run` | Public internet | Yes (outbound SSH only) - no account, no download (uses the system `ssh`); valid TLS, but the free hostname is ephemeral and may rotate every few hours |
| `runlocal.eu` | Public internet | Yes (outbound only) - no account, but the free tier has a session TTL; requires `npm install -g runlocal` |
| `nip.io` / `sslip.io` | Only this private network | No - pure DNS, no process, can't expire on its own |

Pick `nip.io`/`sslip.io` explicitly (`--method nip.io`) for pure
intranet-only access; the default (`cloudflared`) is for when you want an
actual public URL despite the VM having no public IP of its own.

## 6. Docker (recommended way to run the API/dashboard)

```bash
docker compose up -d --build
```

Then open `http://<vm-ip>:5000`. CLI still works: `docker exec -it
service-tunnel service-tunnel list`.

**Why `network_mode: host`, `pid: host`, and the Docker socket mount** - the
app's whole job is to see and act on the *host*, not the container:

| Setting | Without it | With it |
|---|---|---|
| `network_mode: host` | `ss -tlnp` only sees the container's own (empty) ports; `localhost:<port>` isn't the host's `localhost` | sees every real listening port on the host; tunnels correctly reach the host's `localhost:<port>`; LAN-IP detection returns the host's real IP |
| `pid: host` | listening ports show no process name/PID | real host process names/PIDs |
| `/var/run/docker.sock` mount | no visibility into Docker at all | `docker ps`/`docker inspect` reach the host's real daemon |

This means **the container effectively has full visibility into, and
control over, the host's Docker daemon** - only run it on a host you trust,
keep built-in authentication enabled (and use HTTPS / a reverse proxy or
firewall rule if exposed beyond your trusted LAN). `network_mode: host` needs a real
Linux Docker Engine (your VM), not Docker Desktop.

To also bundle `ngrok` into the image, add this to the `Dockerfile`'s
`apt-get` block (before the `cloudflared` step) and add `ngrok` to the
package list:

```dockerfile
RUN curl -sSL https://ngrok-agent.s3.amazonaws.com/ngrok.asc \
      -o /etc/apt/trusted.gpg.d/ngrok.asc \
    && echo "deb https://ngrok-agent.s3.amazonaws.com buster main" \
      > /etc/apt/sources.list.d/ngrok.list \
    && apt-get update && apt-get install -y ngrok
```
then `docker exec -it service-tunnel ngrok config add-authtoken <token>` once.

`runlocal.eu` is not bundled the same way - it's an npm package, so add
Node.js + `npm install -g runlocal` to the image (or just run `runlocal` on
the host itself). `localhost.run` needs no download: only `openssh-client`,
which the image already ships.

## 7. Prefect

See `prefect/README.md` - flows for list/start/stop that call the REST API
over HTTP, plus setup and testing notes for `dev-prefect.air.id`.

## Notes / limits

- State: `~/.service-tunnel/tunnels.json` (or `/data` inside the container).
  `service-tunnel remove <name>` forgets a stopped entry.
- `--duration`/`duration_minutes` is enforced by this tool killing the
  tunnel process when time's up - it isn't a limit imposed by
  cloudflared/ngrok/nip.io themselves.
- Run `service-tunnel discover` as root (or `sudo ss -tlnp`) for process
  names/PIDs on ports owned by other users.
- Dev/ops convenience tool, not hardened for exposing sensitive production
  services straight to the public internet - put auth in front of anything
  sensitive before tunnelling it out with cloudflared/ngrok.
