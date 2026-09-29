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
│   ├── tunnels.py            # the tunnel engine (nip.io/sslip.io/cloudflared/ngrok)
│   ├── api.py                # REST API + dashboard, one Flask app
│   ├── cli.py                # `service-tunnel discover|list|start|stop|remove`
│   └── web/index.html        # dashboard UI (served by api.py)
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
service-tunnel remove myapp        # stop (if needed) + forget the entry
```

Every subcommand takes `--json` for machine-readable output.

**Defaults, if you don't specify `--method`/`--duration`: `cloudflared`,
`120` minutes.** Override per-deployment with env vars instead of flags:
`SERVICE_TUNNEL_DEFAULT_METHOD`, `SERVICE_TUNNEL_DEFAULT_DURATION_MINUTES`
(see `docker-compose.yml`).

## 3. REST API

Same engine as the CLI - start something from one, see/stop it from the
other. Run it with `python3 -m service_tunnel.api` or via Docker (below).

| | |
|---|---|
| `GET /healthz` | `{"status": "ok"}` |
| `GET /api/discover` | `{"docker": [...], "manual": [...]}` |
| `GET /api/tunnels` | list of tunnels, with live elapsed/remaining seconds |
| `POST /api/tunnels` | start one. Body: `{"name", "port", "method"?, "duration_minutes"?, "indefinite"?}` - `method`/`duration_minutes` default to `cloudflared`/`120` when omitted |
| `POST /api/tunnels/<id>/stop` | `{"stopped": bool}` |
| `DELETE /api/tunnels/<id>` | `{"removed": bool}` |

## 4. Dashboard

Open `http://<host-lan-ip>:5000` (or `127.0.0.1:5000` if run locally).
Shows active tunnels with a live countdown and Stop/Remove buttons, and a
list of discovered services each with a one-click **+ Tunnel** (defaults to
cloudflared / 120 min unless you change the dropdown/duration/checkbox).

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
and don't expose port 5000 further than you need to (no auth built in; put
it behind a reverse proxy with auth, or a firewall rule, if it needs to be
reachable beyond your own trusted LAN). `network_mode: host` needs a real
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
