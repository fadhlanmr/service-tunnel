#!/usr/bin/env bash
# discover.sh
# Lists what's running on this host: Docker containers first, then anything
# started manually (native processes) and relevant systemd services.
# Safe to run repeatedly; read-only, makes no changes to the system.

set -uo pipefail

BOLD='\033[1m'; BLUE='\033[1;34m'; GREEN='\033[1;32m'; YELLOW='\033[1;33m'; DIM='\033[2m'; NC='\033[0m'

# ---------------------------------------------------------------------------
# 1. Docker containers (preferred / primary source of services)
# ---------------------------------------------------------------------------
echo -e "${BOLD}${BLUE}== Docker containers ==${NC}"

DOCKER_PID_NAME=""   # accumulates "<pid>\t<container name>" lines, so the
                      # port-scan below can attribute host-network container
                      # ports to their real container instead of dropping them
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    if [ -z "$(docker ps -q)" ]; then
        echo -e "${DIM}  (docker is running, no containers up)${NC}"
    else
        printf "  %-22s %-26s %-10s %-8s %-30s\n" "NAME" "IMAGE" "STATUS" "PID" "PORTS"
        while IFS=$'\t' read -r id name image status ports; do
            pid=$(docker inspect -f '{{.State.Pid}}' "$id" 2>/dev/null)
            printf "  %-22s %-26s %-10s %-8s %-30s\n" "$name" "$image" "${status:0:10}" "${pid:-?}" "${ports:-none}"
            if [ -n "$pid" ] && [ "$pid" != "0" ]; then
                DOCKER_PID_NAME+="${pid}"$'\t'"${name}"$'\n'
            fi
        done < <(docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}')
    fi
else
    echo -e "${DIM}  docker not installed, or the daemon isn't running / not accessible${NC}"
fi

# ---------------------------------------------------------------------------
# 2. Everything listening on a TCP port that ISN'T a docker-proxy
#    (i.e. things started manually: `python app.py &`, a native nginx, etc.)
# ---------------------------------------------------------------------------
echo
echo -e "${BOLD}${GREEN}== Manually / natively run services (listening TCP ports) ==${NC}"
printf "  %-8s %-24s %-8s %-30s\n" "PORT" "PROCESS" "PID" "NOTE"

if ! command -v ss >/dev/null 2>&1; then
    echo -e "${DIM}  'ss' not found - install iproute2${NC}"
else
    SS_OUT="$(ss -tlnp 2>/dev/null | tail -n +2)"
    if [ -z "$SS_OUT" ]; then
        echo -e "${DIM}  (nothing listening, or run as root/sudo to see PIDs)${NC}"
    fi
    echo "$SS_OUT" | while read -r line; do
        local_addr=$(echo "$line" | awk '{print $4}')
        port="${local_addr##*:}"
        pid=$(echo "$line" | grep -oP 'pid=\K[0-9]+' || true)
        procname="?"
        note="manual"
        if [ -n "$pid" ]; then
            procname=$(ps -p "$pid" -o comm= 2>/dev/null || echo "?")
            if [ "$procname" = "docker-proxy" ] || echo "$DOCKER_PID_NAME" | grep -q "^${pid}"$'\t'; then
                continue   # already listed in the docker section
            fi
        else
            procname="(needs sudo for name/pid)"
        fi
        printf "  %-8s %-24s %-8s %-30s\n" "$port" "$procname" "${pid:-?}" "$note"
    done
fi

# ---------------------------------------------------------------------------
# 3. Common systemd-managed services, in case they're relevant but not
#    caught by the port scan (e.g. bound to a unix socket, or firewalled)
# ---------------------------------------------------------------------------
echo
echo -e "${BOLD}${YELLOW}== Active systemd services worth knowing about ==${NC}"
if command -v systemctl >/dev/null 2>&1; then
    MATCHES=$(systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | \
        awk '{print $1}' | \
        grep -Ei 'nginx|apache|httpd|mysql|maria|postgres|redis|mongo|ssh|samba|minio|grafana|prometheus|node|gunicorn|uwsgi|caddy' || true)
    if [ -z "$MATCHES" ]; then
        echo -e "${DIM}  (none of the common web/db services found active)${NC}"
    else
        echo "$MATCHES" | sed 's/^/  /'
    fi
else
    echo -e "${DIM}  systemctl not available${NC}"
fi

echo
echo -e "${DIM}Tip: pick a port from above and run:${NC}"
echo -e "  ${BOLD}service-tunnel start --name myapp --port <port> --method nip.io${NC}"
echo -e "${DIM}or start the dashboard for a point-and-click view:${NC}"
echo -e "  ${BOLD}service-tunnel discover${NC}  # or: docker compose up -d  -> dashboard on :5000"
