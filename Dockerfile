# service-tunnel - all-in-one web app (API + dashboard)
#
# This container needs to see and act on the HOST, not itself, so it's run
# with --network host --pid host and the host's docker.sock mounted (see
# docker-compose.yml). That's what lets it: list the host's real listening
# ports with real process names/PIDs, correctly attribute docker-managed
# ports (including --network host containers) to their real container
# name+pid, reach "localhost:<port>" meaning the HOST's localhost when
# opening tunnels, and report the host's real LAN IP for nip.io/sslip.io.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        openssh-client \
        procps \
        # docker.io \ python 3.12-slim ship with debian and it split the daemon and cli, so we install docker-cli, i think it's fine if it's not debian? untested
        docker-cli \
        curl \
        ca-certificates \
    && curl -fsSL -o /usr/local/bin/cloudflared \
        https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 \
    && chmod +x /usr/local/bin/cloudflared \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir .

COPY scripts/discover.sh /usr/local/bin/discover.sh
RUN chmod +x /usr/local/bin/discover.sh

# Tunnel/service state persists in a volume (see docker-compose.yml)
ENV TUNNEL_STATE_DIR=/data
VOLUME ["/data"]

EXPOSE 5000
CMD ["python3", "-m", "service_tunnel.api", "--host", "0.0.0.0", "--port", "5000"]
