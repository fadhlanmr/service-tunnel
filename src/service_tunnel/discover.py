"""
service_tunnel.discover
Structured (JSON-friendly) service discovery, used by service_tunnel.api.

Docker containers are listed first, then anything listening on a TCP port
that ISN'T docker-managed (started manually). Any port that IS docker-managed
is always attributed to its container's real name + pid, never left as
"docker-proxy" / a raw host pid / dropped:

  - Bridge/NAT-published ports (`-p 8080:80`) - `docker ps` already reports
    these, so they're taken straight from there.
  - --network host containers - `docker ps` reports NO port mapping for
    these at all (there's nothing to map), so without extra work they'd
    silently vanish from discovery entirely. We cross-reference `ss -tlnp`'s
    pid against each container's real host pid and fold any match straight
    into that container's port list, so it shows up correctly too.
"""
from __future__ import annotations
import json
import re
import shutil
import subprocess


def _run(cmd: list[str]) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return out.stdout if out.returncode == 0 else ""
    except Exception:
        return ""


def docker_available() -> bool:
    return shutil.which("docker") is not None and _run(["docker", "info"]) != ""


def _container_map() -> list[dict]:
    """One row per running container: id, name, image, status, pid (the
    container's real host-side pid), and any *published* host ports
    `docker ps` reports (empty for --network host containers)."""
    if not docker_available():
        return []
    out = _run(["docker", "ps", "--format", "{{json .}}"])
    containers = []
    for line in out.splitlines():
        if not line.strip():
            continue
        try:
            c = json.loads(line)
        except json.JSONDecodeError:
            continue
        cid = c.get("ID", "")
        ports_raw = c.get("Ports", "") or ""
        host_ports = sorted(set(int(p) for p in re.findall(r":(\d+)->", ports_raw)))
        pid_str = _run(["docker", "inspect", "-f", "{{.State.Pid}}", cid]).strip()
        containers.append({
            "id": cid,
            "name": c.get("Names", "?"),
            "image": c.get("Image", "?"),
            "status": c.get("Status", "?"),
            "pid": int(pid_str) if pid_str.isdigit() and pid_str != "0" else None,
            "ports": host_ports,
            "raw_ports": ports_raw,
        })
    return containers


def _ss_listeners() -> list[dict]:
    """Every TCP listener on the host, raw: [{port, pid, procname}, ...]."""
    if not shutil.which("ss"):
        return []
    out = []
    seen_ports = set()
    for line in _run(["ss", "-tlnp"]).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        port = parts[3].rsplit(":", 1)[-1]
        if not port.isdigit() or port in seen_ports:
            continue
        m_pid = re.search(r'pid=(\d+)', line)
        m_name = re.search(r'users:\(\("([^"]+)"', line)
        seen_ports.add(port)
        out.append({
            "port": int(port),
            "pid": int(m_pid.group(1)) if m_pid else None,
            "procname": m_name.group(1) if m_name else "?",
        })
    return out


def _attribute_host_network_ports(containers: list[dict], listeners: list[dict]) -> None:
    """Mutates `containers`: for any listener whose pid IS a container's real
    pid (the --network host case), fold that port into the container's
    `ports` list if `docker ps` hadn't already reported it."""
    by_pid = {c["pid"]: c for c in containers if c["pid"]}
    for l in listeners:
        c = by_pid.get(l["pid"])
        if c and l["port"] not in c["ports"]:
            c["ports"].append(l["port"])
    for c in containers:
        c["ports"].sort()


def docker_services(containers: list[dict] | None = None, listeners: list[dict] | None = None) -> list[dict]:
    if containers is None:
        containers = _container_map()
        listeners = listeners if listeners is not None else _ss_listeners()
        _attribute_host_network_ports(containers, listeners)
    return [{
        "type": "docker",
        "name": c["name"],
        "image": c["image"],
        "status": c["status"],
        "pid": c["pid"],
        "ports": c["ports"] or None,
        "raw_ports": c["raw_ports"],
    } for c in containers]


def manual_services(containers: list[dict] | None = None, listeners: list[dict] | None = None) -> list[dict]:
    """Listening ports that are NOT docker-managed. A port is considered
    docker-managed if its owning process is docker-proxy, OR its pid is a
    container's real pid (host networking) - either way it's already
    represented (with the correct container name/pid) in docker_services(),
    so it's intentionally excluded here rather than duplicated."""
    if containers is None:
        containers = _container_map()
    if listeners is None:
        listeners = _ss_listeners()
    docker_pids = {c["pid"] for c in containers if c["pid"]}
    docker_ports = {p for c in containers for p in c["ports"]}
    services = []
    for l in listeners:
        if l["procname"] == "docker-proxy":
            continue  # published port - already listed under its container above
        if l["pid"] in docker_pids or l["port"] in docker_ports:
            continue  # host-network container port - already folded in above
        services.append({
            "type": "manual",
            "name": l["procname"],
            "port": l["port"],
            "pid": l["pid"],
        })
    return services


def list_all() -> dict:
    containers = _container_map()
    listeners = _ss_listeners()
    _attribute_host_network_ports(containers, listeners)
    return {
        "docker": docker_services(containers, listeners),
        "manual": manual_services(containers, listeners),
        "docker_daemon_available": docker_available(),
    }


if __name__ == "__main__":
    print(json.dumps(list_all(), indent=2))
