#!/usr/bin/env python3
"""
service_tunnel.cli - command-line interface.

    service-tunnel discover
    service-tunnel list
    service-tunnel start --name myapp --port 8080
    service-tunnel start --name myapp --port 8080 --method nip.io --duration 30
    service-tunnel start --name myapp --port 8080 --indefinite
    service-tunnel stop myapp
    service-tunnel remove myapp

Defaults when --method/--duration are omitted: cloudflared, 120 minutes.
This is the same engine the REST API (service_tunnel.api) uses, so tunnels
started from one are visible/stoppable from the other.
"""
from __future__ import annotations
import argparse
import json
import sys
from datetime import timedelta

from . import discover, tunnels


def human(seconds) -> str:
    if seconds is None:
        return "-"
    return str(timedelta(seconds=max(0, int(seconds))))


def cmd_discover(args):
    data = discover.list_all()
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print("== Docker ==")
    if not data["docker_daemon_available"]:
        print("  docker not available")
    elif not data["docker"]:
        print("  (no containers running)")
    for c in data["docker"]:
        ports = ",".join(str(p) for p in (c["ports"] or [])) or "-"
        print(f"  {c['name']:<20} {c['image']:<25} pid={c['pid'] or '?':<8} ports={ports}")
    print("== Manual ==")
    if not data["manual"]:
        print("  (nothing else listening)")
    for s in data["manual"]:
        print(f"  {s['name']:<20} pid={s['pid'] or '?':<8} port={s['port']}")


def cmd_list(args):
    entries = tunnels.list_tunnels()
    if args.json:
        print(json.dumps(entries, indent=2))
        return
    if not entries:
        print("(no tunnels)")
        return
    print(f"{'ID':<10}{'NAME':<16}{'PORT':<7}{'METHOD':<12}{'STATUS':<9}{'ELAPSED':<12}{'REMAINING':<12}URL")
    for e in entries:
        print(f"{e['id']:<10}{e['name']:<16}{e['port']:<7}{e['method']:<12}{e['status']:<9}"
              f"{human(e['elapsed_seconds']):<12}{human(e['remaining_seconds']):<12}{e['url'] or '(pending)'}")


def cmd_start(args):
    duration_seconds = None if args.indefinite else args.duration * 60
    try:
        entry = tunnels.add_tunnel(args.name, args.port, args.method, duration_seconds)
    except (RuntimeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps(entry, indent=2))
        return
    if entry["url"]:
        print(f"[{entry['id']}] {entry['name']} -> {entry['url']}")
    else:
        print(f"[{entry['id']}] {entry['name']} tunnel starting... "
              f"(URL not ready yet - check `service-tunnel list` shortly, "
              f"or {entry.get('log_file')})")
    print(f"  {entry['note']}")
    print(f"  auto-stop in {human(duration_seconds)}" if duration_seconds else "  no auto-stop (indefinite)")


def cmd_stop(args):
    ok = tunnels.stop_tunnel(args.id_or_name)
    if args.json:
        print(json.dumps({"stopped": ok}))
    else:
        print("stopped" if ok else "not found")


def cmd_remove(args):
    ok = tunnels.remove_tunnel(args.id_or_name)
    if args.json:
        print(json.dumps({"removed": ok}))
    else:
        print("removed" if ok else "not found")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="service-tunnel", description="Discover local services and tunnel to them")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="list what's running (Docker first, then manual)")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_discover)

    l = sub.add_parser("list", help="list all tunnels")
    l.add_argument("--json", action="store_true")
    l.set_defaults(func=cmd_list)

    s = sub.add_parser("start", help="start a tunnel (default: cloudflared, 120 min)")
    s.add_argument("--name", required=True)
    s.add_argument("--port", required=True, type=int)
    s.add_argument("--method", default=tunnels.DEFAULT_METHOD,
                    choices=["nip.io", "sslip.io", "cloudflared", "ngrok",
                             "localhost.run", "runlocal.eu"])
    s.add_argument("--duration", type=int, default=tunnels.DEFAULT_DURATION_SECONDS // 60,
                    help="minutes before auto-stop (default: 120)")
    s.add_argument("--indefinite", action="store_true", help="never auto-stop")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_start)

    st = sub.add_parser("stop", help="stop a running tunnel by id or name")
    st.add_argument("id_or_name")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_stop)

    r = sub.add_parser("remove", help="stop (if needed) and forget a tunnel entry")
    r.add_argument("id_or_name")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_remove)

    return p


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
