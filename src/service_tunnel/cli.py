#!/usr/bin/env python3
"""
service_tunnel.cli - command-line interface.

    service-tunnel discover
    service-tunnel list
    service-tunnel start --name myapp --port 8080
    service-tunnel start --name myapp --port 8080 --method nip.io --duration 30
    service-tunnel start --name myapp --port 8080 --indefinite
    service-tunnel stop myapp [--force]
    service-tunnel remove myapp [--force]
    service-tunnel purge [--force]
    service-tunnel supervise [--interval 5]
    service-tunnel proxy [--host 0.0.0.0] [--port 80] [--routes FILE]
    service-tunnel routes list|add|remove
    service-tunnel auth set-password|rotate-token

Defaults when --method/--duration are omitted: cloudflared, 120 minutes.
This is the same engine the REST API (service_tunnel.api) uses, so tunnels
started from one are visible/stoppable from the other.
"""
from __future__ import annotations

import argparse
import getpass
import json
import signal
import sys
import threading
from datetime import timedelta
from pathlib import Path

from . import auth, discover, proxy, supervisor, tunnels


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
    print(f"{'ID':<10}{'NAME':<16}{'PORT':<7}{'METHOD':<12}{'STATUS':<10}{'ELAPSED':<12}{'REMAINING':<12}URL")
    for e in entries:
        status = e['status']
        if e.get('cleanup_error'):
            status = f"{status} (!)"
        print(f"{e['id']:<10}{e['name']:<16}{e['port']:<7}{e['method']:<12}{status:<10}"
              f"{human(e['elapsed_seconds']):<12}{human(e['remaining_seconds']):<12}{e['url'] or '(pending)'}")
        if e.get('cleanup_error'):
            print(f"  └─ cleanup error: {e['cleanup_error']}")


def cmd_start(args):
    if not args.indefinite and args.duration <= 0:
        print("error: --duration must be greater than 0 (or use --indefinite)", file=sys.stderr)
        sys.exit(1)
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


def _find_entry(id_or_name: str) -> dict | None:
    for e in tunnels.load_state():
        if e.get("id") == id_or_name or e.get("name") == id_or_name:
            return e
    return None


def cmd_stop(args):
    force = bool(getattr(args, "force", False))
    ok = tunnels.stop_tunnel(args.id_or_name, force=True) if force else tunnels.stop_tunnel(args.id_or_name)
    if ok:
        if args.json:
            print(json.dumps({"stopped": True, **({"forced": True} if force else {})}))
        else:
            print("stopped (forced detach)" if force else "stopped")
        return

    entry = _find_entry(args.id_or_name)
    if entry:
        err = entry.get("cleanup_error") or "cleanup failure"
        if args.json:
            print(json.dumps({"stopped": False, "error": err}))
        else:
            print(f"error: failed to stop {args.id_or_name} ({err})", file=sys.stderr)
            print("  hint: verify no stray process remains, then retry with `--force` to detach state", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({"stopped": False, "error": "not found"}))
    else:
        print("not found", file=sys.stderr)
    sys.exit(1)


def cmd_remove(args):
    force = bool(getattr(args, "force", False))
    ok = tunnels.remove_tunnel(args.id_or_name, force=True) if force else tunnels.remove_tunnel(args.id_or_name)
    if ok:
        if args.json:
            print(json.dumps({"removed": True, **({"forced": True} if force else {})}))
        else:
            print("removed (forced)" if force else "removed")
        return

    entry = _find_entry(args.id_or_name)
    if entry:
        err = entry.get("cleanup_error") or "cleanup failure"
        if args.json:
            print(json.dumps({"removed": False, "error": err}))
        else:
            print(f"error: failed to remove {args.id_or_name} ({err})", file=sys.stderr)
            print("  hint: verify no stray process remains, then retry with `--force` to forget record", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({"removed": False, "error": "not found"}))
    else:
        print("not found", file=sys.stderr)
    sys.exit(1)


def cmd_purge(args):
    result = tunnels.purge_stopped(force=bool(args.force))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"removed {len(result['removed'])} stopped/expired tunnel(s)")
        for f in result["failed"]:
            print(f"  failed: {f['name']} ({f['id']}): {f['error']}", file=sys.stderr)
    if result["failed"]:
        sys.exit(1)


def cmd_supervise(args):
    stop_event = threading.Event()
    try:
        val = supervisor.validate_interval(args.interval)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)

    prev_term = None
    try:
        prev_term = signal.signal(signal.SIGTERM, lambda _s, _f: stop_event.set())
    except (ValueError, OSError):
        pass

    print(f"Supervising tunnels (cleanup interval: {val}s). Press Ctrl+C to stop.")
    try:
        supervisor.run_cleanup(stop_event, interval=val)
    except KeyboardInterrupt:
        stop_event.set()
        print("\nSupervisor stopped.")
    finally:
        if prev_term is not None:
            try:
                signal.signal(signal.SIGTERM, prev_term)
            except (ValueError, OSError):
                pass


def cmd_proxy(args):
    try:
        proxy.serve_forever(host=args.host, port=args.port, routes_file=args.routes)
    except OSError as e:
        print(f"error: failed to start proxy on {args.host}:{args.port}: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_routes_list(args):
    site = proxy.load_proxy_config()
    routes = proxy.attach_public_urls(proxy.load_routes(args.routes), site["base_url"])
    if args.json:
        print(json.dumps({
            "routes_file": str(args.routes or proxy.get_routes_file()),
            "site": site,
            "routes": routes,
        }, indent=2))
        return
    if site["base_url"]:
        strict = " (strict Host match)" if site["strict_host"] else ""
        print(f"Base site: {site['base_url']}{strict}")
    if not routes:
        print(f"(no routes configured in {args.routes or proxy.get_routes_file()})")
        return
    if site["base_url"]:
        print(f"{'PREFIX':<16}{'PUBLIC URL':<42}{'UPSTREAM':<30}STRIP")
        for r in routes:
            print(f"{r['prefix']:<16}{(r['public_url'] or '-'):<42}{r['upstream']:<30}{'yes' if r['strip'] else 'no'}")
    else:
        print(f"{'PREFIX':<20}{'UPSTREAM':<36}STRIP")
        for r in routes:
            print(f"{r['prefix']:<20}{r['upstream']:<36}{'yes' if r['strip'] else 'no'}")


def cmd_routes_set_site(args):
    strict = None
    if args.strict_host:
        strict = True
    elif args.no_strict_host:
        strict = False
    try:
        site = proxy.save_proxy_config(args.base_url, strict_host=strict)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps({"site": site}, indent=2))
        return
    if site["base_url"]:
        strict_note = " [strict Host match enabled]" if site["strict_host"] else ""
        print(f"base site set to {site['base_url']}{strict_note}")
    else:
        print("base site cleared")


def cmd_routes_add(args):
    try:
        routes = proxy.upsert_route(args.prefix, args.upstream, strip=args.strip, routes_file=args.routes)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps({"routes": routes}, indent=2))
    else:
        print(f"saved route {args.prefix} -> {args.upstream}" + (" (strip)" if args.strip else ""))


def cmd_routes_remove(args):
    try:
        deleted, routes = proxy.delete_route(args.prefix, routes_file=args.routes)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    if not deleted:
        if args.json:
            print(json.dumps({"removed": False, "error": "not found"}))
        else:
            print("not found", file=sys.stderr)
        sys.exit(1)
    if args.json:
        print(json.dumps({"removed": True, "routes": routes}, indent=2))
    else:
        print(f"removed route {args.prefix}")


def cmd_auth_set_password(args):
    pw = args.password
    if pw is None:
        pw = getpass.getpass("New password (min 8 chars): ")
        confirm = getpass.getpass("Confirm password: ")
        if pw != confirm:
            print("error: passwords do not match", file=sys.stderr)
            sys.exit(1)
    try:
        user = auth.set_password(pw, username=args.username)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"Updated password for user '{user}' in {auth.auth_file()}")


def cmd_auth_rotate_token(args):
    token = auth.rotate_api_token()
    if args.json:
        print(json.dumps({"api_token": token, "auth_file": str(auth.auth_file())}))
    else:
        print(f"New Bearer API token (shown once): {token}")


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
    st.add_argument("--force", action="store_true",
                    help="detach stuck state record if process identity cannot be verified (never kills unverified PIDs)")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_stop)

    r = sub.add_parser("remove", help="stop (if needed) and forget a tunnel entry")
    r.add_argument("id_or_name")
    r.add_argument("--force", action="store_true",
                   help="forget stuck state record if process identity cannot be verified (never kills unverified PIDs)")
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_remove)

    pg = sub.add_parser("purge", help="remove all stopped and expired tunnel entries")
    pg.add_argument("--force", action="store_true",
                    help="also detach and remove stuck 'stopping' entries without signalling unverified PIDs")
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(func=cmd_purge)

    sup = sub.add_parser("supervise", help="persistent monitor loop for background expiry and cleanup")
    sup.add_argument("--interval", type=float, default=5.0, help="seconds between reap cycles (default: 5)")
    sup.set_defaults(func=cmd_supervise)

    prx = sub.add_parser("proxy", help="run the /path reverse proxy server")
    prx.add_argument("--host", default="0.0.0.0")
    prx.add_argument("--port", type=int, default=80)
    prx.add_argument("--routes", type=Path, default=None, help="path to routes.txt")
    prx.set_defaults(func=cmd_proxy)

    rt = sub.add_parser("routes", help="manage /path -> upstream routes in routes.txt")
    rt_sub = rt.add_subparsers(dest="routes_cmd", required=True)

    rt_l = rt_sub.add_parser("list", help="list configured routes")
    rt_l.add_argument("--routes", type=Path, default=None)
    rt_l.add_argument("--json", action="store_true")
    rt_l.set_defaults(func=cmd_routes_list)

    rt_a = rt_sub.add_parser("add", help="add or update a route")
    rt_a.add_argument("prefix", help="URL path prefix, e.g. /iot")
    rt_a.add_argument("upstream", help="Upstream URL, e.g. http://127.0.0.1:13000")
    rt_a.add_argument("--strip", action="store_true", help="strip prefix before forwarding")
    rt_a.add_argument("--routes", type=Path, default=None)
    rt_a.add_argument("--json", action="store_true")
    rt_a.set_defaults(func=cmd_routes_add)

    rt_r = rt_sub.add_parser("remove", help="delete a route by prefix")
    rt_r.add_argument("prefix")
    rt_r.add_argument("--routes", type=Path, default=None)
    rt_r.add_argument("--json", action="store_true")
    rt_r.set_defaults(func=cmd_routes_remove)

    rt_s = rt_sub.add_parser("set-site", help="set custom base domain/URL for /path routes (e.g. research-ai-lab.air.id)")
    rt_s.add_argument("base_url", help="Base domain or URL (e.g. research-ai-lab.air.id or https://research-ai-lab.air.id; '' to clear)")
    rt_s_grp = rt_s.add_mutually_exclusive_group()
    rt_s_grp.add_argument("--strict-host", action="store_true", help="only route requests whose Host header matches this domain")
    rt_s_grp.add_argument("--no-strict-host", action="store_true", help="route requests for any Host header")
    rt_s.add_argument("--json", action="store_true")
    rt_s.set_defaults(func=cmd_routes_set_site)

    au = sub.add_parser("auth", help="manage web/API authentication credentials")
    au_sub = au.add_subparsers(dest="auth_cmd", required=True)

    au_pw = au_sub.add_parser("set-password", help="set web dashboard username and password")
    au_pw.add_argument("--username", default=None, help="username (default: keep existing or 'admin')")
    au_pw.add_argument("--password", default=None, help="password (prompts interactively if omitted)")
    au_pw.set_defaults(func=cmd_auth_set_password)

    au_tok = au_sub.add_parser("rotate-token", help="generate a new Bearer API token")
    au_tok.add_argument("--json", action="store_true")
    au_tok.set_defaults(func=cmd_auth_rotate_token)

    return p


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
