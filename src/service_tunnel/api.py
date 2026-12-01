#!/usr/bin/env python3
"""
service_tunnel.api - REST API + visual dashboard + /path routing UI, all in one Flask app.

Run:  python3 -m service_tunnel.api [--host 0.0.0.0] [--port 5000]
Open: http://<this-host-LAN-IP>:5000

REST contract (same engine the CLI uses - either can list/stop what the
other started):

  GET    /healthz                    -> {"status": "ok"}  (unauthenticated)
  GET    /login                      -> web login form
  POST   /login                      -> authenticate session
  POST   /logout                     -> clear session
  GET    /api/auth/me                -> {"authenticated": bool, "user": str | null, "auth_enabled": bool}
  GET    /api/discover               -> {"docker": [...], "manual": [...]}
  GET    /api/tunnels                -> [ {tunnel}, ... ]
  POST   /api/tunnels                -> start a tunnel
  POST   /api/tunnels/<id>/stop      -> {"stopped": bool} (?force=1 supported)
  DELETE /api/tunnels/<id>           -> {"removed": bool} (?force=1 supported)
  POST   /api/tunnels/purge          -> purge stopped/expired tunnels
  GET    /api/routes                 -> current path routes, raw routes.txt, proxy status
  POST   /api/routes                 -> upsert single /prefix -> upstream route
  PUT    /api/routes                 -> replace all routes (raw text or list)
  DELETE /api/routes                 -> delete route by prefix
  POST   /api/proxy/start            -> start embedded /path reverse proxy
  POST   /api/proxy/stop             -> stop embedded /path reverse proxy
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import threading

from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from flask.sessions import SecureCookieSessionInterface

from . import auth, discover, proxy, supervisor, tunnels

_SAFE_PREFIX_RE = re.compile(r"^/[A-Za-z0-9._~/-]{1,128}$")


def _sanitize_base_path(raw: str | None) -> str:
    """Validates a mount prefix (e.g. '/service-tunnel'); returns '' if empty/root/invalid."""
    if not raw or not isinstance(raw, str):
        return ""
    val = raw.split(",", 1)[0].strip()
    if not val or val == "/":
        return ""
    if not val.startswith("/"):
        val = "/" + val
    val = val.rstrip("/")
    if not val or "//" in val or not _SAFE_PREFIX_RE.fullmatch(val):
        return ""
    if any(seg in (".", "..") for seg in val.split("/")):
        return ""
    return val


class _PrefixMiddleware:
    """
    Allows mounting the Flask app behind a path-based reverse proxy (e.g.
    `https://research-lab.air.id/service-tunnel`) whether or not the proxy
    strips the prefix.

    Prefix source priority:
      1. `app.config["BASE_PATH"]` (e.g. `--base-path /service-tunnel`)
      2. `SERVICE_TUNNEL_BASE_PATH` environment variable
      3. `X-Forwarded-Prefix` request header
    """

    def __init__(self, wsgi_app, flask_app: Flask):
        self.wsgi_app = wsgi_app
        self.flask_app = flask_app

    def __call__(self, environ, start_response):
        configured = self.flask_app.config.get("BASE_PATH") or os.environ.get("SERVICE_TUNNEL_BASE_PATH")
        raw_prefix = configured if configured else environ.get("HTTP_X_FORWARDED_PREFIX")
        prefix = _sanitize_base_path(raw_prefix)
        if prefix:
            environ["SCRIPT_NAME"] = prefix
            path_info = environ.get("PATH_INFO", "")
            if path_info == prefix:
                environ["PATH_INFO"] = "/"
            elif path_info.startswith(prefix + "/"):
                environ["PATH_INFO"] = path_info[len(prefix):] or "/"
        return self.wsgi_app(environ, start_response)


class _LazySecretSessionInterface(SecureCookieSessionInterface):
    """Lazily loads/initializes app.secret_key before Flask opens the session (WSGI-safe)."""

    def open_session(self, app, request):
        if not app.secret_key and _auth_active():
            app.secret_key = auth.get_secret_key()
        return super().open_session(app, request)


app = Flask(__name__, template_folder=str(Path(__file__).parent / "web"))
app.wsgi_app = _PrefixMiddleware(app.wsgi_app, app)
app.session_interface = _LazySecretSessionInterface()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_NAME"] = "service_tunnel_session"

_login_limiter = auth.LoginRateLimiter()

_PUBLIC_PATHS = frozenset({"/healthz", "/login", "/logout"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _auth_active() -> bool:
    if auth.is_auth_disabled():
        return False
    if app.config.get("TESTING") and not app.config.get("AUTH_ENABLED"):
        return False
    return True


def _ensure_secret_key() -> None:
    if not app.secret_key:
        app.secret_key = auth.get_secret_key()


def _parse_bool_flag(val) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return False


def _request_wants_force() -> bool:
    if _parse_bool_flag(request.args.get("force")):
        return True
    if request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            return _parse_bool_flag(body.get("force"))
    return False


def _get_json_object() -> tuple[dict | None, tuple | None]:
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json"}), 400)
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None, (jsonify({"error": "JSON object body is required"}), 400)
    return body, None


@app.before_request
def _enforce_auth_and_csrf():
    g.auth_user = None
    g.auth_via = None

    if request.path in _PUBLIC_PATHS:
        return None

    if not _auth_active():
        return None

    _ensure_secret_key()

    # 1. Stateless API authentication via Authorization header (Bearer / Basic)
    auth_header = request.headers.get("Authorization")
    if auth_header:
        ok, principal = auth.verify_authorization_header(auth_header)
        if ok:
            g.auth_user = principal
            g.auth_via = "header"
            return None
        return (
            jsonify({"error": "invalid credentials"}),
            401,
            {"WWW-Authenticate": 'Bearer realm="service-tunnel"'},
        )

    # 2. Browser session cookie authentication
    sess_user = session.get("auth_user")
    if sess_user:
        g.auth_user = sess_user
        g.auth_via = "session"
        if request.method in _MUTATING_METHODS:
            if not auth.verify_csrf(request, session):
                return jsonify({"error": "invalid or missing CSRF token"}), 403
        return None

    # 3. Unauthenticated request
    if request.path.startswith("/api/"):
        return (
            jsonify({"error": "authentication required"}),
            401,
            {"WWW-Authenticate": 'Bearer realm="service-tunnel"'},
        )

    base_path = request.script_root or ""
    default_next = f"{base_path}/"
    req_path = f"{base_path}{request.path}"
    next_url = f"{req_path}?{request.query_string.decode('utf-8', 'ignore')}" if request.query_string else req_path
    if not auth.is_safe_next_url(next_url):
        next_url = default_next
    return redirect(url_for("login", next=next_url))


@app.after_request
def _security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if request.path.startswith("/api/") or request.path == "/login":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


@app.route("/login", methods=["GET", "POST"])
def login():
    _ensure_secret_key()
    base_path = request.script_root or ""
    default_next = f"{base_path}/"
    next_url = request.args.get("next") or request.form.get("next") or default_next
    if not auth.is_safe_next_url(next_url):
        next_url = default_next

    if not _auth_active() or session.get("auth_user"):
        return redirect(next_url)

    error = None
    status_code = 200
    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        if _login_limiter.is_limited(client_ip):
            error = "Too many failed login attempts. Please wait a few minutes."
            status_code = 429
        elif not auth.verify_csrf(request, session):
            error = "Invalid session token. Please refresh and try again."
            status_code = 403
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if auth.verify_credentials(username, password):
                _login_limiter.reset(client_ip)
                session.clear()
                session["auth_user"] = username
                auth.get_csrf_token(session)
                return redirect(next_url)
            _login_limiter.record_failure(client_ip)
            error = "Invalid username or password."
            status_code = 401

    csrf_token = auth.get_csrf_token(session)
    return (
        render_template(
            "login.html",
            error=error,
            next_url=next_url,
            csrf_token=csrf_token,
            base_path=base_path,
        ),
        status_code,
    )


@app.post("/logout")
def logout():
    _ensure_secret_key()
    if _auth_active() and session.get("auth_user"):
        if not auth.verify_csrf(request, session):
            return jsonify({"error": "invalid or missing CSRF token"}), 403
    session.clear()
    if request.is_json or "application/json" in request.headers.get("Accept", ""):
        return jsonify({"logged_out": True})
    return redirect(url_for("login"))


@app.get("/api/auth/me")
def api_auth_me():
    return jsonify({
        "authenticated": bool(g.auth_user) or not _auth_active(),
        "user": g.auth_user,
        "auth_enabled": _auth_active(),
    })


@app.get("/api/discover")
def api_discover():
    return jsonify(discover.list_all())


@app.get("/api/tunnels")
def api_list_tunnels():
    return jsonify(tunnels.list_tunnels())


@app.post("/api/tunnels")
def api_start_tunnel():
    body, err_resp = _get_json_object()
    if err_resp is not None:
        return err_resp
    if "port" not in body:
        return jsonify({"error": "'port' is required"}), 400
    try:
        raw_port = body["port"]
        if isinstance(raw_port, bool):
            raise ValueError("'port' must be an integer between 1 and 65535")
        port = int(raw_port)
        name = body.get("name") or f"svc-{port}"
        method = body.get("method", tunnels.DEFAULT_METHOD)
        if body.get("indefinite"):
            duration_seconds = None
        elif "duration_minutes" in body and body["duration_minutes"] is not None:
            raw_dur = body["duration_minutes"]
            if isinstance(raw_dur, bool):
                raise ValueError("'duration_minutes' must be a positive integer")
            dur_mins = int(raw_dur)
            if dur_mins <= 0:
                raise ValueError("'duration_minutes' must be greater than 0")
            duration_seconds = dur_mins * 60
        else:
            duration_seconds = tunnels.DEFAULT_DURATION_SECONDS

        entry = tunnels.add_tunnel(name, port, method, duration_seconds)
        return jsonify(entry), 201
    except (RuntimeError, ValueError, KeyError, TypeError) as e:
        return jsonify({"error": str(e)}), 400


def _find_entry(id_or_name: str) -> dict | None:
    for e in tunnels.load_state():
        if e.get("id") == id_or_name or e.get("name") == id_or_name:
            return e
    return None


@app.post("/api/tunnels/<id_or_name>/stop")
def api_stop_tunnel(id_or_name):
    force = _request_wants_force()
    ok = tunnels.stop_tunnel(id_or_name, force=True) if force else tunnels.stop_tunnel(id_or_name)
    if ok:
        return jsonify({"stopped": True, **({"forced": True} if force else {})})
    entry = _find_entry(id_or_name)
    if entry:
        error = entry.get("cleanup_error") or "Failed to stop tunnel process"
        return jsonify({"stopped": False, "error": error}), 409
    return jsonify({"stopped": False, "error": f"tunnel {id_or_name!r} not found"}), 404


@app.delete("/api/tunnels/<id_or_name>")
def api_remove_tunnel(id_or_name):
    force = _request_wants_force()
    ok = tunnels.remove_tunnel(id_or_name, force=True) if force else tunnels.remove_tunnel(id_or_name)
    if ok:
        return jsonify({"removed": True, **({"forced": True} if force else {})})
    entry = _find_entry(id_or_name)
    if entry:
        error = entry.get("cleanup_error") or "Failed to remove tunnel process"
        return jsonify({"removed": False, "error": error}), 409
    return jsonify({"removed": False, "error": f"tunnel {id_or_name!r} not found"}), 404


@app.post("/api/tunnels/purge")
def api_purge_stopped():
    force = _request_wants_force()
    result = tunnels.purge_stopped(force=force)
    status = 200 if not result["failed"] else 409
    return jsonify(result), status


# ---------------------------------------------------------------------------
# Path-based reverse proxy (/prefix -> upstream) routes API
# ---------------------------------------------------------------------------
@app.get("/api/routes")
def api_get_routes():
    site = proxy.load_proxy_config()
    routes = proxy.attach_public_urls(proxy.load_routes(), site["base_url"])
    return jsonify({
        "routes_file": str(proxy.get_routes_file()),
        "routes": routes,
        "raw": proxy.load_routes_raw(),
        "site": site,
        "proxy": proxy.proxy_controller.status(),
    })


@app.post("/api/routes")
def api_upsert_route():
    body, err_resp = _get_json_object()
    if err_resp is not None:
        return err_resp
    try:
        routes = proxy.upsert_route(
            body.get("prefix", ""),
            body.get("upstream", ""),
            strip=_parse_bool_flag(body.get("strip", False)),
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    site = proxy.load_proxy_config()
    return jsonify({
        "routes": proxy.attach_public_urls(routes, site["base_url"]),
        "raw": proxy.load_routes_raw(),
        "site": site,
        "routes_file": str(proxy.get_routes_file()),
    }), 201


@app.put("/api/routes")
def api_replace_routes():
    body, err_resp = _get_json_object()
    if err_resp is not None:
        return err_resp
    try:
        if "raw" in body:
            routes = proxy.save_routes_raw(body["raw"])
        elif "routes" in body:
            routes = proxy.save_routes(body["routes"])
        else:
            return jsonify({"error": "either 'raw' or 'routes' is required"}), 400
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    site = proxy.load_proxy_config()
    return jsonify({
        "routes": proxy.attach_public_urls(routes, site["base_url"]),
        "raw": proxy.load_routes_raw(),
        "site": site,
        "routes_file": str(proxy.get_routes_file()),
    })


@app.delete("/api/routes")
def api_delete_route():
    prefix = request.args.get("prefix")
    if not prefix and request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            prefix = body.get("prefix")
    if not prefix:
        return jsonify({"error": "'prefix' is required"}), 400
    try:
        deleted, routes = proxy.delete_route(prefix)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    if not deleted:
        return jsonify({"removed": False, "error": f"route {prefix!r} not found"}), 404
    site = proxy.load_proxy_config()
    return jsonify({
        "removed": True,
        "routes": proxy.attach_public_urls(routes, site["base_url"]),
        "raw": proxy.load_routes_raw(),
        "site": site,
    })


@app.route("/api/proxy/site", methods=["PUT", "POST"])
def api_proxy_set_site():
    body, err_resp = _get_json_object()
    if err_resp is not None:
        return err_resp
    if "base_url" not in body:
        return jsonify({"error": "'base_url' is required (pass empty string to clear)"}), 400
    strict_host = None
    if "strict_host" in body and body["strict_host"] is not None:
        strict_host = _parse_bool_flag(body["strict_host"])
    try:
        site = proxy.save_proxy_config(body.get("base_url"), strict_host=strict_host)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    routes = proxy.attach_public_urls(proxy.load_routes(), site["base_url"])
    return jsonify({"site": site, "routes": routes})


@app.post("/api/proxy/start")
def api_proxy_start():
    body = request.get_json(silent=True) if request.is_json else {}
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object body is required"}), 400
    host = body.get("host", "0.0.0.0")
    raw_port = body.get("port", proxy.proxy_controller.status()["port"])
    try:
        if isinstance(raw_port, bool):
            raise ValueError("port must be an integer between 1 and 65535")
        port = int(raw_port)
        st = proxy.proxy_controller.start(host=host, port=port)
        return jsonify(st)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 409


@app.post("/api/proxy/stop")
def api_proxy_stop():
    return jsonify(proxy.proxy_controller.stop())


# ---------------------------------------------------------------------------
# Web Dashboard pages
# ---------------------------------------------------------------------------
def _page_context() -> dict:
    csrf_token = ""
    if _auth_active():
        _ensure_secret_key()
        csrf_token = auth.get_csrf_token(session)
    return {
        "csrf_token": csrf_token,
        "auth_user": g.get("auth_user"),
        "auth_enabled": _auth_active(),
        "base_path": request.script_root or "",
    }


@app.get("/")
def index():
    return render_template("index.html", **_page_context())


@app.get("/routes")
def routes_page():
    return render_template("routes.html", **_page_context())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0",
                         help="0.0.0.0 = reachable on your LAN; 127.0.0.1 = this machine only")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--cleanup-interval", type=float, default=5.0,
                         help="seconds between periodic reap_expired runs (default: 5.0)")
    parser.add_argument("--proxy-port", type=int, default=None,
                         help="optional port to auto-start the embedded /path reverse proxy (e.g. 80)")
    parser.add_argument("--proxy-host", default="0.0.0.0",
                         help="bind host for the optional embedded /path reverse proxy")
    parser.add_argument("--base-path", default=os.environ.get("SERVICE_TUNNEL_BASE_PATH", ""),
                         help="optional URL prefix when mounted behind a reverse proxy (e.g. /service-tunnel)")
    args = parser.parse_args()
    if args.base_path:
        app.config["BASE_PATH"] = _sanitize_base_path(args.base_path)
    try:
        cleanup_interval = supervisor.validate_interval(args.cleanup_interval)
    except ValueError as e:
        parser.error(str(e))

    if not auth.is_auth_disabled():
        info = auth.ensure_auth_initialized()
        app.secret_key = info["secret_key"]
        print(f"Web/API auth enabled (user: {info['username']})")
        if info.get("generated_password"):
            print("================================================================")
            print("Generated initial dashboard password (saved hashed in auth.json):")
            print(f"  Username: {info['username']}")
            print(f"  Password: {info['generated_password']}")
            print("Change it anytime with: service-tunnel auth set-password")
            print("================================================================")
    else:
        print("WARNING: Web/API authentication is DISABLED (SERVICE_TUNNEL_AUTH_DISABLED=1)")

    if args.proxy_port is not None:
        st = proxy.proxy_controller.start(host=args.proxy_host, port=args.proxy_port)
        print(f"Path reverse proxy listening on http://{st['host']}:{st['port']} (routes: {st['routes_file']})")

    lan_ip = tunnels.get_lan_ip()
    print(f"Dashboard/API starting - open http://{lan_ip}:{args.port} from any device on this network")
    print(f"Defaults: method={tunnels.DEFAULT_METHOD}, duration={tunnels.DEFAULT_DURATION_SECONDS // 60}min")

    stop_event = threading.Event()
    cleanup_thread = threading.Thread(
        target=supervisor.run_cleanup,
        args=(stop_event, cleanup_interval),
        name="service-tunnel-supervisor",
        daemon=True,
    )
    cleanup_thread.start()
    try:
        app.run(host=args.host, port=args.port, debug=False)
    finally:
        proxy.proxy_controller.stop()
        stop_event.set()
        cleanup_thread.join(timeout=5.0)


if __name__ == "__main__":
    main()
