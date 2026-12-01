"""
Tests for service_tunnel.proxy (/path reverse proxy, routes.txt management, WebSockets, and API/UI).
"""
import http.client
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import api, proxy, tunnels


@pytest.fixture
def isolated_routes(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    monkeypatch.setattr(tunnels, "LOG_DIR", tmp_path / "logs")
    monkeypatch.delenv("ROUTES_FILE", raising=False)
    yield tmp_path / "routes.txt"
    proxy.proxy_controller.stop()


def test_parse_routes_text_format_and_validation():
    raw = """
# prefix  upstream
# Tambah satu baris per aplikasi. Path lain tidak diteruskan ke Vue.
/iot http://127.0.0.1:13000
/arkiv http://127.0.0.1:13010
/iot/admin http://127.0.0.1:13020 strip
"""
    routes = proxy.parse_routes_text(raw, strict=True)
    # Longest prefix first
    assert [r["prefix"] for r in routes] == ["/iot/admin", "/arkiv", "/iot"]
    assert routes[0]["strip"] is True
    assert routes[1]["strip"] is False
    assert routes[2]["upstream"] == "http://127.0.0.1:13000"

    # Strict validation rejects bad lines, bad schemes, traversal, unknown options, duplicates
    for bad in [
        "/iot",
        "/iot ftp://127.0.0.1:13000",
        "/iot/../evil http://127.0.0.1:13000",
        "/iot http://127.0.0.1:13000 unknownopt",
        "/iot http://127.0.0.1:13000\n/iot http://127.0.0.1:13001",
        "/iot http://user:pass@127.0.0.1:13000",
    ]:
        with pytest.raises(ValueError):
            proxy.parse_routes_text(bad, strict=True)


def test_routes_upsert_delete_preserve_comments(isolated_routes):
    proxy.save_routes_raw(
        "# prefix  upstream\n"
        "# Tambah satu baris per aplikasi.\n"
        "/iot http://127.0.0.1:13000\n",
        routes_file=isolated_routes,
    )
    routes = proxy.upsert_route("/arkiv", "http://127.0.0.1:13010", routes_file=isolated_routes)
    assert len(routes) == 2
    text = isolated_routes.read_text()
    assert "# Tambah satu baris per aplikasi." in text
    assert "/arkiv http://127.0.0.1:13010" in text

    # Update existing prefix in place
    proxy.upsert_route("/iot", "http://127.0.0.1:14000", strip=True, routes_file=isolated_routes)
    routes = proxy.load_routes(isolated_routes)
    by_p = {r["prefix"]: r for r in routes}
    assert by_p["/iot"]["upstream"] == "http://127.0.0.1:14000"
    assert by_p["/iot"]["strip"] is True

    # Delete route
    deleted, remaining = proxy.delete_route("/iot", routes_file=isolated_routes)
    assert deleted is True
    assert [r["prefix"] for r in remaining] == ["/arkiv"]
    assert "# Tambah satu baris per aplikasi." in isolated_routes.read_text()


def _start_echo_upstream(tag: str):
    class EchoHandler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            payload = json.dumps({
                "tag": tag,
                "method": self.command,
                "path": self.path,
                "body": body,
                "xff": self.headers.get("X-Forwarded-For"),
                "xfp": self.headers.get("X-Forwarded-Prefix"),
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = _reply
        do_POST = _reply
        do_PUT = _reply
        do_DELETE = _reply
        do_HEAD = _reply

        def log_message(self, fmt, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), EchoHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def test_live_proxy_http_forwarding_strip_hot_reload_and_security(isolated_routes):
    up_iot = _start_echo_upstream("iot")
    up_arkiv = _start_echo_upstream("arkiv")
    up_strip = _start_echo_upstream("legacy")

    proxy.save_routes_raw(
        f"# prefix upstream\n"
        f"/iot http://127.0.0.1:{up_iot.server_address[1]}\n"
        f"/arkiv http://127.0.0.1:{up_arkiv.server_address[1]}\n"
        f"/legacy http://127.0.0.1:{up_strip.server_address[1]} strip\n",
        routes_file=isolated_routes,
    )

    prx = proxy.PathProxyServer(("127.0.0.1", 0), routes_file=isolated_routes)
    prx_port = prx.server_address[1]
    t = threading.Thread(target=prx.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", prx_port, timeout=5)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            return resp.status, data

        # /iot keeps prefix
        st, data = req("GET", "/iot/devices?active=1")
        assert st == 200
        j = json.loads(data)
        assert j["tag"] == "iot"
        assert j["path"] == "/iot/devices?active=1"
        assert j["xfp"] == "/iot"
        assert j["xff"]

        # /arkiv POST with body
        st, data = req("POST", "/arkiv/upload", body=b"hello-arkiv")
        assert st == 200
        j = json.loads(data)
        assert j["tag"] == "arkiv"
        assert j["method"] == "POST"
        assert j["body"] == "hello-arkiv"

        # /legacy strips prefix
        st, data = req("GET", "/legacy/v1/items?x=2")
        assert st == 200
        assert json.loads(data)["path"] == "/v1/items?x=2"
        st, data = req("GET", "/legacy")
        assert st == 200
        assert json.loads(data)["path"] == "/"

        # Unknown path returns plain 404
        st, data = req("GET", "/unknown/path")
        assert st == 404
        assert data == b"not found\n"

        # Path traversal attempt returns 400
        st, _ = req("GET", "/iot/../secret")
        assert st == 400

        # Malformed Content-Length returns 400
        st, _ = req("POST", "/iot/x", headers={"Content-Length": "notanumber"})
        assert st == 400

        # Chunked transfer-encoding request body works
        raw_sock = socket.create_connection(("127.0.0.1", prx_port), timeout=5)
        raw_sock.sendall(
            b"POST /arkiv/chunk HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"5\r\nhello\r\n"
            b"6\r\n world\r\n"
            b"0\r\n\r\n"
        )
        raw_resp = b""
        while True:
            chunk = raw_sock.recv(4096)
            if not chunk:
                break
            raw_resp += chunk
        raw_sock.close()
        assert b"200 OK" in raw_resp
        assert b'"body": "hello world"' in raw_resp

        # Hot reload: adding a new route works immediately without restart
        proxy.upsert_route("/newapp", f"http://127.0.0.1:{up_iot.server_address[1]}", strip=True, routes_file=isolated_routes)
        st, data = req("GET", "/newapp/ping")
        assert st == 200
        assert json.loads(data)["path"] == "/ping"
    finally:
        prx.shutdown()
        prx.server_close()
        up_iot.shutdown()
        up_iot.server_close()
        up_arkiv.shutdown()
        up_arkiv.server_close()
        up_strip.shutdown()
        up_strip.server_close()


def test_live_proxy_websocket_relay(isolated_routes):
    # Minimal mock WebSocket upstream that accepts upgrade and echoes one frame
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    up_port = srv_sock.getsockname()[1]
    seen_req = []

    def ws_upstream():
        conn, _ = srv_sock.accept()
        try:
            req = conn.recv(4096)
            seen_req.append(req)
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n\r\n"
            )
            msg = conn.recv(4096)
            conn.sendall(b"echo:" + msg)
        finally:
            conn.close()

    t_up = threading.Thread(target=ws_upstream, daemon=True)
    t_up.start()

    proxy.save_routes_raw(f"/ws http://127.0.0.1:{up_port} strip\n", routes_file=isolated_routes)
    prx = proxy.PathProxyServer(("127.0.0.1", 0), routes_file=isolated_routes)
    prx_port = prx.server_address[1]
    t_prx = threading.Thread(target=prx.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t_prx.start()

    try:
        cli = socket.create_connection(("127.0.0.1", prx_port), timeout=5)
        cli.sendall(
            b"GET /ws/stream HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n\r\n"
        )
        handshake = cli.recv(4096)
        assert b"101 Switching Protocols" in handshake
        cli.sendall(b"ping-payload")
        echoed = cli.recv(4096)
        assert echoed == b"echo:ping-payload"
        cli.close()
        t_up.join(timeout=2)
        assert seen_req and seen_req[0].startswith(b"GET /stream HTTP/1.1")
    finally:
        prx.shutdown()
        prx.server_close()
        srv_sock.close()


def test_routes_web_page_and_api_crud(isolated_routes):
    api.app.config["TESTING"] = True
    api.app.config["AUTH_ENABLED"] = False
    with api.app.test_client() as client:
        page = client.get("/routes")
        assert page.status_code == 200
        assert b"Path Routing" in page.data

        r0 = client.get("/api/routes")
        assert r0.status_code == 200
        assert r0.get_json()["routes"] == []

        r1 = client.post("/api/routes", json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"})
        assert r1.status_code == 201
        assert len(r1.get_json()["routes"]) == 1

        r2 = client.put(
            "/api/routes",
            json={"raw": "# prefix upstream\n/iot http://127.0.0.1:13000\n/arkiv http://127.0.0.1:13010\n"},
        )
        assert r2.status_code == 200
        assert len(r2.get_json()["routes"]) == 2

        # Bad raw text rejected with 400
        r_bad = client.put("/api/routes", json={"raw": "/bad ftp://127.0.0.1:9999\n"})
        assert r_bad.status_code == 400

        # Delete route
        r_del = client.delete("/api/routes?prefix=/iot")
        assert r_del.status_code == 200
        assert [r["prefix"] for r in r_del.get_json()["routes"]] == ["/arkiv"]

        # Start and stop embedded proxy on an ephemeral port
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
        sock.close()

        r_start = client.post("/api/proxy/start", json={"host": "127.0.0.1", "port": free_port})
        assert r_start.status_code == 200
        assert r_start.get_json()["running"] is True
        assert r_start.get_json()["port"] == free_port

        r_stop = client.post("/api/proxy/stop")
        assert r_stop.status_code == 200
        assert r_stop.get_json()["running"] is False


def test_custom_site_validation_persistence_and_public_urls(isolated_routes, monkeypatch):
    monkeypatch.delenv("SERVICE_TUNNEL_PROXY_SITE", raising=False)
    monkeypatch.delenv("PROXY_BASE_URL", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_PROXY_STRICT_HOST", raising=False)

    # Bare domain normalizes to https://<domain>
    assert proxy.validate_base_url("research-ai-lab.air.id") == "https://research-ai-lab.air.id"
    assert proxy.validate_base_url("https://research-ai-lab.air.id/") == "https://research-ai-lab.air.id"
    assert proxy.validate_base_url("http://192.168.1.10:8080/") == "http://192.168.1.10:8080"
    assert proxy.validate_base_url("") == ""

    for bad in ("ftp://research-ai-lab.air.id", "https://user:pass@research-ai-lab.air.id", "bad domain"):
        with pytest.raises(ValueError):
            proxy.validate_base_url(bad)

    site = proxy.save_proxy_config("research-ai-lab.air.id", strict_host=True)
    assert site["base_url"] == "https://research-ai-lab.air.id"
    assert site["hostname"] == "research-ai-lab.air.id"
    assert site["scheme"] == "https"
    assert site["strict_host"] is True

    reloaded = proxy.load_proxy_config()
    assert reloaded == site

    proxy.save_routes_raw(
        "/iot http://127.0.0.1:13000\n/arkiv http://127.0.0.1:13010\n",
        routes_file=isolated_routes,
    )
    enriched = proxy.attach_public_urls(proxy.load_routes(isolated_routes))
    by_p = {r["prefix"]: r["public_url"] for r in enriched}
    assert by_p["/iot"] == "https://research-ai-lab.air.id/iot"
    assert by_p["/arkiv"] == "https://research-ai-lab.air.id/arkiv"


def test_live_proxy_strict_host_and_forwarded_proto_from_site(isolated_routes, monkeypatch):
    up = _start_echo_upstream("iot")
    cfg_file = isolated_routes.parent / "proxy.json"
    proxy.save_proxy_config("research-ai-lab.air.id", strict_host=True, config_file=cfg_file)
    proxy.save_routes_raw(f"/iot http://127.0.0.1:{up.server_address[1]}\n", routes_file=isolated_routes)

    prx = proxy.PathProxyServer(("127.0.0.1", 0), routes_file=isolated_routes, config_file=cfg_file)
    prx_port = prx.server_address[1]
    t = threading.Thread(target=prx.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    t.start()

    try:
        # Wrong Host rejected with 404 when strict_host=True
        conn = http.client.HTTPConnection("127.0.0.1", prx_port, timeout=5)
        conn.request("GET", "/iot/ping", headers={"Host": "other.example.com"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 404

        # Matching Host (with or without :port) succeeds and forwards
        conn = http.client.HTTPConnection("127.0.0.1", prx_port, timeout=5)
        conn.request("GET", "/iot/ping", headers={"Host": "research-ai-lab.air.id:80"})
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        assert resp.status == 200
        assert body["tag"] == "iot"
        assert body["path"] == "/iot/ping"
    finally:
        prx.shutdown()
        prx.server_close()
        up.shutdown()
        up.server_close()


def test_api_and_cli_set_site(isolated_routes, capsys):
    from service_tunnel import cli

    api.app.config["TESTING"] = True
    api.app.config["AUTH_ENABLED"] = False
    with api.app.test_client() as client:
        client.post("/api/routes", json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"})
        r_site = client.put(
            "/api/proxy/site",
            json={"base_url": "research-ai-lab.air.id", "strict_host": False},
        )
        assert r_site.status_code == 200
        data = r_site.get_json()
        assert data["site"]["base_url"] == "https://research-ai-lab.air.id"
        assert data["routes"][0]["public_url"] == "https://research-ai-lab.air.id/iot"

        r_get = client.get("/api/routes")
        assert r_get.status_code == 200
        assert r_get.get_json()["site"]["base_url"] == "https://research-ai-lab.air.id"
        assert r_get.get_json()["routes"][0]["public_url"] == "https://research-ai-lab.air.id/iot"

        # Invalid site rejected with 400
        assert client.put("/api/proxy/site", json={"base_url": "ftp://bad.host"}).status_code == 400

    # CLI set-site works
    args = cli.build_parser().parse_args(["routes", "set-site", "research-ai-lab.air.id", "--strict-host"])
    cli.cmd_routes_set_site(args)
    out = capsys.readouterr().out
    assert "https://research-ai-lab.air.id" in out
    assert proxy.load_proxy_config()["strict_host"] is True


def test_proxy_strip_rewrites_root_relative_location_redirects(isolated_routes):
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "/login?next=/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt, *args):
            pass

    up = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    proxy.save_routes_raw(f"/myapp http://127.0.0.1:{up.server_address[1]} strip\n", routes_file=isolated_routes)
    prx = proxy.PathProxyServer(("127.0.0.1", 0), routes_file=isolated_routes)
    threading.Thread(target=prx.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()

    try:
        conn = http.client.HTTPConnection("127.0.0.1", prx.server_address[1], timeout=5)
        conn.request("GET", "/myapp")
        resp = conn.getresponse()
        resp.read()
        loc = resp.getheader("Location")
        conn.close()
        assert resp.status == 302
        assert loc == "/myapp/login?next=/"
    finally:
        prx.shutdown()
        prx.server_close()
        up.shutdown()
        up.server_close()


