"""
Tests for web/API authentication, session login, Bearer/Basic auth, CSRF, rate limiting, and input validation.
"""
import base64
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from service_tunnel import api, auth, tunnels


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "STATE_FILE", tmp_path / "tunnels.json")
    monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    monkeypatch.setattr(tunnels, "LOG_DIR", tmp_path / "logs")
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_DISABLED", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_USER", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_PASSWORD", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_API_TOKEN", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_SECRET_KEY", raising=False)

    api._login_limiter.clear_all()
    api.app.secret_key = None
    api.app.config["TESTING"] = True
    api.app.config["AUTH_ENABLED"] = True
    auth.set_password("super-secret-pass-123", username="admin")
    try:
        with api.app.test_client() as client:
            yield client
    finally:
        api.app.config["AUTH_ENABLED"] = False
        api._login_limiter.clear_all()


def _extract_csrf_from_html(html: str) -> str:
    m = re.search(r'name="_csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


def _login_session(client, username="admin", password="super-secret-pass-123"):
    page = client.get("/login")
    assert page.status_code == 200
    csrf = _extract_csrf_from_html(page.data.decode("utf-8"))
    res = client.post(
        "/login",
        data={"username": username, "password": password, "_csrf_token": csrf},
        follow_redirects=False,
    )
    return res


def test_unauthenticated_redirects_pages_and_blocks_api(auth_client):
    assert auth_client.get("/healthz").status_code == 200

    res_root = auth_client.get("/")
    assert res_root.status_code == 302
    assert "/login" in res_root.headers["Location"]

    res_routes = auth_client.get("/routes")
    assert res_routes.status_code == 302
    assert "/login" in res_routes.headers["Location"]

    res_api = auth_client.get("/api/tunnels")
    assert res_api.status_code == 401
    assert res_api.get_json()["error"] == "authentication required"

    res_routes_api = auth_client.get("/api/routes")
    assert res_routes_api.status_code == 401


def test_session_login_csrf_and_logout(auth_client):
    res = _login_session(auth_client)
    assert res.status_code == 302
    assert res.headers["Location"].endswith("/")

    # Authenticated GETs work and emit security headers
    idx = auth_client.get("/")
    assert idx.status_code == 200
    assert idx.headers["X-Content-Type-Options"] == "nosniff"
    assert idx.headers["X-Frame-Options"] == "DENY"
    csrf = _extract_csrf_from_html(idx.data.decode("utf-8"))

    me = auth_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json() == {"authenticated": True, "user": "admin", "auth_enabled": True}
    assert me.headers["Cache-Control"] == "no-store"

    # Mutating request without CSRF token is rejected with 403
    no_csrf = auth_client.post("/api/routes", json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"})
    assert no_csrf.status_code == 403

    # Cross-origin Origin header is rejected even with valid CSRF token
    bad_origin = auth_client.post(
        "/api/routes",
        json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"},
        headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example.com"},
    )
    assert bad_origin.status_code == 403

    # Valid CSRF token succeeds
    ok = auth_client.post(
        "/api/routes",
        json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 201

    # Logout without CSRF rejected; with CSRF succeeds
    assert auth_client.post("/logout").status_code == 403
    out = auth_client.post("/logout", data={"_csrf_token": csrf})
    assert out.status_code == 302
    assert auth_client.get("/api/tunnels").status_code == 401


def test_open_redirect_blocked_on_login(auth_client):
    for evil in ("https://evil.com", "//evil.com/pwn", "/\\evil.com"):
        page = auth_client.get(f"/login?next={evil}")
        csrf = _extract_csrf_from_html(page.data.decode("utf-8"))
        res = auth_client.post(
            "/login",
            data={"username": "admin", "password": "super-secret-pass-123", "_csrf_token": csrf, "next": evil},
        )
        assert res.status_code == 302
        assert res.headers["Location"] == "/"
        auth_client.post("/logout", headers={"X-CSRF-Token": _extract_csrf_from_html(auth_client.get("/").data.decode())})


def test_login_rate_limiting(auth_client, monkeypatch):
    monkeypatch.setattr(api._login_limiter, "max_attempts", 3)
    page = auth_client.get("/login")
    csrf = _extract_csrf_from_html(page.data.decode("utf-8"))

    for _ in range(3):
        r = auth_client.post("/login", data={"username": "admin", "password": "wrong", "_csrf_token": csrf})
        assert r.status_code == 401

    r4 = auth_client.post("/login", data={"username": "admin", "password": "super-secret-pass-123", "_csrf_token": csrf})
    assert r4.status_code == 429


def test_bearer_and_basic_auth_for_api(auth_client, monkeypatch):
    token = auth.rotate_api_token()
    # Stored config must hold only a hash, never plaintext token
    raw_cfg = json.loads(auth.auth_file().read_text())
    assert token not in json.dumps(raw_cfg)
    assert "api_token_hash" in raw_cfg

    # Wrong bearer rejected
    assert auth_client.get("/api/tunnels", headers={"Authorization": "Bearer wrong"}).status_code == 401

    # Valid rotated bearer works (no CSRF needed for stateless header auth)
    r = auth_client.post(
        "/api/routes",
        json={"prefix": "/arkiv", "upstream": "http://127.0.0.1:13010"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 201

    # Env API token also works
    monkeypatch.setenv("SERVICE_TUNNEL_API_TOKEN", "env-secret-token-xyz")
    assert auth_client.get("/api/tunnels", headers={"Authorization": "Bearer env-secret-token-xyz"}).status_code == 200

    # HTTP Basic auth works
    b64 = base64.b64encode(b"admin:super-secret-pass-123").decode()
    assert auth_client.get("/api/tunnels", headers={"Authorization": f"Basic {b64}"}).status_code == 200


def test_first_run_generates_password_once(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_PASSWORD", raising=False)
    monkeypatch.delenv("SERVICE_TUNNEL_AUTH_PASSWORD_HASH", raising=False)

    first = auth.ensure_auth_initialized()
    assert first["generated_password"] is not None
    assert len(first["generated_password"]) >= 16
    assert auth.verify_credentials("admin", first["generated_password"]) is True

    # Subsequent call does not regenerate or expose password
    second = auth.ensure_auth_initialized()
    assert second["generated_password"] is None
    assert second["secret_key"] == first["secret_key"]


def test_auth_disabled_env_var(auth_client, monkeypatch):
    monkeypatch.setenv("SERVICE_TUNNEL_AUTH_DISABLED", "1")
    assert auth_client.get("/api/tunnels").status_code == 200
    assert auth_client.get("/").status_code == 200


def test_set_password_validation(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels, "STATE_DIR", tmp_path)
    monkeypatch.setattr(tunnels, "LOCK_FILE", tmp_path / "tunnels.lock")
    with pytest.raises(ValueError, match="at least 8"):
        auth.set_password("short")
    with pytest.raises(ValueError, match="username"):
        auth.set_password("longenough123", username="bad user")


def test_api_start_tunnel_rejects_csrf_text_plain_and_bad_inputs(auth_client):
    token = auth.rotate_api_token()
    hdrs = {"Authorization": f"Bearer {token}"}

    # text/plain body must be rejected (blocks simple cross-site POST CSRF)
    r_plain = auth_client.post(
        "/api/tunnels",
        data='{"name":"pwn","port":22}',
        content_type="text/plain",
        headers=hdrs,
    )
    assert r_plain.status_code == 400

    # Non-dict JSON body -> 400 (never 500)
    assert auth_client.post("/api/tunnels", json=[1, 2, 3], headers=hdrs).status_code == 400

    # Invalid duration_minutes -> 400 (never 500)
    for bad_dur in ("abc", 0, -5, True):
        r = auth_client.post(
            "/api/tunnels",
            json={"name": "app", "port": 8080, "method": "nip.io", "duration_minutes": bad_dur},
            headers=hdrs,
        )
        assert r.status_code == 400, f"expected 400 for duration_minutes={bad_dur!r}"

    # Invalid ports -> 400
    for bad_port in (0, -80, 70000, True, "abc"):
        r = auth_client.post(
            "/api/tunnels",
            json={"name": "app", "port": bad_port, "method": "nip.io"},
            headers=hdrs,
        )
        assert r.status_code == 400, f"expected 400 for port={bad_port!r}"


def test_subpath_prefix_via_x_forwarded_prefix_no_strip_and_strip(auth_client):
    """Mounting behind /service-tunnel keeps redirects, login, links, and APIs under /service-tunnel."""
    xfp = {"X-Forwarded-Prefix": "/service-tunnel", "X-Forwarded-Host": "research-lab.air.id"}

    # 1. Proxy WITHOUT strip forwards /service-tunnel directly
    r1 = auth_client.get("/service-tunnel", headers=xfp)
    assert r1.status_code == 302
    assert r1.headers["Location"] == "/service-tunnel/login?next=/service-tunnel/"

    # 2. Proxy WITH strip forwards / with X-Forwarded-Prefix: /service-tunnel
    r2 = auth_client.get("/", headers=xfp)
    assert r2.status_code == 302
    assert r2.headers["Location"] == "/service-tunnel/login?next=/service-tunnel/"

    # Login page renders form action under /service-tunnel/login
    login_page = auth_client.get("/service-tunnel/login?next=/service-tunnel/", headers=xfp)
    assert login_page.status_code == 200
    html = login_page.data.decode("utf-8")
    assert 'action="/service-tunnel/login"' in html
    csrf = _extract_csrf_from_html(html)

    # POST login with Origin matching X-Forwarded-Host succeeds and redirects to /service-tunnel/
    post_login = auth_client.post(
        "/service-tunnel/login",
        data={
            "username": "admin",
            "password": "super-secret-pass-123",
            "_csrf_token": csrf,
            "next": "/service-tunnel/",
        },
        headers={**xfp, "Origin": "https://research-lab.air.id"},
    )
    assert post_login.status_code == 302
    assert post_login.headers["Location"] == "/service-tunnel/"

    # Dashboard renders nav links and base-path meta tag under /service-tunnel
    dash = auth_client.get("/service-tunnel/", headers=xfp)
    assert dash.status_code == 200
    dash_html = dash.data.decode("utf-8")
    assert 'name="base-path" content="/service-tunnel"' in dash_html
    assert 'href="/service-tunnel/routes"' in dash_html
    assert 'action="/service-tunnel/logout"' in dash_html
    dash_csrf = _extract_csrf_from_html(dash_html)

    # API under /service-tunnel works with CSRF + X-Forwarded-Host Origin
    r_api = auth_client.post(
        "/service-tunnel/api/routes",
        json={"prefix": "/iot", "upstream": "http://127.0.0.1:13000"},
        headers={**xfp, "X-CSRF-Token": dash_csrf, "Origin": "https://research-lab.air.id"},
    )
    assert r_api.status_code == 201

    # Logout redirects back to /service-tunnel/login
    r_out = auth_client.post(
        "/service-tunnel/logout",
        data={"_csrf_token": dash_csrf},
        headers={**xfp, "Origin": "https://research-lab.air.id"},
    )
    assert r_out.status_code == 302
    assert r_out.headers["Location"] == "/service-tunnel/login"


def test_subpath_prefix_via_env_var_and_malicious_header_ignored(auth_client, monkeypatch):
    # Malicious X-Forwarded-Prefix headers are ignored safely
    assert api._sanitize_base_path("/bad\r\nheader") == ""
    for evil in ("//evil.com", "/../etc", "/bad?query", "http://evil.com"):
        r = auth_client.get("/", headers={"X-Forwarded-Prefix": evil})
        assert r.status_code == 302
        assert r.headers["Location"].startswith("/login?")

    # SERVICE_TUNNEL_BASE_PATH works even when external proxy doesn't send X-Forwarded-Prefix
    monkeypatch.setenv("SERVICE_TUNNEL_BASE_PATH", "/service-tunnel")
    r = auth_client.get("/service-tunnel")
    assert r.status_code == 302
    assert r.headers["Location"] == "/service-tunnel/login?next=/service-tunnel/"

