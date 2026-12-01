"""
service_tunnel.auth - web dashboard and REST API authentication + CSRF protection.

Security model:
  - Enabled by default for all web/API endpoints except `/healthz`, `/login`, and `/logout`.
  - Explicitly disable only with `SERVICE_TUNNEL_AUTH_DISABLED=1`.
  - Credentials can be supplied via environment variables:
      SERVICE_TUNNEL_AUTH_USER          (default: "admin")
      SERVICE_TUNNEL_AUTH_PASSWORD      (plaintext password)
      SERVICE_TUNNEL_AUTH_PASSWORD_HASH (Werkzeug password hash)
      SERVICE_TUNNEL_API_TOKEN          (Bearer token for automation / scripts)
      SERVICE_TUNNEL_SECRET_KEY         (Flask session signing key)
  - When no password env var is configured, a strong random password is
    generated on first run, stored hashed in `<STATE_DIR>/auth.json` (0600),
    and returned once to the startup banner. Admins can change it anytime via
    `service-tunnel auth set-password`.
  - Supports browser session cookies (HttpOnly, SameSite=Lax) with per-session
    CSRF tokens on all mutating requests, plus `Authorization: Bearer <token>`
    and HTTP Basic Auth for non-browser API clients.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from werkzeug.security import check_password_hash, generate_password_hash

from . import tunnels

DEFAULT_USERNAME = "admin"
_DUMMY_HASH = generate_password_hash("dummy-timing-equalizer-value")


def auth_file() -> Path:
    return tunnels.STATE_DIR / "auth.json"


def is_auth_disabled() -> bool:
    val = os.environ.get("SERVICE_TUNNEL_AUTH_DISABLED", "").strip().lower()
    return val in ("1", "true", "yes", "on")


def _load_auth_config() -> dict:
    path = auth_file()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_auth_config(cfg: dict) -> None:
    tunnels._ensure_dirs()
    path = auth_file()
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def ensure_auth_initialized() -> dict:
    """
    Ensures a persistent secret_key and credentials exist in auth.json when
    auth is active and env password/hash is not set.
    Returns metadata dict including `generated_password` ONLY on initial creation.
    """
    with tunnels.state_lock():
        cfg = _load_auth_config()
        changed = False
        generated_password: str | None = None

        if not cfg.get("secret_key"):
            cfg["secret_key"] = secrets.token_hex(32)
            changed = True

        if not cfg.get("username"):
            cfg["username"] = os.environ.get("SERVICE_TUNNEL_AUTH_USER", DEFAULT_USERNAME)
            changed = True

        has_env_pw = bool(
            os.environ.get("SERVICE_TUNNEL_AUTH_PASSWORD")
            or os.environ.get("SERVICE_TUNNEL_AUTH_PASSWORD_HASH")
        )
        if not has_env_pw and not cfg.get("password_hash"):
            generated_password = secrets.token_urlsafe(16)
            cfg["password_hash"] = generate_password_hash(generated_password)
            changed = True

        if changed:
            _save_auth_config(cfg)

    return {
        "username": get_configured_username(cfg),
        "secret_key": get_secret_key(cfg),
        "generated_password": generated_password,
        "auth_file": str(auth_file()),
    }


def get_secret_key(cfg: dict | None = None) -> str:
    env_key = os.environ.get("SERVICE_TUNNEL_SECRET_KEY")
    if env_key:
        return env_key
    if cfg is None:
        cfg = _load_auth_config()
    if cfg.get("secret_key"):
        return str(cfg["secret_key"])
    info = ensure_auth_initialized()
    return info["secret_key"]


def get_configured_username(cfg: dict | None = None) -> str:
    env_user = os.environ.get("SERVICE_TUNNEL_AUTH_USER")
    if env_user:
        return env_user
    if cfg is None:
        cfg = _load_auth_config()
    return str(cfg.get("username") or DEFAULT_USERNAME)


def set_password(password: str, username: str | None = None) -> str:
    """Sets/updates the stored username and salted password hash in auth.json."""
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    if username is not None:
        username = username.strip()
        if not username or any(c.isspace() for c in username):
            raise ValueError("username must be non-empty without whitespace")
    with tunnels.state_lock():
        cfg = _load_auth_config()
        if not cfg.get("secret_key"):
            cfg["secret_key"] = secrets.token_hex(32)
        if username:
            cfg["username"] = username
        elif not cfg.get("username"):
            cfg["username"] = DEFAULT_USERNAME
        cfg["password_hash"] = generate_password_hash(password)
        _save_auth_config(cfg)
        return cfg["username"]


def rotate_api_token() -> str:
    """Generates a new random Bearer API token, persists its SHA-256 hash, and returns plaintext once."""
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with tunnels.state_lock():
        cfg = _load_auth_config()
        if not cfg.get("secret_key"):
            cfg["secret_key"] = secrets.token_hex(32)
        if not cfg.get("username"):
            cfg["username"] = DEFAULT_USERNAME
        cfg["api_token_hash"] = token_hash
        _save_auth_config(cfg)
    return token


def verify_credentials(username: str, password: str) -> bool:
    """Constant-time verification of username and password against env or auth.json."""
    if not isinstance(username, str) or not isinstance(password, str):
        return False

    cfg = _load_auth_config()
    expected_user = get_configured_username(cfg)
    user_ok = hmac.compare_digest(username.encode("utf-8"), expected_user.encode("utf-8"))

    env_pw = os.environ.get("SERVICE_TUNNEL_AUTH_PASSWORD")
    env_hash = os.environ.get("SERVICE_TUNNEL_AUTH_PASSWORD_HASH")
    stored_hash = cfg.get("password_hash")

    if env_pw:
        pw_ok = hmac.compare_digest(password.encode("utf-8"), env_pw.encode("utf-8"))
    elif env_hash:
        pw_ok = check_password_hash(env_hash, password)
    elif stored_hash:
        pw_ok = check_password_hash(stored_hash, password)
    else:
        check_password_hash(_DUMMY_HASH, password)
        pw_ok = False

    return bool(user_ok and pw_ok)


def verify_bearer_token(token: str) -> bool:
    """Constant-time verification of Bearer API token against env or stored SHA-256 hash."""
    if not isinstance(token, str) or not token:
        return False

    matched = False
    env_token = os.environ.get("SERVICE_TUNNEL_API_TOKEN")
    if env_token and hmac.compare_digest(token.encode("utf-8"), env_token.encode("utf-8")):
        matched = True

    cfg = _load_auth_config()
    stored_hash = cfg.get("api_token_hash")
    if stored_hash:
        candidate_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if hmac.compare_digest(candidate_hash, str(stored_hash)):
            matched = True

    return matched


def verify_authorization_header(auth_header: str | None) -> tuple[bool, str | None]:
    """
    Validates `Authorization: Bearer <token>` or `Authorization: Basic <b64>`.
    Returns (authenticated, principal_name).
    """
    if not auth_header:
        return False, None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2:
        return False, None
    scheme, value = parts[0].lower(), parts[1].strip()
    if scheme == "bearer":
        if verify_bearer_token(value):
            return True, "api-token"
        return False, None
    if scheme == "basic":
        try:
            decoded = base64.b64decode(value, validate=True).decode("utf-8")
        except Exception:
            return False, None
        if ":" not in decoded:
            return False, None
        user, pw = decoded.split(":", 1)
        if verify_credentials(user, pw):
            return True, user
        return False, None
    return False, None


def get_csrf_token(session_obj: dict) -> str:
    token = session_obj.get("_csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session_obj["_csrf_token"] = token
    return token


def verify_csrf(request_obj, session_obj: dict) -> bool:
    """
    Verifies CSRF token (header `X-CSRF-Token` or form `_csrf_token`) and
    same-origin `Origin`/`Referer` header if supplied by the browser.
    """
    expected = session_obj.get("_csrf_token")
    if not expected or not isinstance(expected, str):
        return False

    supplied = request_obj.headers.get("X-CSRF-Token")
    if not supplied:
        supplied = request_obj.form.get("_csrf_token")
    if not supplied or not isinstance(supplied, str):
        return False
    if not hmac.compare_digest(supplied, expected):
        return False

    # Same-origin guard when browser provides Origin or Referer
    allowed_hosts = {request_obj.host}
    xfh = request_obj.headers.get("X-Forwarded-Host")
    if xfh:
        first_xfh = xfh.split(",", 1)[0].strip()
        if first_xfh:
            allowed_hosts.add(first_xfh)

    origin = request_obj.headers.get("Origin")
    if origin:
        parsed = urlsplit(origin)
        if parsed.netloc not in allowed_hosts:
            return False
    else:
        referer = request_obj.headers.get("Referer")
        if referer:
            parsed = urlsplit(referer)
            if parsed.netloc and parsed.netloc not in allowed_hosts:
                return False

    return True


def is_safe_next_url(target: str | None) -> bool:
    """Prevents open redirects on ?next= after login."""
    if not target or not isinstance(target, str):
        return False
    if any(ch in target for ch in ("\r", "\n", "\\")):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


class LoginRateLimiter:
    """Bounded per-IP sliding-window rate limiter for login attempts."""

    def __init__(self, max_attempts: int = 10, window_seconds: float = 300.0, max_keys: int = 1024):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._attempts: dict[str, list[float]] = {}

    def _prune_key(self, key: str, now: float) -> list[float]:
        cutoff = now - self.window_seconds
        recent = [ts for ts in self._attempts.get(key, []) if ts > cutoff]
        if recent:
            self._attempts[key] = recent
        else:
            self._attempts.pop(key, None)
        return recent

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            recent = self._prune_key(key, now)
            return len(recent) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._attempts) >= self.max_keys and key not in self._attempts:
                # Evict stale entries first; if still full, drop oldest key
                for k in list(self._attempts):
                    self._prune_key(k, now)
                if len(self._attempts) >= self.max_keys:
                    oldest_key = min(self._attempts, key=lambda k: self._attempts[k][-1])
                    self._attempts.pop(oldest_key, None)
            recent = self._prune_key(key, now)
            recent.append(now)
            self._attempts[key] = recent

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)

    def clear_all(self) -> None:
        with self._lock:
            self._attempts.clear()
