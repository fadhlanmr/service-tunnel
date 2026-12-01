#!/usr/bin/env python3
"""
service_tunnel.proxy - Path-based HTTP & WebSocket reverse proxy and routes manager.

Routes each `/prefix` to its configured upstream app from `routes.txt`.
Unknown paths return a plain `404 not found`.

Route file format (`# prefix  upstream [strip]`):
    # prefix  upstream
    # One app per line. Unmatched paths return 404.
    /iot http://127.0.0.1:13000
    /arkiv http://127.0.0.1:13010
    /legacy http://127.0.0.1:13020 strip

Run standalone:
    python3 -m service_tunnel.proxy [--host 0.0.0.0] [--port 80] [--routes /path/to/routes.txt]
or via CLI:
    service-tunnel proxy --port 80
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import posixpath
import select
import signal
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import tunnels

DEFAULT_ROUTES_HEADER = (
    "# prefix  upstream [strip]\n"
    "# One app per line. Unknown paths return 404.\n"
    "# Example:\n"
    "# /iot http://127.0.0.1:13000\n"
    "# /arkiv http://127.0.0.1:13010\n"
)

HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})

# Default maximum buffered non-chunked request body size (64 MiB)
MAX_REQUEST_BODY_BYTES = 64 * 1024 * 1024


def get_routes_file() -> Path:
    env_path = os.environ.get("ROUTES_FILE")
    if env_path:
        return Path(env_path)
    return tunnels.STATE_DIR / "routes.txt"


def get_proxy_config_file() -> Path:
    env_path = os.environ.get("PROXY_CONFIG_FILE")
    if env_path:
        return Path(env_path)
    return tunnels.STATE_DIR / "proxy.json"


def validate_base_url(base_url: str | None) -> str:
    """
    Validates and normalizes the custom site / base domain for /path routing.
    Examples:
      - "research-ai-lab.air.id"       -> "https://research-ai-lab.air.id"
      - "https://research-ai-lab.air.id/" -> "https://research-ai-lab.air.id"
      - "http://192.168.1.10:8080"     -> "http://192.168.1.10:8080"
      - "" or None                     -> ""
    """
    if base_url is None:
        return ""
    if not isinstance(base_url, str):
        raise ValueError("base_url must be a string")
    raw = base_url.strip()
    if not raw:
        return ""
    if any(ch.isspace() or ch in "\r\n\x00\\" for ch in raw):
        raise ValueError(f"invalid base site {base_url!r}: contains forbidden characters")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"invalid base site {base_url!r}: scheme must be http or https")
    if not parts.hostname:
        raise ValueError(f"invalid base site {base_url!r}: missing domain/hostname")
    if parts.username or parts.password:
        raise ValueError(f"invalid base site {base_url!r}: credentials in URL are not allowed")
    try:
        port = parts.port
    except ValueError as e:
        raise ValueError(f"invalid base site {base_url!r}: {e}") from e
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"invalid base site {base_url!r}: port out of range")
    if parts.query or parts.fragment:
        raise ValueError(f"invalid base site {base_url!r}: query/fragment not allowed")
    path = parts.path.rstrip("/")
    if path and any(seg in (".", "..") for seg in path.split("/")):
        raise ValueError(f"invalid base site {base_url!r}: dot path segments not allowed")
    return f"{parts.scheme}://{parts.netloc}{path}"


def _enrich_proxy_config(cfg: dict) -> dict:
    base_url = cfg.get("base_url") or ""
    parts = urlsplit(base_url) if base_url else None
    return {
        "base_url": base_url,
        "hostname": (parts.hostname.lower() if parts and parts.hostname else ""),
        "scheme": (parts.scheme if parts and parts.scheme else "http"),
        "strict_host": bool(cfg.get("strict_host", False)),
    }


def load_proxy_config(config_file: Path | None = None) -> dict:
    """Loads custom proxy site config from proxy.json (falling back to env vars)."""
    path = config_file or get_proxy_config_file()
    data: dict = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError):
            data = {}

    if "base_url" not in data:
        env_site = os.environ.get("SERVICE_TUNNEL_PROXY_SITE") or os.environ.get("PROXY_BASE_URL") or ""
        if env_site:
            try:
                data["base_url"] = validate_base_url(env_site)
            except ValueError:
                data["base_url"] = ""
    else:
        try:
            data["base_url"] = validate_base_url(data.get("base_url"))
        except ValueError:
            data["base_url"] = ""

    if "strict_host" not in data:
        env_strict = os.environ.get("SERVICE_TUNNEL_PROXY_STRICT_HOST", "").strip().lower()
        data["strict_host"] = env_strict in ("1", "true", "yes", "on")

    return _enrich_proxy_config(data)


def save_proxy_config(
    base_url: str | None,
    strict_host: bool | None = None,
    config_file: Path | None = None,
) -> dict:
    """Validates and atomically persists custom site settings in proxy.json."""
    norm_url = validate_base_url(base_url)
    path = config_file or get_proxy_config_file()
    with tunnels.state_lock():
        existing = load_proxy_config(path)
        new_strict = existing["strict_host"] if strict_host is None else bool(strict_host)
        payload = {
            "base_url": norm_url,
            "strict_host": new_strict,
        }
        _atomic_write_routes(path, json.dumps(payload, indent=2) + "\n")
    return _enrich_proxy_config(payload)


def build_public_url(prefix: str, base_url: str | None) -> str | None:
    if not base_url:
        return None
    base = base_url.rstrip("/")
    if prefix == "/":
        return base + "/"
    return f"{base}{prefix}"


def attach_public_urls(routes: list[dict], base_url: str | None = None) -> list[dict]:
    if base_url is None:
        base_url = load_proxy_config().get("base_url") or ""
    return [
        {**r, "public_url": build_public_url(r["prefix"], base_url)}
        for r in routes
    ]


def normalize_prefix(prefix: str) -> str:
    """Validates and normalizes a URL path prefix (e.g. '/iot')."""
    if not isinstance(prefix, str):
        raise ValueError("prefix must be a string")
    raw = prefix.strip()
    if not raw:
        raise ValueError("prefix cannot be empty")
    if any(ch.isspace() or ch in "?#\r\n\x00\\" for ch in raw):
        raise ValueError(f"invalid prefix {prefix!r}: contains forbidden characters")
    if not raw.startswith("/"):
        raw = "/" + raw
    if "//" in raw:
        raise ValueError(f"invalid prefix {prefix!r}: empty path segment")
    segments = [seg for seg in raw.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise ValueError(f"invalid prefix {prefix!r}: dot path segments are not allowed")
    return "/" + "/".join(segments) if segments else "/"


def validate_upstream(upstream: str) -> str:
    """Validates an upstream URL (http:// or https:// with host and optional port)."""
    if not isinstance(upstream, str):
        raise ValueError("upstream must be a string")
    raw = upstream.strip()
    if not raw or any(ch.isspace() or ch in "\r\n\x00" for ch in raw):
        raise ValueError(f"invalid upstream {upstream!r}")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError(f"invalid upstream {upstream!r}: scheme must be http or https")
    if not parts.hostname:
        raise ValueError(f"invalid upstream {upstream!r}: missing hostname")
    if parts.username or parts.password:
        raise ValueError(f"invalid upstream {upstream!r}: credentials in URL are not allowed")
    try:
        port = parts.port
    except ValueError as e:
        raise ValueError(f"invalid upstream {upstream!r}: {e}") from e
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"invalid upstream {upstream!r}: port out of range")
    if parts.query or parts.fragment:
        raise ValueError(f"invalid upstream {upstream!r}: query/fragment not allowed")
    return raw.rstrip("/")


def parse_routes_text(text: str, strict: bool = False) -> list[dict]:
    """
    Parses routes.txt content into a list of dicts sorted longest-prefix-first:
      [{"prefix": "/iot", "upstream": "http://127.0.0.1:13000", "strip": False}, ...]
    """
    routes: list[dict] = []
    seen_prefixes: set[str] = set()

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or len(parts) > 3:
            if strict:
                raise ValueError(
                    f"line {lineno}: expected '<prefix> <upstream> [strip]', got {line!r}"
                )
            continue
        raw_prefix, raw_upstream = parts[0], parts[1]
        if len(parts) == 3:
            if parts[2] != "strip":
                if strict:
                    raise ValueError(
                        f"line {lineno}: unknown option {parts[2]!r} (only 'strip' is supported)"
                    )
                continue
            strip = True
        else:
            strip = False

        try:
            prefix = normalize_prefix(raw_prefix)
            upstream = validate_upstream(raw_upstream)
        except ValueError as e:
            if strict:
                raise ValueError(f"line {lineno}: {e}") from e
            continue

        if prefix in seen_prefixes:
            if strict:
                raise ValueError(f"line {lineno}: duplicate prefix {prefix!r}")
            continue
        seen_prefixes.add(prefix)
        routes.append({"prefix": prefix, "upstream": upstream, "strip": strip})

    routes.sort(key=lambda item: (-len(item["prefix"]), item["prefix"]))
    return routes


def format_route_line(route: dict) -> str:
    prefix = normalize_prefix(route["prefix"])
    upstream = validate_upstream(route["upstream"])
    strip = bool(route.get("strip", False))
    return f"{prefix} {upstream} strip" if strip else f"{prefix} {upstream}"


def load_routes_raw(routes_file: Path | None = None) -> str:
    path = routes_file or get_routes_file()
    if not path.exists():
        return DEFAULT_ROUTES_HEADER
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def load_routes(routes_file: Path | None = None) -> list[dict]:
    path = routes_file or get_routes_file()
    if not path.exists():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    return parse_routes_text(text, strict=False)


def _atomic_write_routes(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        tmp.write_text(text, encoding="utf-8")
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


def save_routes_raw(raw_text: str, routes_file: Path | None = None) -> list[dict]:
    """Validates raw routes.txt text strictly and writes it atomically."""
    if not isinstance(raw_text, str):
        raise ValueError("raw routes text must be a string")
    routes = parse_routes_text(raw_text, strict=True)
    normalized_text = raw_text if raw_text.endswith("\n") or not raw_text else raw_text + "\n"
    path = routes_file or get_routes_file()
    with tunnels.state_lock():
        _atomic_write_routes(path, normalized_text)
    return routes


def save_routes(routes: list[dict], routes_file: Path | None = None) -> list[dict]:
    """Validates a list of route dicts and writes routes.txt atomically."""
    if not isinstance(routes, list):
        raise ValueError("routes must be a list")
    lines = [
        "# prefix  upstream [strip]",
        "# One app per line. Unknown paths return 404.",
    ]
    seen: set[str] = set()
    validated: list[dict] = []
    for item in routes:
        if not isinstance(item, dict):
            raise ValueError("each route must be an object")
        prefix = normalize_prefix(item.get("prefix", ""))
        upstream = validate_upstream(item.get("upstream", ""))
        strip = bool(item.get("strip", False))
        if prefix in seen:
            raise ValueError(f"duplicate prefix {prefix!r}")
        seen.add(prefix)
        entry = {"prefix": prefix, "upstream": upstream, "strip": strip}
        validated.append(entry)
        lines.append(format_route_line(entry))
    text = "\n".join(lines) + "\n"
    path = routes_file or get_routes_file()
    with tunnels.state_lock():
        _atomic_write_routes(path, text)
    validated.sort(key=lambda item: (-len(item["prefix"]), item["prefix"]))
    return validated


def upsert_route(prefix: str, upstream: str, strip: bool = False,
                 routes_file: Path | None = None) -> list[dict]:
    """Adds or updates a single route while preserving existing comments in routes.txt."""
    norm_prefix = normalize_prefix(prefix)
    norm_upstream = validate_upstream(upstream)
    new_line = format_route_line({"prefix": norm_prefix, "upstream": norm_upstream, "strip": bool(strip)})
    path = routes_file or get_routes_file()

    with tunnels.state_lock():
        existing = load_routes_raw(path)
        out_lines = []
        replaced = False
        for raw in existing.splitlines():
            code = raw.split("#", 1)[0].strip()
            if code:
                parts = code.split()
                if len(parts) >= 2:
                    try:
                        if normalize_prefix(parts[0]) == norm_prefix:
                            if not replaced:
                                out_lines.append(new_line)
                                replaced = True
                            continue
                    except ValueError:
                        pass
            out_lines.append(raw)
        if not replaced:
            out_lines.append(new_line)
        new_text = "\n".join(out_lines) + "\n"
        routes = parse_routes_text(new_text, strict=True)
        _atomic_write_routes(path, new_text)
    return routes


def delete_route(prefix: str, routes_file: Path | None = None) -> tuple[bool, list[dict]]:
    """Deletes a route by prefix while preserving comments. Returns (deleted, remaining_routes)."""
    norm_prefix = normalize_prefix(prefix)
    path = routes_file or get_routes_file()

    with tunnels.state_lock():
        if not path.exists():
            return False, []
        existing = path.read_text(encoding="utf-8")
        out_lines = []
        removed = False
        for raw in existing.splitlines():
            code = raw.split("#", 1)[0].strip()
            if code:
                parts = code.split()
                if len(parts) >= 2:
                    try:
                        if normalize_prefix(parts[0]) == norm_prefix:
                            removed = True
                            continue
                    except ValueError:
                        pass
            out_lines.append(raw)
        if not removed:
            return False, parse_routes_text(existing, strict=False)
        new_text = "\n".join(out_lines) + "\n" if out_lines else ""
        routes = parse_routes_text(new_text, strict=False)
        _atomic_write_routes(path, new_text)
    return True, routes


class _RouteCache:
    """Thread-safe mtime/size-based cache for routes.txt hot reloading."""

    def __init__(self, routes_file: Path | None = None):
        self.routes_file = routes_file
        self._lock = threading.Lock()
        self._sig: tuple[Path, int, int] | None = None
        self._routes: list[dict] = []

    def get(self) -> list[dict]:
        path = self.routes_file or get_routes_file()
        try:
            st = path.stat()
            sig = (path, st.st_mtime_ns, st.st_size)
        except OSError:
            with self._lock:
                self._sig = None
                self._routes = []
            return []

        with self._lock:
            if self._sig == sig:
                return self._routes
        routes = load_routes(path)
        with self._lock:
            self._sig = sig
            self._routes = routes
        return routes


class _ProxyConfigCache:
    """Thread-safe mtime/size-based cache for proxy.json site config hot reloading."""

    def __init__(self, config_file: Path | None = None):
        self.config_file = config_file
        self._lock = threading.Lock()
        self._sig: tuple[Path, int, int] | None = None
        self._cfg: dict | None = None

    def get(self) -> dict:
        path = self.config_file or get_proxy_config_file()
        try:
            st = path.stat()
            sig = (path, st.st_mtime_ns, st.st_size)
        except OSError:
            return load_proxy_config(path)

        with self._lock:
            if self._sig == sig and self._cfg is not None:
                return self._cfg
        cfg = load_proxy_config(path)
        with self._lock:
            self._sig = sig
            self._cfg = cfg
        return cfg


def _extract_host_without_port(host_header: str | None) -> str:
    if not host_header:
        return ""
    raw = host_header.strip().lower()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end != -1 else raw
    return raw.rsplit(":", 1)[0] if ":" in raw else raw


def _has_path_traversal(raw_path: str) -> bool:
    """Checks for `..` segments or control characters in the request path."""
    if any(ch in raw_path for ch in ("\r", "\n", "\x00")):
        return True
    path_only = raw_path.split("?", 1)[0]
    for seg in path_only.split("/"):
        if seg == "..":
            return True
    return False


def match_route(raw_path: str, routes: list[dict]) -> dict | None:
    """Matches a request path against sorted routes (longest prefix first)."""
    path = raw_path.split("?", 1)[0]
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    for route in routes:
        prefix = route["prefix"]
        if prefix == "/":
            return route
        if path == prefix or path.startswith(prefix + "/"):
            return route
    return None


def compute_forwarded_path(raw_path: str, prefix: str, strip: bool, upstream: str = "") -> str:
    """Computes the target path+query sent to upstream, honoring optional `strip` and upstream base path."""
    path, _, query = raw_path.partition("?")
    if strip and prefix != "/":
        if path == prefix or path.rstrip("/") == prefix:
            path = "/"
        elif path.startswith(prefix + "/"):
            path = path[len(prefix):] or "/"
    base_path = urlsplit(upstream).path.rstrip("/") if upstream else ""
    if base_path:
        path = posixpath.normpath(base_path + "/" + path.lstrip("/"))
        if raw_path.split("?", 1)[0].endswith("/") and not path.endswith("/"):
            path += "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{path}?{query}" if query else path


def _connection_hop_headers(headers) -> set[str]:
    """Returns all hop-by-hop header names including any listed in `Connection`."""
    extra = set()
    for val in headers.get_all("Connection") or []:
        for token in val.split(","):
            tok = token.strip().lower()
            if tok:
                extra.add(tok)
    return set(HOP_BY_HOP) | extra


def _read_chunked_body(rfile, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> bytes:
    """Reads an HTTP/1.1 Transfer-Encoding: chunked request body safely."""
    chunks = bytearray()
    while True:
        size_line = rfile.readline(65536)
        if not size_line:
            raise ValueError("unexpected EOF in chunked body")
        size_token = size_line.split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError as e:
            raise ValueError("invalid chunk size") from e
        if chunk_size < 0:
            raise ValueError("negative chunk size")
        if chunk_size == 0:
            # Consume trailing headers until CRLF
            while True:
                trailer = rfile.readline(65536)
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        if len(chunks) + chunk_size > max_bytes:
            raise OverflowError("request body too large")
        data = rfile.read(chunk_size)
        if len(data) != chunk_size:
            raise ValueError("truncated chunk data")
        chunks.extend(data)
        crlf = rfile.read(2)
        if crlf != b"\r\n":
            raise ValueError("missing CRLF after chunk")
    return bytes(chunks)


class PathProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, BrokenPipeError, TimeoutError):
            self.close_connection = True

    def send_plain(self, code: int, text: str):
        data = text.encode("utf-8")
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _get_routes(self) -> list[dict]:
        cache = getattr(self.server, "route_cache", None)
        if cache is not None:
            return cache.get()
        return load_routes()

    def _get_site_config(self) -> dict:
        cache = getattr(self.server, "config_cache", None)
        if cache is not None:
            return cache.get()
        return load_proxy_config()

    def _build_forwarded_headers(self, prefix: str, include_hop: bool = False) -> dict[str, str]:
        hop = set() if include_hop else _connection_hop_headers(self.headers)
        collected: dict[str, list[str]] = {}
        orig_case: dict[str, str] = {}
        for key, value in self.headers.items():
            kl = key.lower()
            if not include_hop and (kl in hop or kl == "content-length"):
                continue
            orig_case.setdefault(kl, key)
            collected.setdefault(kl, []).append(value)

        headers: dict[str, str] = {}
        for kl, vals in collected.items():
            sep = "; " if kl == "cookie" else ", "
            headers[orig_case[kl]] = sep.join(vals)

        client_ip = self.client_address[0] if self.client_address else ""
        if client_ip:
            prev_xff = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")
            headers["X-Forwarded-For"] = f"{prev_xff}, {client_ip}" if prev_xff else client_ip
        host_hdr = self.headers.get("Host")
        if host_hdr:
            headers.setdefault("X-Forwarded-Host", host_hdr)
        site = self._get_site_config()
        default_proto = site.get("scheme") or "http"
        if not any(k.lower() == "x-forwarded-proto" for k in headers):
            headers["X-Forwarded-Proto"] = default_proto
        headers["X-Forwarded-Prefix"] = prefix
        return headers

    def dispatch_websocket(self, upstream: str, prefix: str, strip: bool):
        parts = urlsplit(upstream)
        use_tls = parts.scheme == "https"
        port = parts.port or (443 if use_tls else 80)
        try:
            raw_peer = socket.create_connection((parts.hostname, port), timeout=10)
            if use_tls:
                ctx = ssl.create_default_context()
                peer = ctx.wrap_socket(raw_peer, server_hostname=parts.hostname)
            else:
                peer = raw_peer
        except OSError:
            self.send_plain(502, "upstream unavailable\n")
            return

        self.close_connection = True
        try:
            raw_line = self.raw_requestline.decode("iso-8859-1")
            method, _target, version = raw_line.split(" ", 2)
            fwd_path = compute_forwarded_path(self.path, prefix, strip, upstream)
            if any(ch in fwd_path for ch in ("\r", "\n")):
                self.send_plain(400, "bad request\n")
                return
            hdrs = self._build_forwarded_headers(prefix, include_hop=True)
            header_block = "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
            req_bytes = f"{method} {fwd_path} {version}".encode("iso-8859-1") + header_block.encode("iso-8859-1") + b"\r\n"
            peer.sendall(req_bytes)
            peer.settimeout(None)
            self.connection.settimeout(None)
            sockets = (self.connection, peer)
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 1800)
                if exceptional or not readable:
                    break
                for current in readable:
                    data = current.recv(65536)
                    if not data:
                        return
                    (peer if current is self.connection else self.connection).sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            peer.close()

    def dispatch(self):
        if _has_path_traversal(self.path):
            self.send_plain(400, "bad request\n")
            return

        site = self._get_site_config()
        if site.get("strict_host") and site.get("hostname"):
            req_host = _extract_host_without_port(self.headers.get("Host"))
            if req_host != site["hostname"]:
                self.send_plain(404, "not found\n")
                return

        route = match_route(self.path, self._get_routes())
        if route is None:
            self.send_plain(404, "not found\n")
            return

        upstream = route["upstream"]
        prefix = route["prefix"]
        strip = route["strip"]

        conn_tokens = {token.strip().lower() for token in self.headers.get("Connection", "").split(",")}
        if (
            self.command == "GET"
            and self.headers.get("Upgrade", "").lower() == "websocket"
            and "upgrade" in conn_tokens
        ):
            self.dispatch_websocket(upstream, prefix, strip)
            return

        # Read request body safely
        body: bytes | None = None
        te = self.headers.get("Transfer-Encoding", "").lower()
        length_hdr = self.headers.get("Content-Length")
        if "chunked" in te:
            try:
                body = _read_chunked_body(self.rfile)
            except OverflowError:
                self.send_plain(413, "payload too large\n")
                return
            except ValueError:
                self.send_plain(400, "invalid chunked body\n")
                return
        elif length_hdr is not None:
            try:
                content_len = int(length_hdr.strip())
            except ValueError:
                self.send_plain(400, "invalid Content-Length\n")
                return
            if content_len < 0:
                self.send_plain(400, "invalid Content-Length\n")
                return
            if content_len > MAX_REQUEST_BODY_BYTES:
                self.send_plain(413, "payload too large\n")
                return
            body = self.rfile.read(content_len) if content_len > 0 else b""

        headers = self._build_forwarded_headers(prefix, include_hop=False)
        if body is not None:
            headers["Content-Length"] = str(len(body))

        parts = urlsplit(upstream)
        use_tls = parts.scheme == "https"
        port = parts.port or (443 if use_tls else 80)
        if use_tls:
            connection = http.client.HTTPSConnection(parts.hostname, port, timeout=300)
        else:
            connection = http.client.HTTPConnection(parts.hostname, port, timeout=300)

        try:
            fwd_path = compute_forwarded_path(self.path, prefix, strip, upstream)
            connection.request(self.command, fwd_path, body=body, headers=headers)
            response = connection.getresponse()
        except Exception:
            connection.close()
            self.send_plain(502, "upstream unavailable\n")
            return

        self.close_connection = True
        self.send_response(response.status, response.reason)
        resp_hop = _connection_hop_headers(response.msg)
        for key, value in response.getheaders():
            kl = key.lower()
            if kl in resp_hop:
                continue
            if kl == "location" and strip and prefix != "/":
                if (
                    value.startswith("/")
                    and not value.startswith("//")
                    and value != prefix
                    and not value.startswith(prefix + "/")
                    and not value.startswith(prefix + "?")
                ):
                    value = prefix + value
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command == "HEAD":
            connection.close()
            return
        try:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (ConnectionError, BrokenPipeError, TimeoutError):
            pass
        finally:
            connection.close()

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def do_PUT(self):
        self.dispatch()

    def do_PATCH(self):
        self.dispatch()

    def do_DELETE(self):
        self.dispatch()

    def do_HEAD(self):
        self.dispatch()

    def do_OPTIONS(self):
        self.dispatch()

    def log_message(self, fmt, *args):
        print("%s %s" % (self.address_string(), fmt % args), flush=True)


class PathProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        routes_file: Path | None = None,
        config_file: Path | None = None,
    ):
        self.route_cache = _RouteCache(routes_file)
        self.config_cache = _ProxyConfigCache(config_file)
        super().__init__(server_address, PathProxyHandler)


class ProxyController:
    """Manages an optional embedded PathProxyServer thread for the web dashboard/API."""

    def __init__(self):
        self._lock = threading.Lock()
        self._server: PathProxyServer | None = None
        self._thread: threading.Thread | None = None
        self._host: str = "0.0.0.0"
        self._port: int = int(os.environ.get("PORT", "80"))
        self._last_error: str | None = None

    def status(self) -> dict:
        with self._lock:
            running = self._server is not None and self._thread is not None and self._thread.is_alive()
            actual_port = self._server.server_address[1] if running and self._server else self._port
            return {
                "running": running,
                "host": self._host,
                "port": actual_port,
                "routes_file": str(get_routes_file()),
                "error": self._last_error,
            }

    def start(self, host: str = "0.0.0.0", port: int = 80, routes_file: Path | None = None) -> dict:
        if type(port) is not int or not (1 <= port <= 65535):
            raise ValueError(f"invalid proxy port {port!r}: must be 1-65535")
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be non-empty")
        host = host.strip()
        with self._lock:
            if self._server is not None and self._thread is not None and self._thread.is_alive():
                raise RuntimeError(f"proxy is already running on {self._host}:{self._server.server_address[1]}")
            try:
                srv = PathProxyServer((host, port), routes_file=routes_file)
            except OSError as e:
                self._last_error = str(e)
                raise RuntimeError(f"failed to bind proxy on {host}:{port}: {e}") from e
            t = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="service-tunnel-path-proxy",
                daemon=True,
            )
            t.start()
            self._server = srv
            self._thread = t
            self._host = host
            self._port = srv.server_address[1]
            self._last_error = None
            return {
                "running": True,
                "host": self._host,
                "port": self._port,
                "routes_file": str(routes_file or get_routes_file()),
                "error": None,
            }

    def stop(self) -> dict:
        with self._lock:
            srv = self._server
            t = self._thread
            self._server = None
            self._thread = None
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except OSError:
                pass
        if t is not None and t.is_alive():
            t.join(timeout=5.0)
        return self.status()


proxy_controller = ProxyController()


def serve_forever(host: str = "0.0.0.0", port: int = 80, routes_file: Path | None = None) -> None:
    """Runs the path reverse proxy in the foreground with graceful SIGINT/SIGTERM shutdown."""
    srv = PathProxyServer((host, port), routes_file=routes_file)
    path = routes_file or get_routes_file()
    print(f"Path reverse proxy listening on http://{host}:{srv.server_address[1]} (routes: {path})", flush=True)

    def _handle_stop(_signum, _frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    prev_term = None
    try:
        prev_term = signal.signal(signal.SIGTERM, _handle_stop)
    except (ValueError, OSError):
        pass
    try:
        srv.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        if prev_term is not None:
            try:
                signal.signal(signal.SIGTERM, prev_term)
            except (ValueError, OSError):
                pass


def main():
    parser = argparse.ArgumentParser(description="Path-based HTTP/WebSocket reverse proxy")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "80")))
    parser.add_argument("--routes", type=Path, default=None, help="path to routes.txt")
    args = parser.parse_args()
    serve_forever(host=args.host, port=args.port, routes_file=args.routes)


if __name__ == "__main__":
    main()
