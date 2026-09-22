#!/usr/bin/env python3
"""
service_tunnel.api - REST API + visual dashboard, all in one Flask app.

Run:  python3 -m service_tunnel.api [--host 0.0.0.0] [--port 5000]
Open: http://<this-host-LAN-IP>:5000

REST contract (same engine the CLI uses - either can list/stop what the
other started):

  GET    /healthz                    -> {"status": "ok"}
  GET    /api/discover               -> {"docker": [...], "manual": [...]}
  GET    /api/tunnels                -> [ {tunnel}, ... ]
  POST   /api/tunnels                -> start a tunnel, body:
                                           {"name": str, "port": int,
                                            "method": str = "cloudflared",
                                            "duration_minutes": int = 120,
                                            "indefinite": bool = false}
                                         returns the created {tunnel}
  POST   /api/tunnels/<id>/stop      -> {"stopped": bool}
  DELETE /api/tunnels/<id>           -> {"removed": bool}
"""
from __future__ import annotations
import argparse
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from . import discover, tunnels

app = Flask(__name__, template_folder=str(Path(__file__).parent / "web"))


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


@app.get("/api/discover")
def api_discover():
    return jsonify(discover.list_all())


@app.get("/api/tunnels")
def api_list_tunnels():
    return jsonify(tunnels.list_tunnels())


@app.post("/api/tunnels")
def api_start_tunnel():
    body = request.get_json(force=True, silent=True) or {}
    if "port" not in body:
        return jsonify({"error": "'port' is required"}), 400
    name = body.get("name") or f"svc-{body['port']}"
    method = body.get("method", tunnels.DEFAULT_METHOD)
    if body.get("indefinite"):
        duration_seconds = None
    elif "duration_minutes" in body:
        duration_seconds = int(body["duration_minutes"]) * 60
    else:
        duration_seconds = tunnels.DEFAULT_DURATION_SECONDS
    try:
        entry = tunnels.add_tunnel(name, int(body["port"]), method, duration_seconds)
        return jsonify(entry), 201
    except (RuntimeError, ValueError, KeyError, TypeError) as e:
        return jsonify({"error": str(e)}), 400


@app.post("/api/tunnels/<id_or_name>/stop")
def api_stop_tunnel(id_or_name):
    return jsonify({"stopped": tunnels.stop_tunnel(id_or_name)})


@app.delete("/api/tunnels/<id_or_name>")
def api_remove_tunnel(id_or_name):
    return jsonify({"removed": tunnels.remove_tunnel(id_or_name)})


@app.get("/")
def index():
    return render_template("index.html")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0",
                         help="0.0.0.0 = reachable on your LAN; 127.0.0.1 = this machine only")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    lan_ip = tunnels.get_lan_ip()
    print(f"Dashboard/API starting - open http://{lan_ip}:{args.port} from any device on this network")
    print(f"Defaults: method={tunnels.DEFAULT_METHOD}, duration={tunnels.DEFAULT_DURATION_SECONDS // 60}min")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
