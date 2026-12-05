"""Minimal synthetic service node for the Docker cyber-range.

These nodes expose health/metadata only. They do not connect to real systems,
accept credentials, execute commands, or implement attack functionality. The
stateful deterministic mock API remains inside the isolated lab runner.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ServiceHandler(BaseHTTPRequestHandler):
    service_name = "synthetic-service"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path not in {"/health", "/metadata"}:
            self.send_error(404)
            return
        payload = {
            "status": "ok",
            "service": self.service_name,
            "synthetic": True,
            "read_only": True,
            "scope": "docker-internal-cyber-range",
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Synthetic internal service node")
    parser.add_argument("--name", required=True)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    handler = type("ConfiguredServiceHandler", (ServiceHandler,), {"service_name": args.name})
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"{args.name} synthetic service listening on {args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
