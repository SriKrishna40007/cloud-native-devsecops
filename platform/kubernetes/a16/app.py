"""A16 lab workload: health probes and controlled CPU load."""

import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def enabled(name: str) -> bool:
    return os.getenv(name, "false").lower() == "true"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/startupz":
            delay = int(os.getenv("A16_STARTUP_DELAY_SECONDS", "0"))
            if time.monotonic() - STARTED_AT < delay:
                self.send_error(503, "startup in progress")
                return
            self.respond(200, "started")
            return

        if path == "/readyz":
            if enabled("A16_FAIL_READINESS"):
                self.respond(503, "not ready")
            else:
                self.respond(200, "ready")
            return

        if path == "/healthz":
            if enabled("A16_FAIL_LIVENESS"):
                self.respond(500, "unhealthy")
            else:
                self.respond(200, "healthy")
            return

        if path == "/burn":
            params = parse_qs(parsed.query)
            seconds = min(max(float(params.get("seconds", ["10"])[0]), 1), 60)
            deadline = time.monotonic() + seconds
            value = 0
            while time.monotonic() < deadline:
                value = (value * 1664525 + 1013904223) & 0xFFFFFFFF
            self.respond(200, f"burn complete {value}")
            return

        self.respond(404, "not found")

    def respond(self, status: int, body: str):
        data = (body + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        return


STARTED_AT = time.monotonic()
server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
server.serve_forever()
