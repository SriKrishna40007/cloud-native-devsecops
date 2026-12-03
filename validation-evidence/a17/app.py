"""A17 rollout and recovery demonstration application."""

import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = os.getenv("A17_APP_VERSION", "v1")
FAIL_MODE = os.getenv("A17_FAIL_MODE", "none")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            self.respond(200, "healthy")
        elif self.path == "/readyz":
            if FAIL_MODE == "unready":
                self.respond(503, "not ready")
            else:
                self.respond(200, "ready")
        elif self.path == "/version":
            self.respond(200, VERSION)
        else:
            self.respond(404, "not found")

    def respond(self, status, body):
        data = (body + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_args):
        return


if FAIL_MODE == "crash":
    raise SystemExit("A17 intentional startup failure")

server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
server.serve_forever()
