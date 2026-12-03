import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = os.environ.get("A24_APP_VERSION", "unknown")
FAIL_MODE = os.environ.get("A24_FAIL_MODE", "none")

START_TIME = time.monotonic()
BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5)


class MetricsRegistry:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = {}
        self.histogram = {bucket: 0 for bucket in BUCKETS}
        self.count = 0
        self.total_duration = 0.0

    def record(self, path, status, duration):
        if path not in ("/healthz", "/readyz", "/version"):
            path = "/other"

        with self.lock:
            key = (path, str(status))
            self.requests[key] = self.requests.get(key, 0) + 1
            self.count += 1
            self.total_duration += duration

            for bucket in BUCKETS:
                if duration <= bucket:
                    self.histogram[bucket] += 1

    def render(self):
        with self.lock:
            lines = [
                "# HELP workload_http_requests_total Total HTTP requests.",
                "# TYPE workload_http_requests_total counter",
            ]

            for (path, status), count in sorted(self.requests.items()):
                lines.append(
                    f'workload_http_requests_total{{path="{path}",status="{status}"}} {count}'
                )

            lines.extend(
                [
                    "# HELP workload_http_request_duration_seconds HTTP request duration.",
                    "# TYPE workload_http_request_duration_seconds histogram",
                ]
            )

            for bucket in BUCKETS:
                lines.append(
                    "workload_http_request_duration_seconds_bucket"
                    f'{{le="{bucket}"}} {self.histogram[bucket]}'
                )

            lines.extend(
                [
                    f'workload_http_request_duration_seconds_bucket{{le="+Inf"}} {self.count}',
                    f"workload_http_request_duration_seconds_sum {self.total_duration:.6f}",
                    f"workload_http_request_duration_seconds_count {self.count}",
                    "# HELP workload_service_ready Application readiness state.",
                    "# TYPE workload_service_ready gauge",
                    "workload_service_ready "
                    f"{0 if os.getenv('A24_FAIL_MODE', 'none') == 'unready' else 1}",
                    "# HELP workload_process_uptime_seconds Application uptime.",
                    "# TYPE workload_process_uptime_seconds gauge",
                    f"workload_process_uptime_seconds {time.monotonic() - START_TIME:.3f}",
                ]
            )

            return "\n".join(lines) + "\n"


METRICS = MetricsRegistry()


class Handler(BaseHTTPRequestHandler):
    server_version = "A24-Workload"

    def respond(self, status, payload, content_type="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/metrics":
            self.respond(
                200,
                METRICS.render().encode("utf-8"),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            return

        started = time.perf_counter()

        if self.path == "/healthz":
            status, payload = 200, {"status": "healthy"}
        elif self.path == "/readyz":
            status = 503 if FAIL_MODE == "unready" else 200
            payload = {"status": "not-ready" if status == 503 else "ready"}
        elif self.path == "/version":
            status, payload = (
                200,
                {
                    "application": "a24-gitops-workload",
                    "version": VERSION,
                    "fail_mode": FAIL_MODE,
                },
            )
        else:
            status, payload = 404, {"error": "not-found"}

        self.respond(status, payload)
        METRICS.record(self.path, status, time.perf_counter() - started)

    def log_message(self, fmt, *args):
        print("a24-http:", fmt % args, flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
