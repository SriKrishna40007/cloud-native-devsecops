import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

START_TIME = time.time()
BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5)


class MetricsRegistry:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests = {}
        self.histogram = {bucket: 0 for bucket in BUCKETS}
        self.count = 0
        self.total_duration = 0.0

    def record(self, path, status, duration):
        path = path if path in ("/healthz", "/readyz", "/version", "/work") else "/other"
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
                "# HELP a25_http_requests_total Total HTTP requests.",
                "# TYPE a25_http_requests_total counter",
            ]
            for (path, status), count in sorted(self.requests.items()):
                lines.append(f'a25_http_requests_total{{path="{path}",status="{status}"}} {count}')

            lines.extend(
                [
                    "# HELP a25_http_request_duration_seconds HTTP request duration.",
                    "# TYPE a25_http_request_duration_seconds histogram",
                ]
            )
            for bucket in BUCKETS:
                lines.append(
                    f'a25_http_request_duration_seconds_bucket{{le="{bucket}"}} '
                    f"{self.histogram[bucket]}"
                )
            lines.extend(
                [
                    f'a25_http_request_duration_seconds_bucket{{le="+Inf"}} {self.count}',
                    f"a25_http_request_duration_seconds_sum {self.total_duration:.6f}",
                    f"a25_http_request_duration_seconds_count {self.count}",
                    "# HELP a25_service_ready Application readiness state.",
                    "# TYPE a25_service_ready gauge",
                    f"a25_service_ready {0 if os.getenv('A25_FAIL_MODE') == 'unready' else 1}",
                    "# HELP a25_process_uptime_seconds Application uptime.",
                    "# TYPE a25_process_uptime_seconds gauge",
                    f"a25_process_uptime_seconds {time.time() - START_TIME:.3f}",
                ]
            )
            return "\n".join(lines) + "\n"


METRICS = MetricsRegistry()


class Handler(BaseHTTPRequestHandler):
    server_version = "A25-Workload"

    def respond(self, status, payload, content_type="application/json"):
        import json

        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/metrics":
            self.respond(200, METRICS.render().encode(), "text/plain; version=0.0.4")
            return

        started = time.perf_counter()
        mode = os.getenv("A25_FAIL_MODE", "none")

        if self.path == "/work":
            latency_ms = int(os.getenv("A25_LATENCY_MS", "0"))
            if latency_ms > 0:
                time.sleep(min(latency_ms, 5000) / 1000)

        if self.path == "/healthz":
            status, payload = 200, {"status": "healthy"}
        elif self.path == "/readyz":
            status = 503 if mode == "unready" else 200
            payload = {"status": "not-ready" if status == 503 else "ready"}
        elif self.path == "/version":
            status, payload = (
                200,
                {
                    "application": "a25-observability-workload",
                    "version": "1.0.0",
                    "fail_mode": mode,
                },
            )
        elif self.path == "/work":
            status = 503 if mode == "degraded" else 200
            payload = {"status": "degraded" if status == 503 else "success"}
        else:
            status, payload = 404, {"error": "not-found"}

        self.respond(status, payload)
        METRICS.record(self.path, status, time.perf_counter() - started)

    def log_message(self, fmt, *args):
        print("a25-http:", fmt % args, flush=True)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
