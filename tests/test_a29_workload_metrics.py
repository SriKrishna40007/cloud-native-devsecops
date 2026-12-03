import importlib.util
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "platform/helm/a24-gitops-workload"
APP_PATH = CHART / "files/app.py"

spec = importlib.util.spec_from_file_location("a29_workload_app", APP_PATH)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def test_metrics_registry_renders_counter_histogram_and_gauges(monkeypatch):
    monkeypatch.setenv("A24_FAIL_MODE", "none")

    registry = app.MetricsRegistry()
    registry.record("/healthz", 200, 0.02)
    registry.record("/readyz", 503, 0.20)
    registry.record("/unknown", 404, 0.30)

    output = registry.render()

    assert 'workload_http_requests_total{path="/healthz",status="200"} 1' in output
    assert 'workload_http_requests_total{path="/readyz",status="503"} 1' in output
    assert 'workload_http_requests_total{path="/other",status="404"} 1' in output
    assert 'workload_http_request_duration_seconds_bucket{le="0.25"} 2' in output
    assert "workload_http_request_duration_seconds_count 3" in output
    assert "workload_service_ready 1" in output
    assert "workload_process_uptime_seconds" in output


def test_readiness_gauge_reflects_unready_mode(monkeypatch):
    monkeypatch.setenv("A24_FAIL_MODE", "unready")

    output = app.MetricsRegistry().render()

    assert "workload_service_ready 0" in output


def test_http_metrics_endpoint_and_existing_routes(monkeypatch):
    monkeypatch.setenv("A24_FAIL_MODE", "none")
    monkeypatch.setattr(app, "FAIL_MODE", "none")
    monkeypatch.setattr(app, "VERSION", "1.0.0")
    app.METRICS = app.MetricsRegistry()

    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        with urlopen(f"{base_url}/healthz", timeout=5) as response:
            assert response.status == 200
            assert response.headers["Content-Type"].startswith("application/json")
            assert response.read() == b'{"status": "healthy"}'

        with urlopen(f"{base_url}/readyz", timeout=5) as response:
            assert response.status == 200
            assert response.read() == b'{"status": "ready"}'

        with urlopen(f"{base_url}/version", timeout=5) as response:
            assert response.status == 200
            assert b'"version": "1.0.0"' in response.read()

        with urlopen(f"{base_url}/metrics", timeout=5) as response:
            output = response.read().decode("utf-8")
            assert response.status == 200
            assert response.headers["Content-Type"].startswith("text/plain")
            assert "# TYPE workload_http_requests_total counter" in output
            assert 'workload_http_requests_total{path="/healthz",status="200"} 1' in output
            assert "workload_process_uptime_seconds" in output

        try:
            urlopen(f"{base_url}/unknown", timeout=5)
            raise AssertionError("Unknown route unexpectedly succeeded")
        except HTTPError as error:
            assert error.code == 404

    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_helm_configmap_loads_standalone_application():
    template = (CHART / "templates/configmap.yaml").read_text(encoding="utf-8")

    assert '.Files.Get "files/app.py"' in template
    assert APP_PATH.is_file()
    assert "workload_http_requests_total" in APP_PATH.read_text(encoding="utf-8")
