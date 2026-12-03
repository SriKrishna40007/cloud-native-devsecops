import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
A25 = ROOT / "platform/kubernetes/a25"

spec = importlib.util.spec_from_file_location("a25_app", A25 / "app.py")
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def test_request_counter_and_labels():
    registry = app.MetricsRegistry()
    registry.record("/work", 503, 0.2)
    output = registry.render()
    assert 'a25_http_requests_total{path="/work",status="503"} 1' in output


def test_latency_histogram():
    registry = app.MetricsRegistry()
    registry.record("/work", 200, 0.2)
    output = registry.render()
    assert 'a25_http_request_duration_seconds_bucket{le="0.25"} 1' in output
    assert "a25_http_request_duration_seconds_count 1" in output


def test_metrics_include_service_indicators():
    output = app.MetricsRegistry().render()
    assert "a25_service_ready 1" in output
    assert "a25_process_uptime_seconds" in output


def test_prometheus_scrapes_application_and_cluster_metrics():
    config = (A25 / "prometheus/prometheus.yml").read_text()
    assert "role: pod" in config
    assert "regex: a25-workload" in config
    assert "regex: http" in config
    stack = (A25 / "stack.yaml").read_text()
    assert "serviceAccountName: a25-prometheus" in stack
    assert 'resources: ["pods"]' in stack
    assert 'targets: ["a25-kube-state-metrics:8080"]' in config
    assert "scrape_interval: 15s" in config


def test_alert_rules_cover_error_latency_and_replicas():
    rules = (A25 / "prometheus/alert-rules.yml").read_text()
    for alert in (
        "A25WorkloadUnavailable",
        "A25ServiceNotReady",
        "A25HighErrorRate",
        "A25HighP95Latency",
        "A25DeploymentReplicasLow",
    ):
        assert alert in rules


def test_grafana_dashboard_is_valid_and_has_sli_panels():
    dashboard = json.loads((A25 / "grafana/dashboards/a25-overview.json").read_text())
    assert dashboard["uid"] == "a25-observability"
    assert len(dashboard["panels"]) == 5
    assert any("histogram_quantile" in str(panel) for panel in dashboard["panels"])
