from pathlib import Path

from devsecops.config import get_settings


def test_default_settings(monkeypatch):
    monkeypatch.delenv("DEVSECOPS_ENV", raising=False)
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    monkeypatch.delenv("ARTIFACTS_DIR", raising=False)

    settings = get_settings()

    assert settings.environment == "local"
    assert settings.log_level == "INFO"
    assert settings.artifacts_dir == Path("./artifacts")


def test_environment_overrides(monkeypatch):
    monkeypatch.setenv("DEVSECOPS_ENV", "test")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("ARTIFACTS_DIR", "./test-artifacts")

    settings = get_settings()

    assert settings.environment == "test"
    assert settings.log_level == "DEBUG"
    assert settings.artifacts_dir == Path("./test-artifacts")
