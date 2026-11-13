"""Environment-based configuration with safe local defaults."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    environment: str
    log_level: str
    artifacts_dir: Path


def get_settings() -> Settings:
    """Load application settings without exposing or storing secrets."""
    return Settings(
        environment=os.getenv("DEVSECOPS_ENV", "local"),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        artifacts_dir=Path(os.getenv("ARTIFACTS_DIR", "./artifacts")),
    )
