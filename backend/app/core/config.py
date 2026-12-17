"""Application configuration loaded from environment variables and optional .env file."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def _parse_dotenv(path: Path) -> dict[str, str]:
    """Parse a minimal .env file without external dependencies."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            values[key] = val
    return values


class Settings(BaseModel):
    """Runtime configuration for UMBRA."""

    app_name: str = "UMBRA"
    app_version: str = "0.1.0"
    app_host: str = Field(default="127.0.0.1", min_length=1)
    app_port: int = Field(default=8000, ge=1, le=65535)
    db_url: str = Field(default="sqlite:///./data/umbra.db", min_length=1)
    upload_dir: Path = Field(default=Path("./data/uploads"))
    samples_dir: Path = Field(default=Path("./data/samples"))
    max_upload_mb: int = Field(default=100, ge=1, le=4096)
    queue_maxsize: int = Field(default=10000, ge=1)
    flow_idle_timeout: float = Field(default=30.0, gt=0.0)
    flow_active_timeout: float = Field(default=120.0, gt=0.0)
    max_flows: int = Field(default=100000, ge=1)
    retention_max_sessions: int = Field(default=50, ge=1)
    retention_max_alerts: int = Field(default=5000, ge=10)
    retention_max_flows: int = Field(default=50000, ge=100)
    retention_max_metrics: int = Field(default=5000, ge=10)
    log_level: LogLevel = "INFO"
    dga_ml_enabled: bool = False
    dga_model_path: Path = Field(default=Path("./ml/models/dga_rf.joblib"))
    detectors_enabled: list[str] = Field(
        default_factory=lambda: [
            "ddos",
            "scanning",
            "beaconing",
            "dga_dns",
            "exfiltration",
            "encrypted_malware",
        ]
    )
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ]
    )

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> str:
        if isinstance(value, str):
            return value.strip().upper()
        return str(value)

    @field_validator("detectors_enabled", "cors_origins", mode="before")
    @classmethod
    def _parse_csv_list(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("Expected comma-separated string or list of strings")

    @classmethod
    def from_env(cls, env_file: Path | None = Path(".env")) -> Settings:
        """Build Settings from OS environment, falling back to an optional .env file."""
        file_env = _parse_dotenv(env_file) if env_file is not None else {}

        def get(key: str) -> str | None:
            return os.environ.get(key) if key in os.environ else file_env.get(key)

        raw: dict[str, object] = {}
        mapping = {
            "APP_HOST": "app_host",
            "APP_PORT": "app_port",
            "DB_URL": "db_url",
            "UPLOAD_DIR": "upload_dir",
            "SAMPLES_DIR": "samples_dir",
            "MAX_UPLOAD_MB": "max_upload_mb",
            "QUEUE_MAXSIZE": "queue_maxsize",
            "FLOW_IDLE_TIMEOUT": "flow_idle_timeout",
            "FLOW_ACTIVE_TIMEOUT": "flow_active_timeout",
            "MAX_FLOWS": "max_flows",
            "RETENTION_MAX_SESSIONS": "retention_max_sessions",
            "RETENTION_MAX_ALERTS": "retention_max_alerts",
            "RETENTION_MAX_FLOWS": "retention_max_flows",
            "RETENTION_MAX_METRICS": "retention_max_metrics",
            "LOG_LEVEL": "log_level",
            "DGA_ML_ENABLED": "dga_ml_enabled",
            "DGA_MODEL_PATH": "dga_model_path",
            "DETECTORS_ENABLED": "detectors_enabled",
            "CORS_ORIGINS": "cors_origins",
        }
        for env_key, field_name in mapping.items():
            val = get(env_key)
            if val is not None and val != "":
                raw[field_name] = val

        return cls.model_validate(raw)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings.from_env()
