"""Tests for Milestone 1 scaffolding: config, structured logging, and health API."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.logging import StructuredJsonFormatter
from app.main import create_app


def test_settings_defaults() -> None:
    """Default settings enforce local-only bind and passive constraints."""
    settings = Settings()
    assert settings.app_host == "127.0.0.1"
    assert settings.app_port == 8000
    assert settings.queue_maxsize == 10000
    assert settings.flow_idle_timeout == 30.0
    assert settings.flow_active_timeout == 120.0
    assert settings.max_flows == 100000
    assert "ddos" in settings.detectors_enabled


def test_settings_from_env_and_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Settings load from .env and allow OS environment overrides."""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "APP_PORT=9001\nLOG_LEVEL=debug\nDETECTORS_ENABLED=ddos,scanning\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("APP_PORT", "9002")

    settings = Settings.from_env(env_file=env_file)
    assert settings.app_port == 9002
    assert settings.log_level == "DEBUG"
    assert settings.detectors_enabled == ["ddos", "scanning"]


def test_structured_logging_redacts_payloads() -> None:
    """Structured JSON formatter must redact packet payloads and raw byte buffers."""
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="umbra.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="packet observed",
        args=(),
        exc_info=None,
    )
    record.payload = "GET /secret HTTP/1.1"
    record.raw_bytes = b"\x00\x01\x02\x03"
    record.src_ip = "192.0.2.10"

    formatted = formatter.format(record)
    parsed = json.loads(formatted)
    assert parsed["message"] == "packet observed"
    assert parsed["payload"] == "[REDACTED_PAYLOAD]"
    assert parsed["raw_bytes"] == "[REDACTED_PAYLOAD]"
    assert parsed["src_ip"] == "192.0.2.10"


def test_health_endpoint_ok() -> None:
    """GET /api/health returns service status and passive_only flag."""
    app = create_app(Settings())
    with TestClient(app) as client:
        response = client.get("/api/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "UMBRA"
    assert data["passive_only"] is True
    assert isinstance(data["detectors_enabled"], list)
    assert "timestamp" in data
