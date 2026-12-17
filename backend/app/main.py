"""FastAPI application entrypoint for UMBRA."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.alerts import router as alerts_router
from app.api.flows import router as flows_router
from app.api.health import router as health_router
from app.api.reports import router as reports_router
from app.api.sessions import router as sessions_router
from app.api.telemetry import router as telemetry_router
from app.api.ws import WebSocketHub
from app.api.ws import router as ws_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, get_logger
from app.core.session_manager import SessionManager
from app.storage.sqlite_repo import SqlAlchemyRepository


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the UMBRA FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)
    logger = get_logger("umbra.app")

    repo = SqlAlchemyRepository(cfg.db_url)
    repo.init_db()
    ws_hub = WebSocketHub()
    session_manager = SessionManager(settings=cfg, repo=repo, ws_hub=ws_hub)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "UMBRA API starting",
            extra={
                "host": cfg.app_host,
                "port": cfg.app_port,
                "passive_only": True,
                "detectors_enabled": cfg.detectors_enabled,
            },
        )
        yield
        await session_manager.shutdown()
        repo.close()
        logger.info("UMBRA API stopping")

    app = FastAPI(
        title="UMBRA Passive Threat Intelligence API",
        version=cfg.app_version,
        description="Passive, read-only streaming threat detection for unidirectional IP traffic.",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.repo = repo
    app.state.ws_hub = ws_hub
    app.state.session_manager = session_manager

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    app.include_router(health_router)
    app.include_router(sessions_router)
    app.include_router(alerts_router)
    app.include_router(flows_router)
    app.include_router(telemetry_router)
    app.include_router(reports_router)
    app.include_router(ws_router)
    return app


app = create_app()
