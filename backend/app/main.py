"""FastAPI application entrypoint for UMBRA."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, get_logger


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the UMBRA FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)
    logger = get_logger("umbra.app")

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
        logger.info("UMBRA API stopping")

    app = FastAPI(
        title="UMBRA Passive Threat Intelligence API",
        version=cfg.app_version,
        description="Passive, read-only streaming threat detection for unidirectional IP traffic.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    app.include_router(health_router)
    return app


app = create_app()
