"""FastAPI application factory."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from netguard import __version__
from netguard.api import (
    ai,
    api_scans,
    auth,
    dashboard,
    findings,
    integrations,
    network,
    packets,
    projects,
    reports,
    repositories,
    sbom,
    scans,
)
from netguard.config import get_settings
from netguard.core.middleware import (
    RateLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
)
from netguard.db import init_db
from netguard.logging import configure_logging, get_logger
from netguard.migrations import upgrade_database

log = get_logger("main")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    settings.resolved_secret_key()  # fail fast on a missing/weak production secret
    settings.ensure_dirs()
    init_db(settings)
    upgrade_database(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        worker = None
        if settings.run_embedded_worker:
            from netguard.worker import start_embedded_worker

            worker = start_embedded_worker()
            log.info("embedded worker started")
        yield
        if worker:
            worker[1].set()

    app = FastAPI(
        lifespan=lifespan,
        title="NetGuard API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    # Middleware executes bottom-up: request context wraps everything.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Authorization"],
    )
    app.add_middleware(RequestContextMiddleware)

    app.include_router(auth.router)
    app.include_router(projects.router)
    app.include_router(repositories.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(dashboard.router)
    app.include_router(ai.router)
    app.include_router(integrations.router)
    app.include_router(sbom.router)
    app.include_router(network.router)
    app.include_router(packets.router)
    app.include_router(api_scans.router)
    app.include_router(reports.router)

    @app.get("/api/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    return app
