"""FastAPI Application for USDT Guardian Pro API service."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from guardian import __version__
from guardian.core.config import get_settings


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Lifespan context manager for startup and shutdown lifecycle events."""
    settings = get_settings()
    app.state.settings = settings
    yield


app = FastAPI(
    title="USDT Guardian Pro API",
    description="Production-oriented API for validating genuine USDT payments on BSC Mainnet",
    version=__version__,
    lifespan=lifespan,
)


@app.get("/", tags=["Root"])
async def root() -> dict[str, Any]:
    """Return service status and basic configuration metadata."""
    settings = get_settings()
    return {
        "service": "USDT Guardian Pro API",
        "version": __version__,
        "environment": settings.ENVIRONMENT,
        "chain_id": settings.BSC_CHAIN_ID,
        "watch_receiving_wallet": settings.WATCH_RECEIVING_WALLET,
        "approved_usdt_contract": settings.APPROVED_USDT_CONTRACT,
        "mode": "watch-only",
    }


@app.get("/health", tags=["Monitoring"])
async def health_check() -> JSONResponse:
    """Liveness probe endpoint."""
    return JSONResponse(content={"status": "ok", "service": "usdt-guardian-api"})


@app.get("/ready", tags=["Monitoring"])
async def readiness_check() -> JSONResponse:
    """Readiness probe endpoint ensuring configuration integrity."""
    settings = get_settings()
    is_ready = bool(
        settings.BSC_CHAIN_ID == 56
        and settings.APPROVED_USDT_CONTRACT
        and settings.WATCH_RECEIVING_WALLET
    )
    return JSONResponse(
        status_code=200 if is_ready else 503,
        content={
            "status": "ready" if is_ready else "degraded",
            "chain_id_valid": settings.BSC_CHAIN_ID == 56,
            "watch_only_active": True,
        },
    )


def create_app() -> FastAPI:
    """Application factory."""
    return app
