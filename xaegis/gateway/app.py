"""XAEGIS API Server: protected backend + security gateway in one process.

The security middleware wraps the backend routes so that *every* request is
analyzed before it reaches a handler. Run with:

    uvicorn xaegis.gateway.app:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

from fastapi import FastAPI

import config
from xaegis.backend.routes import router as backend_router
from xaegis.gateway.middleware import SecurityGatewayMiddleware
from xaegis.ml.detector import load_or_train
from xaegis.storage import db


def create_app() -> FastAPI:
    app = FastAPI(
        title="XAEGIS Protected API",
        description="Demo backend protected by the XAEGIS AI security gateway.",
        version="1.0.0",
    )

    @app.on_event("startup")
    async def _startup() -> None:
        db.init_db()
        load_or_train()  # train + persist models on first run, else load

    # Order matters: the security gateway must see requests first.
    app.add_middleware(SecurityGatewayMiddleware)
    app.include_router(backend_router)

    @app.get("/gateway/status")
    async def gateway_status():
        return {"status": "online", "service": "xaegis-gateway", "models": "ready"}

    return app


app = create_app()
