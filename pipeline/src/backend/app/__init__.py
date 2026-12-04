"""
FastAPI Application Entry Point
"""
from __future__ import annotations
import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import get_settings
from app.lib.onap_client import get_onap_client, close_onap_client
from app.lib.ai_subscriber import AISubscriber
from app.lib.policy_subscriber import PolicySubscriber
from app.lib.dispatcher import Dispatcher
from app.routes import health, aai, policy, multicloud, ml, closed_loop, attack, controller

structlog.configure(
    processors=[
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.dev.ConsoleRenderer(),
    ]
)

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    log.info("backend_starting", node_ip=s.onap_node_ip)
    get_onap_client()   # warm up connection pool
    AISubscriber.get().start()      # poll Kafka ai.detections (UI display layer)
    PolicySubscriber.get().start()  # poll Kafka policy.cl.management (Dispatcher source — canonical)
    Dispatcher.get().start()        # consume policy decisions → helm install
    yield
    Dispatcher.get().stop()
    PolicySubscriber.get().stop()
    AISubscriber.get().stop()
    await close_onap_client()
    log.info("backend_stopped")


def create_app() -> FastAPI:
    s = get_settings()

    app = FastAPI(
        title="ONAP Deploy Tool — Backend API",
        description=(
            "FastAPI backend for end-to-end VNF/CNF lifecycle automation.\n\n"
            "Phases: **Health** → **Onboard** → **Design** → **Distribute** "
            "→ **Register** → **Instantiate** → **Auto-Deploy**"
        ),
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    # ── CORS ─────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[s.frontend_url, "http://localhost:5173", "http://localhost:3000",
                       f"http://{s.onap_node_ip}:5173", f"http://{s.onap_node_ip}:3000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Routers ───────────────────────────────────────────────────────────────
    app.include_router(health.router,      prefix="/api")
    app.include_router(aai.router,         prefix="/api")
    app.include_router(policy.router,      prefix="/api")
    app.include_router(multicloud.router,  prefix="/api")
    app.include_router(ml.router,          prefix="/api")
    app.include_router(closed_loop.router, prefix="/api")
    app.include_router(attack.router,      prefix="/api")
    app.include_router(controller.router,  prefix="/api")

    @app.get("/", include_in_schema=False)
    async def root():
        return {
            "service": "ONAP Deploy Tool Backend",
            "version": "1.0.0",
            "docs":    "/docs",
            "onap_node": s.onap_node_ip,
        }

    return app


app = create_app()
