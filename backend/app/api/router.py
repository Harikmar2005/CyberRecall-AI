"""Central API router aggregating all modular endpoint groups."""

from fastapi import APIRouter

from app.api.routes import demo, health, incidents, investigations, logs, memory, metrics

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(incidents.router)
api_router.include_router(logs.router)
api_router.include_router(investigations.router)
api_router.include_router(memory.router)
api_router.include_router(metrics.router)
api_router.include_router(demo.router)
