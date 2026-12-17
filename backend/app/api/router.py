"""Central API router aggregating all modular endpoint groups."""

from fastapi import APIRouter

from app.api.routes import health, incidents

api_router = APIRouter(prefix="/api")
api_router.include_router(health.router)
api_router.include_router(incidents.router)
