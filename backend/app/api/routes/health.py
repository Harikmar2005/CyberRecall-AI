"""Health check API endpoint."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.routes.memory import get_memory_service
from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.db.session import get_db
from app.schemas.health import HealthResponse, HindsightReadiness
from app.services.hindsight_memory import HindsightMemoryService

logger = get_logger(__name__)
router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
async def get_health(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> HealthResponse:
    """Verify API availability, database connectivity, and Hindsight memory status."""
    db_status = "connected"
    overall_status = "healthy"

    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        logger.error("Health check database probe failed: %s", exc)
        db_status = "error"
        overall_status = "degraded"

    if settings.hindsight_enabled:
        memory_health = await memory_service.check_health()
        readiness = HindsightReadiness(
            status="connected" if memory_health.reachable else "error",
            enabled=memory_health.enabled,
            ready_for_integration=memory_health.configured,
            bank_id=memory_health.bank_id,
            note=memory_health.note,
        )
        if not memory_health.reachable:
            overall_status = "degraded"
    else:
        readiness = memory_service.get_sync_readiness_summary()

    return HealthResponse(
        status=overall_status,
        service=settings.app_name,
        environment=settings.environment,
        database=db_status,
        hindsight_memory=readiness,
        timestamp=datetime.now(timezone.utc),
    )
