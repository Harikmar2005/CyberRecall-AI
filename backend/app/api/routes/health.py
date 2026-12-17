"""Health check API endpoint."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.db.session import get_db
from app.schemas.health import HealthResponse
from app.services.hindsight_memory import FoundationHindsightAdapter

logger = get_logger(__name__)
router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def get_health(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Verify API availability, database connectivity, and Hindsight readiness."""
    db_status = "connected"
    overall_status = "healthy"

    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        logger.error("Health check database probe failed: %s", exc)
        db_status = "error"
        overall_status = "degraded"

    hindsight_adapter = FoundationHindsightAdapter(settings)
    return HealthResponse(
        status=overall_status,
        service=settings.app_name,
        environment=settings.environment,
        database=db_status,
        hindsight_memory=hindsight_adapter.get_readiness(),
        timestamp=datetime.now(timezone.utc),
    )
