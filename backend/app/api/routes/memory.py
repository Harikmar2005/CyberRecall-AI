"""Hindsight persistent memory API endpoints."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.schemas.memory import (
    IncidentRecallRequest,
    MemoryHealthResponse,
    RecallRequest,
    RecallSimilarResponse,
    ReflectIncidentsResponse,
    ReflectRequest,
    RetainIncidentRequest,
    RetainIncidentResponse,
)
from app.services import incident_service
from app.services.hindsight_memory import HindsightMemoryService

router = APIRouter(prefix="/memory", tags=["memory"])


def get_memory_service(
    settings: Settings = Depends(get_settings),
) -> HindsightMemoryService:
    """Dependency factory for HindsightMemoryService (overridable in tests)."""
    return HindsightMemoryService(settings)


@router.get("/health", response_model=MemoryHealthResponse)
async def get_memory_health(
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> MemoryHealthResponse:
    """Check Hindsight server reachability and memory bank configuration."""
    return await memory_service.check_health()


@router.post(
    "/retain",
    response_model=RetainIncidentResponse,
    status_code=status.HTTP_200_OK,
)
async def retain_incident_memory(
    payload: RetainIncidentRequest,
    db: Session = Depends(get_db),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> RetainIncidentResponse:
    """Retain an analyst-validated investigation experience in Hindsight."""
    return await memory_service.retain_incident(db, payload)


@router.post("/recall", response_model=RecallSimilarResponse)
async def recall_similar_incidents(
    payload: RecallRequest,
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> RecallSimilarResponse:
    """Retrieve similar historical investigations using indicators and context."""
    return await memory_service.recall_similar(payload)


@router.post(
    "/incidents/{incident_id}/recall",
    response_model=RecallSimilarResponse,
)
async def recall_similar_for_incident(
    incident_id: str,
    payload: IncidentRecallRequest | None = None,
    db: Session = Depends(get_db),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> RecallSimilarResponse:
    """Retrieve historical investigations matching an existing SQLite incident."""
    incident = incident_service.get_incident_by_id(db, incident_id)
    opts = payload or IncidentRecallRequest()
    recall_req = RecallRequest(
        attack_category=opts.attack_category,
        observed_indicators=opts.observed_indicators,
        investigation_context=opts.investigation_context,
        budget=opts.budget,
        max_tokens=opts.max_tokens,
        include_entities=opts.include_entities,
        validated_only=opts.validated_only,
    )
    return await memory_service.recall_similar(recall_req, incident=incident)


@router.post("/reflect", response_model=ReflectIncidentsResponse)
async def reflect_on_historical_incidents(
    payload: ReflectRequest,
    db: Session = Depends(get_db),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
) -> ReflectIncidentsResponse:
    """Synthesize historical investigation summaries across retained SOC memories."""
    incident = (
        incident_service.get_incident_by_id(db, payload.incident_id)
        if payload.incident_id
        else None
    )
    return await memory_service.reflect_on_incidents(payload, incident=incident)
