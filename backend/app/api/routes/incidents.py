"""Incident CRUD API endpoints."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.incident import IncidentSeverity, IncidentStatus
from app.schemas.incident import (
    DeleteResponse,
    IncidentCreate,
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentResponse,
)
from app.services import incident_service

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    severity: IncidentSeverity | None = Query(default=None),
    incident_status: IncidentStatus | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> IncidentListResponse:
    """List incidents with optional severity, status, and text search filters."""
    items, total = incident_service.list_incidents(
        db,
        severity=severity,
        status=incident_status,
        search=search,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        items=[IncidentResponse.model_validate(item) for item in items],
        total=total,
    )


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Create and persist a new cybersecurity incident."""
    incident = incident_service.create_incident(db, payload)
    return IncidentResponse.model_validate(incident)


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    """Retrieve a single incident and its associated investigations."""
    incident = incident_service.get_incident_by_id(db, incident_id)
    return IncidentDetailResponse.model_validate(incident)


@router.delete("/{incident_id}", response_model=DeleteResponse)
def delete_incident(
    incident_id: str,
    db: Session = Depends(get_db),
) -> DeleteResponse:
    """Delete an incident and cascade-delete associated investigations."""
    deleted_id = incident_service.delete_incident(db, incident_id)
    return DeleteResponse(deleted=True, id=deleted_id)
