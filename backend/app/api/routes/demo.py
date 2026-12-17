"""Hackathon Demo API endpoints for repeatable two-incident SSH workflow and safe reset."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.agent import DemoResetResponse, DemoStateResponse
from app.services.demo_service import (
    create_demo_incident,
    get_demo_state,
    reset_demo_scenario,
)

router = APIRouter(prefix="/demo", tags=["demo"])


@router.get("/state", response_model=DemoStateResponse)
def read_demo_state(
    db: Session = Depends(get_db),
) -> DemoStateResponse:
    """Return scenario specs and active demo Incident A / Incident B status."""
    return get_demo_state(db)


@router.post(
    "/incidents/{scenario_key}",
    response_model=dict,
    status_code=status.HTTP_201_CREATED,
)
def create_hackathon_demo_incident(
    scenario_key: str,
    db: Session = Depends(get_db),
) -> dict:
    """Create a fresh isolated demo incident (`incident_a` or `incident_b`) and ingest its SSH logs."""
    incident, events_ingested, detections_created = create_demo_incident(
        db, scenario_key
    )
    return {
        "incident": incident.model_dump(mode="json"),
        "events_ingested": events_ingested,
        "detections_created": detections_created,
    }


@router.post("/reset", response_model=DemoResetResponse)
def reset_hackathon_demo(
    db: Session = Depends(get_db),
) -> DemoResetResponse:
    """Safely delete only `is_demo=True` incidents while preserving operational incidents & Hindsight bank."""
    return reset_demo_scenario(db)
