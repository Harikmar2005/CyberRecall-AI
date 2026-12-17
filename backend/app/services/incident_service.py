"""Service layer for Incident CRUD operations."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import ResourceNotFoundError
from app.core.logging import get_logger
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.schemas.incident import IncidentCreate

logger = get_logger(__name__)


def list_incidents(
    db: Session,
    *,
    severity: IncidentSeverity | None = None,
    status: IncidentStatus | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Incident], int]:
    """Return filtered incidents ordered by newest creation timestamp first."""
    filters = []
    if severity is not None:
        filters.append(Incident.severity == severity.value)
    if status is not None:
        filters.append(Incident.status == status.value)
    if search:
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                Incident.title.ilike(term),
                Incident.description.ilike(term),
                Incident.source.ilike(term),
            )
        )

    count_stmt = select(func.count()).select_from(Incident)
    items_stmt = select(Incident)

    if filters:
        count_stmt = count_stmt.where(*filters)
        items_stmt = items_stmt.where(*filters)

    total = db.scalar(count_stmt) or 0
    items = list(
        db.scalars(
            items_stmt.order_by(Incident.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    )
    return items, total


def create_incident(db: Session, payload: IncidentCreate) -> Incident:
    """Persist a new incident record in SQLite via SQLAlchemy."""
    detected_at = payload.detected_at or datetime.now(timezone.utc)
    if detected_at.tzinfo is None:
        detected_at = detected_at.replace(tzinfo=timezone.utc)

    incident = Incident(
        title=payload.title,
        description=payload.description,
        severity=payload.severity.value,
        status=payload.status.value,
        source=payload.source,
        detected_at=detected_at,
        is_demo=payload.is_demo,
        demo_scenario_key=payload.demo_scenario_key,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    logger.info("Created incident %s (severity=%s)", incident.id, incident.severity)
    return incident


def get_incident_by_id(db: Session, incident_id: str) -> Incident:
    """Retrieve a single incident with its investigations, or raise 404."""
    stmt = (
        select(Incident)
        .options(selectinload(Incident.investigations))
        .where(Incident.id == incident_id)
    )
    incident = db.scalar(stmt)
    if incident is None:
        raise ResourceNotFoundError("Incident", incident_id)
    return incident


def delete_incident(db: Session, incident_id: str) -> str:
    """Delete an incident by ID, cascading to linked investigations."""
    incident = get_incident_by_id(db, incident_id)
    db.delete(incident)
    db.commit()
    logger.info("Deleted incident %s", incident_id)
    return incident_id
