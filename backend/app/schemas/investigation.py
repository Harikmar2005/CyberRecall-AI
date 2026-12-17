"""Investigation Pydantic schemas."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.investigation import InvestigationStatus


class InvestigationCreate(BaseModel):
    """Schema for creating an investigation record."""

    incident_id: str = Field(..., min_length=1, max_length=36)
    status: InvestigationStatus = Field(default=InvestigationStatus.PENDING)
    summary: str | None = Field(default=None)
    analyst_notes: str | None = Field(default=None)
    hindsight_memory_id: str | None = Field(default=None, max_length=128)


class InvestigationResponse(BaseModel):
    """Serialized investigation returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    status: InvestigationStatus
    summary: str | None
    analyst_notes: str | None
    hindsight_memory_id: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime
