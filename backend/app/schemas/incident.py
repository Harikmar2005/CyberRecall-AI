"""Incident Pydantic request and response schemas."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.incident import IncidentSeverity, IncidentStatus
from app.schemas.investigation import InvestigationResponse


class IncidentCreate(BaseModel):
    """Payload to create a new cybersecurity incident."""

    title: str = Field(..., min_length=3, max_length=255)
    description: str = Field(..., min_length=3)
    severity: IncidentSeverity = Field(default=IncidentSeverity.MEDIUM)
    status: IncidentStatus = Field(default=IncidentStatus.OPEN)
    source: str = Field(..., min_length=2, max_length=128)
    detected_at: datetime | None = Field(default=None)
    is_demo: bool = Field(default=False)
    demo_scenario_key: str | None = Field(default=None, max_length=64)

    @field_validator("title", "description", "source")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        """Trim surrounding whitespace and reject blank strings."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank or whitespace only.")
        return cleaned


class IncidentResponse(BaseModel):
    """Serialized incident returned in list and create endpoints."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str
    severity: IncidentSeverity
    status: IncidentStatus
    source: str
    detected_at: datetime
    created_at: datetime
    is_demo: bool = False
    demo_scenario_key: str | None = None


class IncidentDetailResponse(IncidentResponse):
    """Detailed incident representation including associated investigations."""

    investigations: list[InvestigationResponse] = Field(default_factory=list)


class IncidentListResponse(BaseModel):
    """Paginated list of incidents."""

    items: list[IncidentResponse]
    total: int


class DeleteResponse(BaseModel):
    """Confirmation payload after deleting a resource."""

    deleted: bool
    id: str
