"""Investigation Pydantic schemas."""

import json
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.investigation import InvestigationStatus


def _parse_json_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            if isinstance(decoded, list):
                return [str(item) for item in decoded]
        except json.JSONDecodeError:
            return [value] if value.strip() else []
    return []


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
    attack_category: str | None = None
    observed_indicators: list[str] = Field(default_factory=list)
    investigation_steps: list[str] = Field(default_factory=list)
    root_cause: str | None = None
    confirmed_findings: list[str] = Field(default_factory=list)
    ai_hypotheses: list[str] = Field(default_factory=list)
    remediation_performed: str | None = None
    remediation_outcome: str | None = None
    analyst_validated: bool = False
    hindsight_bank_id: str | None = None
    hindsight_document_id: str | None = None
    hindsight_memory_id: str | None = None
    hindsight_operation_id: str | None = None
    memory_retained_at: datetime | None = None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @field_validator(
        "observed_indicators",
        "investigation_steps",
        "confirmed_findings",
        "ai_hypotheses",
        mode="before",
    )
    @classmethod
    def deserialize_json_lists(cls, value: Any) -> list[str]:
        return _parse_json_string_list(value)
