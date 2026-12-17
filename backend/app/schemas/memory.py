"""Pydantic schemas for Hindsight persistent memory endpoints."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class MemoryHealthResponse(BaseModel):
    """Status of the Hindsight persistent memory subsystem (no secrets exposed)."""

    status: Literal["disabled", "connected", "error"]
    enabled: bool
    configured: bool
    reachable: bool
    bank_id: str
    api_version: str | None = None
    features: list[str] = Field(default_factory=list)
    note: str
    checked_at: datetime


class RetainIncidentRequest(BaseModel):
    """Structured investigation experience submitted for persistent Hindsight retention.

    Only analyst-validated investigations with confirmed findings are permitted
    to enter persistent SOC memory. AI-generated hypotheses are stored separately
    for auditability and never promoted into confirmed memory.
    """

    incident_id: str = Field(..., min_length=1, max_length=36)
    investigation_id: str | None = Field(default=None, max_length=36)
    attack_category: str = Field(..., min_length=2, max_length=128)
    observed_indicators: list[str] = Field(..., min_length=1)
    investigation_steps: list[str] = Field(..., min_length=1)
    root_cause: str = Field(..., min_length=3)
    confirmed_findings: list[str] = Field(default_factory=list)
    ai_hypotheses: list[str] = Field(default_factory=list)
    remediation_performed: str = Field(..., min_length=3)
    remediation_outcome: Literal[
        "successful",
        "partial",
        "failed",
        "inconclusive",
    ]
    event_timestamp: datetime | None = Field(default=None)
    analyst_validated: bool = Field(...)
    analyst_notes: str | None = Field(default=None)
    overwrite: bool = Field(
        default=False,
        description="When true, replaces the existing Hindsight document using the same stable document_id.",
    )

    @field_validator("attack_category", "root_cause", "remediation_performed")
    @classmethod
    def validate_non_blank_strings(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank or whitespace only.")
        return cleaned

    @field_validator("observed_indicators", "investigation_steps")
    @classmethod
    def validate_non_empty_string_lists(cls, items: list[str]) -> list[str]:
        cleaned = [item.strip() for item in items if item and item.strip()]
        if not cleaned:
            raise ValueError("List must contain at least one non-empty entry.")
        return cleaned

    @field_validator("confirmed_findings", "ai_hypotheses")
    @classmethod
    def clean_optional_string_lists(cls, items: list[str]) -> list[str]:
        return [item.strip() for item in items if item and item.strip()]


class RetainIncidentResponse(BaseModel):
    """Result of retaining or deduplicating an investigation in Hindsight."""

    retained: bool
    duplicate_prevented: bool
    incident_id: str
    investigation_id: str
    bank_id: str
    document_id: str
    hindsight_memory_id: str | None = None
    operation_id: str | None = None
    items_count: int = 0
    retained_at: datetime | None = None
    note: str


class RecallRequest(BaseModel):
    """Query payload for retrieving similar historical incident investigations."""

    query: str | None = Field(default=None, max_length=2000)
    attack_category: str | None = Field(default=None, max_length=128)
    observed_indicators: list[str] = Field(default_factory=list)
    investigation_context: str | None = Field(default=None, max_length=2000)
    budget: Literal["low", "mid", "high"] = Field(default="mid")
    max_tokens: int = Field(default=4096, ge=256, le=32768)
    include_entities: bool = Field(default=True)
    validated_only: bool = Field(default=True)

    @field_validator("observed_indicators")
    @classmethod
    def clean_indicators(cls, items: list[str]) -> list[str]:
        return [item.strip() for item in items if item and item.strip()]


class IncidentRecallRequest(BaseModel):
    """Optional contextual overrides when recalling history for an existing SQLite incident."""

    attack_category: str | None = Field(default=None, max_length=128)
    observed_indicators: list[str] = Field(default_factory=list)
    investigation_context: str | None = Field(default=None, max_length=2000)
    budget: Literal["low", "mid", "high"] = Field(default="mid")
    max_tokens: int = Field(default=4096, ge=256, le=32768)
    include_entities: bool = Field(default=True)
    validated_only: bool = Field(default=True)


class RecalledMemoryItem(BaseModel):
    """Normalized historical memory returned by Hindsight recall."""

    id: str
    text: str
    type: str | None = None
    context: str | None = None
    document_id: str | None = None
    occurred_start: str | None = None
    occurred_end: str | None = None
    mentioned_at: str | None = None
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)
    scores: dict[str, float] | None = None
    entities: list[str] = Field(default_factory=list)


class RecallSimilarResponse(BaseModel):
    """Response payload for historical incident similarity recall."""

    bank_id: str
    query: str
    total_results: int
    results: list[RecalledMemoryItem]
    retrieved_at: datetime


class ReflectRequest(BaseModel):
    """Request payload for synthesizing historical investigation summaries."""

    query: str = Field(..., min_length=3, max_length=2000)
    incident_id: str | None = Field(default=None, max_length=36)
    context: str | None = Field(default=None, max_length=2000)
    budget: Literal["low", "mid", "high"] = Field(default="mid")
    max_tokens: int | None = Field(default=None, ge=256, le=32768)
    include_facts: bool = Field(default=True)
    validated_only: bool = Field(default=True)

    @field_validator("query")
    @classmethod
    def validate_query(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Query must contain at least 3 non-whitespace characters.")
        return cleaned


class ReflectFactItem(BaseModel):
    """Supporting fact returned by Hindsight reflect."""

    id: str | None = None
    text: str
    type: str | None = None
    context: str | None = None


class ReflectIncidentsResponse(BaseModel):
    """Synthesized historical investigation summary from Hindsight reflect."""

    bank_id: str
    query: str
    summary: str
    based_on: list[ReflectFactItem] = Field(default_factory=list)
    generated_at: datetime
