"""Pydantic schemas for security log ingestion, normalization, and detection."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

LogFormatType = Literal[
    "auto",
    "ssh_auth",
    "firewall",
    "web_access",
    "windows_event",
]


class LogIngestRequest(BaseModel):
    """Payload for uploading raw security logs linked to an incident."""

    raw_logs: str = Field(..., min_length=3, max_length=250_000)
    log_format: LogFormatType = Field(default="auto")
    replace_existing: bool = Field(
        default=False,
        description="If true, replaces previously ingested log events for this incident.",
    )

    @field_validator("raw_logs")
    @classmethod
    def check_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Uploaded logs cannot be empty.")
        return value


class MitreAttackMapping(BaseModel):
    """MITRE ATT&CK reference included only when directly supported by evidence."""

    technique_id: str
    technique_name: str
    tactic: str


class NormalizedLogEventResponse(BaseModel):
    """Common normalized representation of a parsed security log event."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    event_ref: str
    log_format: str
    timestamp: datetime | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    port: int | None = None
    username: str | None = None
    hostname: str | None = None
    action: str
    outcome: str
    status_code: int | None = None
    event_id: str | None = None
    sanitized_message: str


class DetectionFindingResponse(BaseModel):
    """Normalized detection rule match with evidence references and optional MITRE mapping."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    rule_id: str
    rule_name: str
    timestamp: datetime | None = None
    source_ip: str | None = None
    username: str | None = None
    evidence_refs: list[str]
    severity: Literal["critical", "high", "medium", "low"]
    confidence: float
    mitre_technique_id: str | None = None
    mitre_tactic: str | None = None
    description: str


class ExtractedIndicators(BaseModel):
    """Deterministic indicators extracted from incident context and security logs."""

    ip_addresses: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    timestamps: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)


class LogIngestResponse(BaseModel):
    """Response summarizing log normalization and detection execution."""

    incident_id: str
    events_ingested: int
    detections_triggered: int
    prompt_injection_patterns_neutralized: int
    extracted_indicators: ExtractedIndicators
    events: list[NormalizedLogEventResponse]
    detections: list[DetectionFindingResponse]
