"""Investigation SQLAlchemy database model."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.incident import Incident


def utc_now() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class InvestigationStatus(str, enum.Enum):
    """Lifecycle states for an incident investigation."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class Investigation(Base):
    """Tracks an investigation workflow linked to a cybersecurity incident.

    Stores AI investigation reports, separated analyst-confirmed findings vs
    AI-generated hypotheses, Hindsight memory links, and measurable acceleration metrics.
    """

    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    incident_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=InvestigationStatus.PENDING.value,
        index=True,
    )
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Structured investigation fields
    attack_category: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        index=True,
    )
    observed_indicators: Mapped[str | None] = mapped_column(Text, nullable=True)
    investigation_steps: Mapped[str | None] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    confirmed_findings: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_hypotheses: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_performed: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_outcome: Mapped[str | None] = mapped_column(String(64), nullable=True)
    analyst_validated: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )

    # AI Agent & Adaptive Memory Report fields
    used_historical_memory: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )
    memory_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    memory_warning: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    historical_matches_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendations_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_timeline_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    detections_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    llm_provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    llm_model: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Investigation Acceleration & Evaluation Metrics
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    historical_memories_retrieved: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    useful_historical_matches: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    steps_recommended_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    steps_reused_from_history: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )
    historical_recommendations_useful: Mapped[bool | None] = mapped_column(
        Boolean,
        nullable=True,
    )
    recommendations_accepted_count: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )
    disruptive_actions_approved: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
    )
    memory_feedback_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_validation_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    prompt_injection_attempts_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )

    # Hindsight memory linkage fields
    hindsight_bank_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hindsight_document_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
    )
    hindsight_memory_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
        index=True,
    )
    hindsight_operation_id: Mapped[str | None] = mapped_column(
        String(128),
        nullable=True,
    )
    memory_retained_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
    )

    incident: Mapped["Incident"] = relationship(
        "Incident",
        back_populates="investigations",
    )

    def __repr__(self) -> str:
        return (
            f"Investigation(id={self.id!r}, incident_id={self.incident_id!r}, "
            f"status={self.status!r}, validated={self.analyst_validated!r})"
        )
