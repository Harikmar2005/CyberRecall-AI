"""Investigation SQLAlchemy database model."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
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

    Stores structured investigation outcomes separately from AI hypotheses
    and links validated investigations to Hindsight persistent memory records.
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
