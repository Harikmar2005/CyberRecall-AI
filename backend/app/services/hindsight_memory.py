"""Hindsight memory integration interface (foundation placeholder).

This module defines the boundary for integrating Hindsight episodic/semantic
memory in a subsequent phase. No fake recall or synthetic responses are
generated here.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass

from app.core.config import Settings
from app.schemas.health import HindsightReadiness


@dataclass(frozen=True)
class MemoryRecord:
    """Typed container for an incident memory record stored in Hindsight."""

    memory_id: str
    incident_id: str
    content: str


class HindsightMemoryPort(ABC):
    """Abstract port for Hindsight memory operations."""

    @abstractmethod
    def get_readiness(self) -> HindsightReadiness:
        """Report honest integration readiness without fabricating connectivity."""

    @abstractmethod
    async def retain_incident(self, incident_id: str, content: str) -> MemoryRecord:
        """Persist incident context into Hindsight memory."""

    @abstractmethod
    async def recall_similar(self, query: str, limit: int = 5) -> list[MemoryRecord]:
        """Recall related historical incidents from Hindsight memory."""


class FoundationHindsightAdapter(HindsightMemoryPort):
    """Foundation-phase adapter keeping the Hindsight boundary explicit."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def get_readiness(self) -> HindsightReadiness:
        return HindsightReadiness(
            status="not_integrated",
            enabled=self._settings.hindsight_enabled,
            ready_for_integration=True,
            note=(
                "Hindsight memory interface is prepared; client integration is "
                "scheduled for the next phase."
            ),
        )

    async def retain_incident(self, incident_id: str, content: str) -> MemoryRecord:
        raise NotImplementedError(
            "Hindsight memory retention is not implemented in the foundation phase."
        )

    async def recall_similar(self, query: str, limit: int = 5) -> list[MemoryRecord]:
        raise NotImplementedError(
            "Hindsight memory recall is not implemented in the foundation phase."
        )
