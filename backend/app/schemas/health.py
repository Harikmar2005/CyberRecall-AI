"""Health check response schemas."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class HindsightReadiness(BaseModel):
    """Explicit readiness and connectivity state for Hindsight persistent memory."""

    status: Literal["not_integrated", "disabled", "configured", "connected", "error"]
    enabled: bool
    ready_for_integration: bool
    bank_id: str
    note: str


class HealthResponse(BaseModel):
    """API health status payload."""

    status: Literal["healthy", "degraded"]
    service: str
    environment: str
    database: Literal["connected", "error"]
    hindsight_memory: HindsightReadiness
    timestamp: datetime
