"""Health check response schemas."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class HindsightReadiness(BaseModel):
    """Explicit readiness state for the planned Hindsight memory layer."""

    status: Literal["not_integrated", "configured", "connected"]
    enabled: bool
    ready_for_integration: bool
    note: str


class HealthResponse(BaseModel):
    """API health status payload."""

    status: Literal["healthy", "degraded"]
    service: str
    environment: str
    database: Literal["connected", "error"]
    hindsight_memory: HindsightReadiness
    timestamp: datetime
