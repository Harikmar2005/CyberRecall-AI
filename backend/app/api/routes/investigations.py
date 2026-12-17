"""AI Investigation Agent workflow API endpoints."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.routes.memory import get_memory_service
from app.core.config import Settings, get_settings
from app.core.exceptions import ResourceNotFoundError
from app.db.session import get_db
from app.schemas.agent import (
    HistoricalComparisonItem,
    InvestigationValidationRequest,
    InvestigationWorkflowResponse,
    RemediationOutcomeRequest,
    StartInvestigationRequest,
    StructuredInvestigationReport,
)
from app.schemas.memory import RetainIncidentResponse
from app.services.hindsight_memory import HindsightMemoryService
from app.services.investigation_agent import InvestigationAgentService
from app.services.llm_provider import ConfigurableLLMClient

router = APIRouter(prefix="/investigations", tags=["investigations"])


def get_llm_client(
    settings: Settings = Depends(get_settings),
) -> ConfigurableLLMClient:
    """Dependency factory for ConfigurableLLMClient (overridable in tests)."""
    return ConfigurableLLMClient(settings)


def get_investigation_agent(
    settings: Settings = Depends(get_settings),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
    llm_client: ConfigurableLLMClient = Depends(get_llm_client),
) -> InvestigationAgentService:
    """Dependency factory for InvestigationAgentService."""
    return InvestigationAgentService(settings, memory_service, llm_client)


@router.post(
    "/incidents/{incident_id}/start",
    response_model=InvestigationWorkflowResponse,
    status_code=status.HTTP_201_CREATED,
)
async def start_ai_investigation(
    incident_id: str,
    payload: StartInvestigationRequest | None = None,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> InvestigationWorkflowResponse:
    """Start an AI-powered cybersecurity investigation for an existing incident."""
    req = payload or StartInvestigationRequest()
    return await agent.start_investigation(db, incident_id, req)


@router.get(
    "/{investigation_id}",
    response_model=InvestigationWorkflowResponse,
)
def get_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> InvestigationWorkflowResponse:
    """Retrieve investigation status, findings, timeline, and Hindsight context."""
    return agent.get_investigation_workflow(db, investigation_id)


@router.get(
    "/{investigation_id}/report",
    response_model=StructuredInvestigationReport,
)
def get_investigation_report(
    investigation_id: str,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> StructuredInvestigationReport:
    """Retrieve the structured investigation report for an investigation."""
    workflow = agent.get_investigation_workflow(db, investigation_id)
    if workflow.report is None:
        raise ResourceNotFoundError("InvestigationReport", investigation_id)
    return workflow.report


@router.get(
    "/{investigation_id}/memories",
    response_model=list[HistoricalComparisonItem],
)
def get_investigation_historical_memories(
    investigation_id: str,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> list[HistoricalComparisonItem]:
    """Retrieve historical Hindsight memory matches linked to this investigation."""
    workflow = agent.get_investigation_workflow(db, investigation_id)
    return workflow.historical_matches


@router.post(
    "/{investigation_id}/validate",
    response_model=dict,
)
async def validate_investigation(
    investigation_id: str,
    payload: InvestigationValidationRequest,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> dict:
    """Analyst validates confirmed findings (keeping AI hypotheses separate) and optionally retains in Hindsight."""
    workflow, retain_result = await agent.validate_investigation(
        db, investigation_id, payload
    )
    return {
        "investigation": workflow.model_dump(mode="json"),
        "memory_retention": retain_result.model_dump(mode="json")
        if retain_result
        else None,
    }


@router.post(
    "/{investigation_id}/remediation",
    response_model=dict,
)
async def record_remediation(
    investigation_id: str,
    payload: RemediationOutcomeRequest,
    db: Session = Depends(get_db),
    agent: InvestigationAgentService = Depends(get_investigation_agent),
) -> dict:
    """Record remediation performed and outcome, updating Hindsight if validated."""
    workflow, retain_result = await agent.record_remediation_outcome(
        db, investigation_id, payload
    )
    return {
        "investigation": workflow.model_dump(mode="json"),
        "memory_retention": retain_result.model_dump(mode="json")
        if retain_result
        else None,
    }
