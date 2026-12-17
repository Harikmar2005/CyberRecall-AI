"""Investigation performance metrics and baseline-vs-memory evaluation endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.routes.investigations import get_llm_client
from app.api.routes.memory import get_memory_service
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.schemas.agent import (
    AccuracyEvaluationResponse,
    EvaluationRunResponse,
    InvestigationMetricsResponse,
    MemoryEffectivenessComparisonResponse,
)
from app.services.evaluation_service import (
    compute_investigation_metrics,
    run_accuracy_and_calibration_evaluation,
    run_baseline_vs_memory_evaluation,
    run_memory_effectiveness_comparison,
)
from app.services.hindsight_memory import HindsightMemoryService
from app.services.llm_provider import ConfigurableLLMClient

router = APIRouter(prefix="/metrics", tags=["metrics"])


@router.get("/investigations", response_model=InvestigationMetricsResponse)
def get_investigation_metrics(
    db: Session = Depends(get_db),
) -> InvestigationMetricsResponse:
    """Return real aggregated investigation duration, memory relevance, and outcome metrics."""
    return compute_investigation_metrics(db)


@router.post("/evaluations/run", response_model=EvaluationRunResponse)
async def run_evaluation_benchmark(
    settings: Settings = Depends(get_settings),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
    llm_client: ConfigurableLLMClient = Depends(get_llm_client),
) -> EvaluationRunResponse:
    """Execute repeatable baseline-vs-memory evaluation benchmark using configured services."""
    return await run_baseline_vs_memory_evaluation(
        settings=settings,
        memory_service=memory_service,
        llm_client=llm_client,
    )


@router.post(
    "/memory-effectiveness/{incident_id}",
    response_model=MemoryEffectivenessComparisonResponse,
)
async def run_incident_memory_effectiveness(
    incident_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    memory_service: HindsightMemoryService = Depends(get_memory_service),
    llm_client: ConfigurableLLMClient = Depends(get_llm_client),
) -> MemoryEffectivenessComparisonResponse:
    """Run controlled side-by-side Baseline vs Memory-assisted investigation on the same incident data."""
    return await run_memory_effectiveness_comparison(
        db=db,
        incident_id=incident_id,
        settings=settings,
        memory_service=memory_service,
        llm_client=llm_client,
    )


@router.get("/accuracy-evaluation", response_model=AccuracyEvaluationResponse)
def get_accuracy_evaluation() -> AccuracyEvaluationResponse:
    """Run 8-case false-positive, precision/recall, confusion-matrix, and Brier score evaluation."""
    return run_accuracy_and_calibration_evaluation()
