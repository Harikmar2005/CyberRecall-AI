"""Security log ingestion and detection API endpoints."""

import json

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.detection import (
    DetectionFindingResponse,
    ExtractedIndicators,
    LogIngestRequest,
    LogIngestResponse,
    NormalizedLogEventResponse,
)
from app.services import incident_service
from app.services.detection_engine import (
    ParsedEvent,
    extract_indicators,
    ingest_and_detect_for_incident,
    load_incident_logs_and_detections,
)

router = APIRouter(prefix="/logs", tags=["logs"])


def _serialize_findings(findings) -> list[DetectionFindingResponse]:
    serialized: list[DetectionFindingResponse] = []
    for f in findings:
        refs = json.loads(f.evidence_refs) if f.evidence_refs else []
        serialized.append(
            DetectionFindingResponse(
                id=f.id,
                incident_id=f.incident_id,
                rule_id=f.rule_id,
                rule_name=f.rule_name,
                timestamp=f.timestamp,
                source_ip=f.source_ip,
                username=f.username,
                evidence_refs=refs,
                severity=f.severity,
                confidence=f.confidence,
                mitre_technique_id=f.mitre_technique_id,
                mitre_tactic=f.mitre_tactic,
                description=f.description,
            )
        )
    return serialized


@router.post(
    "/incidents/{incident_id}/ingest",
    response_model=LogIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_incident_logs(
    incident_id: str,
    payload: LogIngestRequest,
    db: Session = Depends(get_db),
) -> LogIngestResponse:
    """Upload, sanitize, normalize, and run detection rules on security logs."""
    incident = incident_service.get_incident_by_id(db, incident_id)
    events, findings, neutralized, indicators = ingest_and_detect_for_incident(
        db,
        incident,
        raw_logs=payload.raw_logs,
        log_format=payload.log_format,
        replace_existing=payload.replace_existing,
    )
    return LogIngestResponse(
        incident_id=incident.id,
        events_ingested=len(events),
        detections_triggered=len(findings),
        prompt_injection_patterns_neutralized=neutralized,
        extracted_indicators=indicators,
        events=[NormalizedLogEventResponse.model_validate(e) for e in events],
        detections=_serialize_findings(findings),
    )


@router.get(
    "/incidents/{incident_id}",
    response_model=LogIngestResponse,
)
def get_incident_logs(
    incident_id: str,
    db: Session = Depends(get_db),
) -> LogIngestResponse:
    """Retrieve normalized log events and detection findings for an incident."""
    incident = incident_service.get_incident_by_id(db, incident_id)
    events, findings = load_incident_logs_and_detections(db, incident.id)
    parsed_equiv = [
        ParsedEvent(
            event_ref=e.event_ref,
            log_format=e.log_format,
            timestamp=e.timestamp,
            source_ip=e.source_ip,
            destination_ip=e.destination_ip,
            port=e.port,
            username=e.username,
            hostname=e.hostname,
            action=e.action,
            outcome=e.outcome,
            status_code=e.status_code,
            event_id=e.event_id,
            sanitized_message=e.sanitized_message,
        )
        for e in events
    ]
    indicators: ExtractedIndicators = extract_indicators(
        incident=incident,
        events=parsed_equiv,
    )
    return LogIngestResponse(
        incident_id=incident.id,
        events_ingested=len(events),
        detections_triggered=len(findings),
        prompt_injection_patterns_neutralized=0,
        extracted_indicators=indicators,
        events=[NormalizedLogEventResponse.model_validate(e) for e in events],
        detections=_serialize_findings(findings),
    )
