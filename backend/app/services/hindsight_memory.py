"""Genuine Hindsight persistent memory integration for CyberRecall AI.

Uses the official `hindsight-client` SDK against a dedicated SOC memory bank
(`cyberrecall-soc`) to retain validated investigation outcomes, recall similar
historical incidents, and reflect across accumulated incident experiences.
"""

from __future__ import annotations

import asyncio
import json
import random
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any, TypeVar
from urllib.parse import urlparse

import aiohttp
from hindsight_client import Hindsight
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import (
    MemoryServiceDisabledError,
    MemoryServiceUnavailableError,
    MemoryValidationError,
    ResourceNotFoundError,
)
from app.core.logging import get_logger
from app.models.incident import Incident
from app.models.investigation import Investigation, InvestigationStatus
from app.schemas.health import HindsightReadiness
from app.schemas.memory import (
    MemoryHealthResponse,
    RecalledMemoryItem,
    RecallRequest,
    RecallSimilarResponse,
    ReflectFactItem,
    ReflectIncidentsResponse,
    ReflectRequest,
    RetainIncidentRequest,
    RetainIncidentResponse,
)

logger = get_logger(__name__)

T = TypeVar("T")

VALIDATED_TAG = "validated-investigation"
DEFAULT_BANK_RETAIN_MISSION = (
    "Store validated cybersecurity incident investigations, observed indicators, "
    "confirmed root causes, and verified remediation outcomes for SOC recall."
)
DEFAULT_BANK_REFLECT_MISSION = (
    "Synthesize prior analyst-confirmed incident investigations and verified "
    "remediations to guide triage and response without fabricating evidence."
)


class HindsightMemoryService:
    """Service layer wrapping the official Hindsight Python SDK."""

    def __init__(
        self,
        settings: Settings,
        client_factory: Callable[[Settings], Hindsight] | None = None,
    ) -> None:
        self._settings = settings
        self._bank_id = (settings.hindsight_bank_id or "cyberrecall-soc").strip()
        self._client_factory = client_factory or self._default_client_factory

    @property
    def bank_id(self) -> str:
        """Return the dedicated memory bank identifier."""
        return self._bank_id

    @staticmethod
    def _default_client_factory(settings: Settings) -> Hindsight:
        return Hindsight(
            base_url=settings.hindsight_api_url.rstrip("/"),
            api_key=settings.hindsight_api_key or None,
            timeout=settings.hindsight_timeout_seconds,
            user_agent="cyberrecall-ai/0.1.0",
            max_attempts=settings.hindsight_max_attempts,
        )

    def _is_url_valid(self) -> bool:
        raw_url = self._settings.hindsight_api_url.strip()
        if not raw_url:
            return False
        parsed = urlparse(raw_url)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)

    def _require_ready_config(self) -> None:
        if not self._settings.hindsight_enabled:
            raise MemoryServiceDisabledError()
        if not self._is_url_valid():
            raise MemoryServiceUnavailableError(
                "HINDSIGHT_API_URL is missing or invalid while HINDSIGHT_ENABLED=true."
            )

    @staticmethod
    def _is_transient_error(exc: Exception) -> bool:
        if isinstance(
            exc,
            (
                asyncio.TimeoutError,
                TimeoutError,
                ConnectionError,
                aiohttp.ClientError,
            ),
        ):
            return True
        status_code = getattr(exc, "status", None) or getattr(exc, "status_code", None)
        if isinstance(status_code, int) and status_code in {429, 502, 503, 504}:
            return True
        return False

    async def _run_with_retry(
        self,
        operation_name: str,
        coro_factory: Callable[[], Awaitable[T]],
        *,
        allow_retry: bool = True,
    ) -> T:
        attempts = self._settings.hindsight_max_attempts if allow_retry else 1
        base_delay = self._settings.hindsight_retry_base_delay_seconds
        timeout = self._settings.hindsight_timeout_seconds

        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return await asyncio.wait_for(coro_factory(), timeout=timeout)
            except Exception as exc:
                last_exc = exc
                transient = self._is_transient_error(exc)
                if attempt >= attempts or not transient:
                    logger.error(
                        "Hindsight %s failed (attempt %d/%d, transient=%s): %s",
                        operation_name,
                        attempt,
                        attempts,
                        transient,
                        type(exc).__name__,
                    )
                    raise MemoryServiceUnavailableError(
                        f"Hindsight {operation_name} failed: {type(exc).__name__}",
                        details={"operation": operation_name, "attempts": attempt},
                    ) from exc

                delay = base_delay * (2 ** (attempt - 1)) + random.uniform(0.0, 0.25)
                logger.warning(
                    "Transient error during Hindsight %s (attempt %d/%d); retrying in %.2fs",
                    operation_name,
                    attempt,
                    attempts,
                    delay,
                )
                await asyncio.sleep(delay)

        raise MemoryServiceUnavailableError(
            f"Hindsight {operation_name} failed unexpectedly.",
            details={"error": type(last_exc).__name__ if last_exc else "unknown"},
        )

    async def _ensure_bank_configured(self, client: Hindsight) -> None:
        """Ensure the dedicated SOC memory bank exists in Hindsight."""
        try:
            await self._run_with_retry(
                "ensure_bank",
                lambda: client.acreate_bank(
                    bank_id=self._bank_id,
                    retain_mission=DEFAULT_BANK_RETAIN_MISSION,
                    reflect_mission=DEFAULT_BANK_REFLECT_MISSION,
                ),
            )
        except MemoryServiceUnavailableError:
            # Propagate connectivity/timeout failures directly
            raise
        except Exception as exc:
            logger.warning(
                "Non-fatal bank initialization warning for bank '%s': %s",
                self._bank_id,
                type(exc).__name__,
            )

    def get_sync_readiness_summary(self) -> HindsightReadiness:
        """Return lightweight configuration readiness without blocking on network I/O."""
        if not self._settings.hindsight_enabled:
            return HindsightReadiness(
                status="disabled",
                enabled=False,
                ready_for_integration=True,
                bank_id=self._bank_id,
                note="Hindsight persistent memory is disabled (HINDSIGHT_ENABLED=false).",
            )
        if not self._is_url_valid():
            return HindsightReadiness(
                status="error",
                enabled=True,
                ready_for_integration=False,
                bank_id=self._bank_id,
                note="HINDSIGHT_ENABLED=true but HINDSIGHT_API_URL is missing or invalid.",
            )
        return HindsightReadiness(
            status="configured",
            enabled=True,
            ready_for_integration=True,
            bank_id=self._bank_id,
            note=f"Hindsight client configured for bank '{self._bank_id}'.",
        )

    async def check_health(self) -> MemoryHealthResponse:
        """Probe the Hindsight server using aget_version() and report real status."""
        checked_at = datetime.now(timezone.utc)
        if not self._settings.hindsight_enabled:
            return MemoryHealthResponse(
                status="disabled",
                enabled=False,
                configured=self._is_url_valid(),
                reachable=False,
                bank_id=self._bank_id,
                note="Hindsight persistent memory is disabled (HINDSIGHT_ENABLED=false).",
                checked_at=checked_at,
            )

        if not self._is_url_valid():
            return MemoryHealthResponse(
                status="error",
                enabled=True,
                configured=False,
                reachable=False,
                bank_id=self._bank_id,
                note="HINDSIGHT_ENABLED=true but HINDSIGHT_API_URL is missing or invalid.",
                checked_at=checked_at,
            )

        client = self._client_factory(self._settings)
        try:
            version = await self._run_with_retry(
                "health_check",
                lambda: client.aget_version(),
            )
            features = self._extract_features(getattr(version, "features", None))
            return MemoryHealthResponse(
                status="connected",
                enabled=True,
                configured=True,
                reachable=True,
                bank_id=self._bank_id,
                api_version=getattr(version, "api_version", None),
                features=features,
                note=f"Connected to Hindsight API for memory bank '{self._bank_id}'.",
                checked_at=checked_at,
            )
        except MemoryServiceUnavailableError as exc:
            return MemoryHealthResponse(
                status="error",
                enabled=True,
                configured=True,
                reachable=False,
                bank_id=self._bank_id,
                note=exc.message,
                checked_at=checked_at,
            )
        finally:
            await self._safe_close(client)

    @staticmethod
    def _extract_features(raw_features: Any) -> list[str]:
        if raw_features is None:
            return []
        if isinstance(raw_features, list):
            return [str(item) for item in raw_features]
        if isinstance(raw_features, dict):
            return [str(k) for k, v in raw_features.items() if v]
        if hasattr(raw_features, "model_dump"):
            dumped = raw_features.model_dump()
            if isinstance(dumped, dict):
                return [str(k) for k, v in dumped.items() if v]
        return []

    @staticmethod
    async def _safe_close(client: Hindsight) -> None:
        close_fn = getattr(client, "aclose", None)
        if callable(close_fn):
            try:
                await close_fn()
            except Exception:
                pass

    @staticmethod
    def _format_validated_experience(
        incident: Incident,
        investigation_id: str,
        payload: RetainIncidentRequest,
        event_timestamp: datetime,
    ) -> str:
        """Render an analyst-validated investigation record into structured memory text.

        Only confirmed investigation facts and verified remediation outcomes are
        written to Hindsight. Unvalidated AI hypotheses are intentionally excluded.
        """
        indicators_block = "\n".join(
            f"- {item}" for item in payload.observed_indicators
        )
        steps_block = "\n".join(
            f"{idx}. {step}"
            for idx, step in enumerate(payload.investigation_steps, start=1)
        )
        findings_block = "\n".join(
            f"- {finding}" for finding in payload.confirmed_findings
        )

        lines = [
            f"Validated Cybersecurity Incident Investigation",
            f"Incident ID: {incident.id}",
            f"Investigation ID: {investigation_id}",
            f"Incident Title: {incident.title}",
            f"Severity: {incident.severity}",
            f"Telemetry Source: {incident.source}",
            f"Attack Category: {payload.attack_category}",
            f"Event Timestamp: {event_timestamp.isoformat()}",
            "",
            "Observed Indicators:",
            indicators_block,
            "",
            "Investigation Steps:",
            steps_block,
            "",
            f"Confirmed Root Cause: {payload.root_cause}",
            "",
            "Analyst-Confirmed Findings:",
            findings_block,
            "",
            f"Remediation Performed: {payload.remediation_performed}",
            f"Remediation Outcome: {payload.remediation_outcome}",
        ]
        if payload.analyst_notes:
            lines.extend(["", f"Analyst Notes: {payload.analyst_notes.strip()}"])
        return "\n".join(lines)

    @staticmethod
    def _stable_document_id(incident_id: str, investigation_id: str) -> str:
        return f"cyberrecall-incident-{incident_id}-inv-{investigation_id}"

    async def retain_incident(
        self,
        db: Session,
        payload: RetainIncidentRequest,
    ) -> RetainIncidentResponse:
        """Retain an analyst-validated investigation outcome into Hindsight memory."""
        incident = db.get(Incident, payload.incident_id)
        if incident is None:
            raise ResourceNotFoundError("Incident", payload.incident_id)

        if not payload.analyst_validated:
            raise MemoryValidationError(
                "Only analyst-validated investigations may be retained in persistent memory.",
                details={"analyst_validated": False},
            )
        if not payload.confirmed_findings:
            raise MemoryValidationError(
                "At least one analyst-confirmed finding is required before memory retention.",
                details={"confirmed_findings_count": 0},
            )

        investigation = self._resolve_or_prepare_investigation(db, incident, payload)
        document_id = (
            investigation.hindsight_document_id
            or self._stable_document_id(incident.id, investigation.id)
        )

        # Prevent duplicate ingestion in SQLite before calling Hindsight
        if (
            investigation.hindsight_document_id == document_id
            and investigation.memory_retained_at is not None
            and not payload.overwrite
        ):
            logger.info(
                "Skipping duplicate Hindsight retention for incident=%s investigation=%s document_id=%s",
                incident.id,
                investigation.id,
                document_id,
            )
            return RetainIncidentResponse(
                retained=False,
                duplicate_prevented=True,
                incident_id=incident.id,
                investigation_id=investigation.id,
                bank_id=investigation.hindsight_bank_id or self._bank_id,
                document_id=document_id,
                hindsight_memory_id=investigation.hindsight_memory_id,
                operation_id=investigation.hindsight_operation_id,
                items_count=0,
                retained_at=investigation.memory_retained_at,
                note=(
                    "Duplicate ingestion prevented: investigation is already retained "
                    "under this stable document_id."
                ),
            )

        self._require_ready_config()

        event_ts = payload.event_timestamp or incident.detected_at or datetime.now(timezone.utc)
        if event_ts.tzinfo is None:
            event_ts = event_ts.replace(tzinfo=timezone.utc)

        content = self._format_validated_experience(
            incident,
            investigation.id,
            payload,
            event_ts,
        )
        metadata: dict[str, str] = {
            "incident_id": incident.id,
            "investigation_id": investigation.id,
            "attack_category": payload.attack_category,
            "severity": str(incident.severity),
            "source": str(incident.source),
            "remediation_outcome": payload.remediation_outcome,
            "validation_status": "analyst_confirmed",
            "ai_hypotheses_excluded": "true",
        }
        tags = [
            VALIDATED_TAG,
            f"category:{payload.attack_category.lower()}",
            f"outcome:{payload.remediation_outcome}",
            f"incident:{incident.id}",
        ]

        client = self._client_factory(self._settings)
        try:
            await self._ensure_bank_configured(client)
            retain_resp = await self._run_with_retry(
                "retain_incident",
                lambda: client.aretain(
                    bank_id=self._bank_id,
                    content=content,
                    timestamp=event_ts,
                    context=(
                        f"Validated SOC investigation | category={payload.attack_category} "
                        f"| outcome={payload.remediation_outcome}"
                    ),
                    document_id=document_id,
                    metadata=metadata,
                    tags=tags,
                    update_mode="replace" if payload.overwrite else None,
                ),
                # Safe to retry because stable document_id + replace prevents duplication
                allow_retry=True,
            )
        finally:
            await self._safe_close(client)

        if not getattr(retain_resp, "success", True):
            raise MemoryServiceUnavailableError(
                "Hindsight retain call did not report success.",
                details={"document_id": document_id},
            )

        retained_at = datetime.now(timezone.utc)
        operation_id = getattr(retain_resp, "operation_id", None)
        items_count = int(getattr(retain_resp, "items_count", 1) or 1)
        memory_ref = operation_id or document_id

        self._persist_investigation_retention(
            db=db,
            investigation=investigation,
            payload=payload,
            document_id=document_id,
            memory_ref=memory_ref,
            operation_id=operation_id,
            retained_at=retained_at,
        )

        logger.info(
            "Retained validated investigation in Hindsight (bank=%s, document_id=%s, items=%d)",
            self._bank_id,
            document_id,
            items_count,
        )
        return RetainIncidentResponse(
            retained=True,
            duplicate_prevented=False,
            incident_id=incident.id,
            investigation_id=investigation.id,
            bank_id=self._bank_id,
            document_id=document_id,
            hindsight_memory_id=memory_ref,
            operation_id=operation_id,
            items_count=items_count,
            retained_at=retained_at,
            note="Validated investigation retained in Hindsight memory and linked in SQLite.",
        )

    def _resolve_or_prepare_investigation(
        self,
        db: Session,
        incident: Incident,
        payload: RetainIncidentRequest,
    ) -> Investigation:
        if payload.investigation_id:
            investigation = db.get(Investigation, payload.investigation_id)
            if investigation is None or investigation.incident_id != incident.id:
                raise ResourceNotFoundError("Investigation", payload.investigation_id)
            return investigation

        existing = db.scalar(
            select(Investigation)
            .where(Investigation.incident_id == incident.id)
            .order_by(Investigation.created_at.desc())
        )
        if existing is not None:
            return existing

        investigation = Investigation(
            id=str(uuid.uuid4()),
            incident_id=incident.id,
            status=InvestigationStatus.COMPLETED.value,
            started_at=incident.detected_at,
        )
        db.add(investigation)
        db.flush()
        return investigation

    def _persist_investigation_retention(
        self,
        *,
        db: Session,
        investigation: Investigation,
        payload: RetainIncidentRequest,
        document_id: str,
        memory_ref: str,
        operation_id: str | None,
        retained_at: datetime,
    ) -> None:
        investigation.status = InvestigationStatus.COMPLETED.value
        investigation.attack_category = payload.attack_category
        investigation.observed_indicators = json.dumps(payload.observed_indicators)
        investigation.investigation_steps = json.dumps(payload.investigation_steps)
        investigation.root_cause = payload.root_cause
        investigation.confirmed_findings = json.dumps(payload.confirmed_findings)
        investigation.ai_hypotheses = json.dumps(payload.ai_hypotheses)
        investigation.remediation_performed = payload.remediation_performed
        investigation.remediation_outcome = payload.remediation_outcome
        investigation.analyst_validated = True
        investigation.analyst_notes = payload.analyst_notes
        investigation.summary = (
            f"[{payload.attack_category}] {payload.root_cause} "
            f"(Remediation: {payload.remediation_outcome})"
        )
        investigation.hindsight_bank_id = self._bank_id
        investigation.hindsight_document_id = document_id
        investigation.hindsight_memory_id = memory_ref
        investigation.hindsight_operation_id = operation_id
        investigation.memory_retained_at = retained_at
        investigation.completed_at = investigation.completed_at or retained_at

        db.add(investigation)
        db.commit()
        db.refresh(investigation)

    @staticmethod
    def build_recall_query(
        *,
        query: str | None = None,
        attack_category: str | None = None,
        observed_indicators: list[str] | None = None,
        investigation_context: str | None = None,
        incident: Incident | None = None,
    ) -> str:
        """Assemble a focused semantic + indicator retrieval query for Hindsight."""
        parts: list[str] = []
        if query and query.strip():
            parts.append(query.strip())
        if incident is not None:
            parts.append(
                f"Incident: {incident.title}. Source: {incident.source}. "
                f"Severity: {incident.severity}. Details: {incident.description}"
            )
        if attack_category and attack_category.strip():
            parts.append(f"Attack category: {attack_category.strip()}")
        if observed_indicators:
            parts.append(
                "Observed indicators: " + ", ".join(ind for ind in observed_indicators if ind.strip())
            )
        if investigation_context and investigation_context.strip():
            parts.append(f"Investigation context: {investigation_context.strip()}")

        combined = " | ".join(parts).strip()
        if len(combined) < 3:
            raise MemoryValidationError(
                "Provide a query, attack category, observed indicators, or investigation context for recall."
            )
        return combined

    async def recall_similar(
        self,
        payload: RecallRequest,
        *,
        incident: Incident | None = None,
    ) -> RecallSimilarResponse:
        """Retrieve relevant historical investigations from Hindsight memory."""
        self._require_ready_config()
        search_query = self.build_recall_query(
            query=payload.query,
            attack_category=payload.attack_category,
            observed_indicators=payload.observed_indicators,
            investigation_context=payload.investigation_context,
            incident=incident,
        )

        tags = [VALIDATED_TAG] if payload.validated_only else None
        tags_match = "all_strict" if payload.validated_only else "any"

        client = self._client_factory(self._settings)
        try:
            recall_resp = await self._run_with_retry(
                "recall_similar",
                lambda: client.arecall(
                    bank_id=self._bank_id,
                    query=search_query,
                    max_tokens=payload.max_tokens,
                    budget=payload.budget,
                    include_entities=payload.include_entities,
                    tags=tags,
                    tags_match=tags_match,
                ),
            )
        finally:
            await self._safe_close(client)

        raw_results = list(getattr(recall_resp, "results", []) or [])
        normalized: list[RecalledMemoryItem] = []
        for item in raw_results:
            entities_raw = getattr(item, "entities", None) or []
            entity_names: list[str] = []
            for ent in entities_raw:
                if isinstance(ent, str):
                    entity_names.append(ent)
                elif isinstance(ent, dict) and "text" in ent:
                    entity_names.append(str(ent["text"]))
                elif hasattr(ent, "name"):
                    entity_names.append(str(getattr(ent, "name")))
                elif hasattr(ent, "text"):
                    entity_names.append(str(getattr(ent, "text")))

            raw_scores = getattr(item, "scores", None)
            scores_dict: dict[str, float] | None = None
            if isinstance(raw_scores, dict):
                scores_dict = {str(k): float(v) for k, v in raw_scores.items() if v is not None}

            raw_meta = getattr(item, "metadata", None)
            meta_dict = (
                {str(k): str(v) for k, v in raw_meta.items()}
                if isinstance(raw_meta, dict)
                else {}
            )

            normalized.append(
                RecalledMemoryItem(
                    id=str(getattr(item, "id", "")),
                    text=str(getattr(item, "text", "")),
                    type=getattr(item, "type", None),
                    context=getattr(item, "context", None),
                    document_id=getattr(item, "document_id", None),
                    occurred_start=self._to_iso(getattr(item, "occurred_start", None)),
                    occurred_end=self._to_iso(getattr(item, "occurred_end", None)),
                    mentioned_at=self._to_iso(getattr(item, "mentioned_at", None)),
                    tags=list(getattr(item, "tags", None) or []),
                    metadata=meta_dict,
                    scores=scores_dict,
                    entities=entity_names,
                )
            )

        logger.info(
            "Hindsight recall completed (bank=%s, results=%d)",
            self._bank_id,
            len(normalized),
        )
        return RecallSimilarResponse(
            bank_id=self._bank_id,
            query=search_query,
            total_results=len(normalized),
            results=normalized,
            retrieved_at=datetime.now(timezone.utc),
        )

    async def reflect_on_incidents(
        self,
        payload: ReflectRequest,
        *,
        incident: Incident | None = None,
    ) -> ReflectIncidentsResponse:
        """Synthesize historical investigation summaries using Hindsight reflect."""
        self._require_ready_config()

        context_parts: list[str] = []
        if incident is not None:
            context_parts.append(
                f"Active incident ({incident.id}): {incident.title} — {incident.description}"
            )
        if payload.context and payload.context.strip():
            context_parts.append(payload.context.strip())
        combined_context = " | ".join(context_parts) if context_parts else None

        tags = [VALIDATED_TAG] if payload.validated_only else None
        tags_match = "all_strict" if payload.validated_only else "any"

        client = self._client_factory(self._settings)
        try:
            reflect_resp = await self._run_with_retry(
                "reflect_on_incidents",
                lambda: client.areflect(
                    bank_id=self._bank_id,
                    query=payload.query,
                    budget=payload.budget,
                    context=combined_context,
                    max_tokens=payload.max_tokens,
                    include_facts=payload.include_facts,
                    tags=tags,
                    tags_match=tags_match,
                ),
            )
        finally:
            await self._safe_close(client)

        based_on_raw = getattr(reflect_resp, "based_on", None)
        facts: list[ReflectFactItem] = []
        if isinstance(based_on_raw, list):
            for fact in based_on_raw:
                facts.append(
                    ReflectFactItem(
                        id=getattr(fact, "id", None) if not isinstance(fact, dict) else fact.get("id"),
                        text=str(getattr(fact, "text", "") if not isinstance(fact, dict) else fact.get("text", "")),
                        type=getattr(fact, "type", None) if not isinstance(fact, dict) else fact.get("type"),
                        context=getattr(fact, "context", None) if not isinstance(fact, dict) else fact.get("context"),
                    )
                )
        elif isinstance(based_on_raw, dict):
            for bucket in based_on_raw.values():
                if isinstance(bucket, list):
                    for fact in bucket:
                        facts.append(
                            ReflectFactItem(
                                id=getattr(fact, "id", None) if not isinstance(fact, dict) else fact.get("id"),
                                text=str(getattr(fact, "text", "") if not isinstance(fact, dict) else fact.get("text", "")),
                                type=getattr(fact, "type", None) if not isinstance(fact, dict) else fact.get("type"),
                                context=getattr(fact, "context", None) if not isinstance(fact, dict) else fact.get("context"),
                            )
                        )

        summary_text = str(getattr(reflect_resp, "text", "") or "")
        logger.info("Hindsight reflect completed (bank=%s, facts=%d)", self._bank_id, len(facts))
        return ReflectIncidentsResponse(
            bank_id=self._bank_id,
            query=payload.query,
            summary=summary_text,
            based_on=facts,
            generated_at=datetime.now(timezone.utc),
        )

    @staticmethod
    def _to_iso(value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value.isoformat()
        return str(value)
