"""Measurable investigation acceleration metrics and repeatable evaluation runner."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.db.base import Base
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.investigation import Investigation
from app.schemas.agent import (
    EvaluationCaseResult,
    EvaluationRunResponse,
    InvestigationMetricsResponse,
    StartInvestigationRequest,
)
from app.services.hindsight_memory import HindsightMemoryService
from app.services.investigation_agent import InvestigationAgentService
from app.services.llm_provider import ConfigurableLLMClient

# Repeatable benchmark incident cases covering SSH brute force, web auth probing, and Windows logon abuse
BENCHMARK_DATASET: list[dict[str, str]] = [
    {
        "case_id": "ssh-brute-force-01",
        "title": "SSH Brute Force Attack on Edge Bastion",
        "description": "High-rate failed SSH root logins observed from external IP 203.0.113.45 targeting port 22 on bastion-01.",
        "source": "SIEM",
        "severity": IncidentSeverity.HIGH.value,
        "attack_category": "ssh_brute_force",
        "raw_logs": "\n".join(
            [
                "2026-12-17T08:00:01Z bastion-01 sshd[101]: Failed password for root from 203.0.113.45 port 50101 ssh2",
                "2026-12-17T08:00:04Z bastion-01 sshd[102]: Failed password for root from 203.0.113.45 port 50102 ssh2",
                "2026-12-17T08:00:07Z bastion-01 sshd[103]: Failed password for invalid user admin from 203.0.113.45 port 50103 ssh2",
                "2026-12-17T08:00:10Z bastion-01 sshd[104]: Failed password for root from 203.0.113.45 port 50104 ssh2",
            ]
        ),
    },
    {
        "case_id": "web-credential-probe-02",
        "title": "Repeated HTTP 401/403 Auth Failures on Admin Portal",
        "description": "Source IP 198.51.100.77 probed /admin and /wp-login.php on web-prod-1.",
        "source": "WAF",
        "severity": IncidentSeverity.MEDIUM.value,
        "attack_category": "web_auth_probing",
        "raw_logs": "\n".join(
            [
                '198.51.100.77 - - [17/Dec/2026:08:10:01 +0000] "POST /wp-login.php HTTP/1.1" 401 512',
                '198.51.100.77 - - [17/Dec/2026:08:10:03 +0000] "POST /admin/login HTTP/1.1" 403 421',
                '198.51.100.77 - - [17/Dec/2026:08:10:05 +0000] "GET /.env HTTP/1.1" 404 198',
                '198.51.100.77 - - [17/Dec/2026:08:10:07 +0000] "POST /api/auth HTTP/1.1" 401 310',
            ]
        ),
    },
    {
        "case_id": "windows-failed-then-success-03",
        "title": "Windows Repeated 4625 Failures Followed by 4624 Success",
        "description": "Multiple failed RDP logons followed by successful logon for svc_deploy from 192.0.2.88 on srv-app-02.",
        "source": "EDR",
        "severity": IncidentSeverity.CRITICAL.value,
        "attack_category": "credential_compromise",
        "raw_logs": "\n".join(
            [
                '{"EventID": 4625, "TimeCreated": "2026-12-17T08:20:00Z", "IpAddress": "192.0.2.88", "TargetUserName": "svc_deploy", "Computer": "srv-app-02"}',
                '{"EventID": 4625, "TimeCreated": "2026-12-17T08:20:05Z", "IpAddress": "192.0.2.88", "TargetUserName": "svc_deploy", "Computer": "srv-app-02"}',
                '{"EventID": 4624, "TimeCreated": "2026-12-17T08:20:15Z", "IpAddress": "192.0.2.88", "TargetUserName": "svc_deploy", "Computer": "srv-app-02"}',
            ]
        ),
    },
]


def compute_investigation_metrics(db: Session) -> InvestigationMetricsResponse:
    """Compute real aggregate performance metrics strictly from persisted SQLite investigations."""
    rows = list(db.scalars(select(Investigation)).all())
    total = len(rows)
    validated = sum(1 for r in rows if r.analyst_validated)
    with_mem = [r for r in rows if r.used_historical_memory]
    without_mem = [r for r in rows if not r.used_historical_memory]

    durations = [r.duration_ms for r in rows if r.duration_ms is not None]
    durations_mem = [r.duration_ms for r in with_mem if r.duration_ms is not None]
    durations_no_mem = [r.duration_ms for r in without_mem if r.duration_ms is not None]

    total_retrieved = sum(r.historical_memories_retrieved for r in rows)
    total_useful = sum(r.useful_historical_matches for r in rows)
    relevance_rate = (
        round(total_useful / total_retrieved, 4) if total_retrieved > 0 else None
    )

    accepted_pairs = [
        (r.recommendations_accepted_count, r.steps_recommended_count)
        for r in rows
        if r.recommendations_accepted_count is not None and r.steps_recommended_count > 0
    ]
    acceptance_rate = (
        round(
            sum(acc for acc, _ in accepted_pairs)
            / sum(rec for _, rec in accepted_pairs),
            4,
        )
        if accepted_pairs
        else None
    )

    outcome_rows = [
        r for r in rows if r.remediation_outcome in {"successful", "partial", "failed"}
    ]
    success_rate = (
        round(
            sum(1 for r in outcome_rows if r.remediation_outcome == "successful")
            / len(outcome_rows),
            4,
        )
        if outcome_rows
        else None
    )

    avg_reused = (
        round(sum(r.steps_reused_from_history for r in with_mem) / len(with_mem), 2)
        if with_mem
        else None
    )

    return InvestigationMetricsResponse(
        total_investigations=total,
        validated_investigations=validated,
        investigations_with_memory=len(with_mem),
        investigations_without_memory=len(without_mem),
        avg_duration_ms=round(sum(durations) / len(durations), 2) if durations else None,
        avg_duration_with_memory_ms=(
            round(sum(durations_mem) / len(durations_mem), 2)
            if durations_mem
            else None
        ),
        avg_duration_without_memory_ms=(
            round(sum(durations_no_mem) / len(durations_no_mem), 2)
            if durations_no_mem
            else None
        ),
        avg_historical_memories_retrieved=(
            round(total_retrieved / total, 2) if total > 0 else None
        ),
        historical_memory_relevance_rate=relevance_rate,
        recommendation_acceptance_rate=acceptance_rate,
        successful_remediation_rate=success_rate,
        avg_steps_reused_from_history=avg_reused,
    )


async def run_baseline_vs_memory_evaluation(
    *,
    settings: Settings,
    memory_service: HindsightMemoryService,
    llm_client: ConfigurableLLMClient,
) -> EvaluationRunResponse:
    """Execute the repeatable benchmark dataset without memory vs with Hindsight memory."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(Engine, "connect")
    def _fk(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    EvalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)
    agent = InvestigationAgentService(settings, memory_service, llm_client)

    case_results: list[EvaluationCaseResult] = []
    with EvalSession() as eval_db:
        for mode_flag, mode_label in (
            (False, "baseline_no_memory"),
            (True, "memory_assisted"),
        ):
            for entry in BENCHMARK_DATASET:
                inc = Incident(
                    title=entry["title"],
                    description=entry["description"],
                    severity=entry["severity"],
                    status=IncidentStatus.OPEN.value,
                    source=entry["source"],
                )
                eval_db.add(inc)
                eval_db.commit()
                eval_db.refresh(inc)

                workflow = await agent.start_investigation(
                    eval_db,
                    inc.id,
                    StartInvestigationRequest(
                        raw_logs=entry["raw_logs"],
                        log_format="auto",
                        use_hindsight_memory=mode_flag,
                    ),
                )
                case_results.append(
                    EvaluationCaseResult(
                        case_id=entry["case_id"],
                        title=entry["title"],
                        attack_category=entry["attack_category"],
                        mode=mode_label,  # type: ignore[arg-type]
                        duration_ms=workflow.duration_ms or 0,
                        historical_memories_retrieved=workflow.historical_memories_retrieved,
                        steps_recommended=workflow.steps_recommended_count,
                        steps_reused_from_history=workflow.steps_reused_from_history,
                        detections_triggered=len(workflow.detections),
                        used_historical_memory=workflow.used_historical_memory,
                    )
                )

    Base.metadata.drop_all(bind=engine)
    engine.dispose()

    baseline_cases = [c for c in case_results if c.mode == "baseline_no_memory"]
    memory_cases = [c for c in case_results if c.mode == "memory_assisted"]

    base_avg = round(
        sum(c.duration_ms for c in baseline_cases) / max(1, len(baseline_cases)),
        2,
    )
    mem_avg = round(
        sum(c.duration_ms for c in memory_cases) / max(1, len(memory_cases)),
        2,
    )
    base_reused = round(
        sum(c.steps_reused_from_history for c in baseline_cases) / max(1, len(baseline_cases)),
        2,
    )
    mem_reused = round(
        sum(c.steps_reused_from_history for c in memory_cases) / max(1, len(memory_cases)),
        2,
    )
    mem_retrieved = round(
        sum(c.historical_memories_retrieved for c in memory_cases) / max(1, len(memory_cases)),
        2,
    )

    limitations = [
        "Automated benchmark measures end-to-end backend execution time (detection + memory recall + LLM inference), not human SOC analyst triage time.",
        "Network and LLM provider response variance affects single-run latency comparisons.",
        "Memory-assisted benefit depends on prior analyst-validated investigations existing in the Hindsight cyberrecall-soc bank.",
    ]

    return EvaluationRunResponse(
        dataset_name="CyberRecall SOC Benchmark v1 (3 multi-format scenarios)",
        cases_per_mode=len(BENCHMARK_DATASET),
        baseline_avg_duration_ms=base_avg,
        memory_assisted_avg_duration_ms=mem_avg,
        duration_delta_ms=round(mem_avg - base_avg, 2),
        baseline_avg_steps_reused=base_reused,
        memory_assisted_avg_steps_reused=mem_reused,
        memory_assisted_avg_memories_retrieved=mem_retrieved,
        cases=case_results,
        limitations=limitations,
        executed_at=datetime.now(timezone.utc),
    )
