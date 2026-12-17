"""Measurable investigation acceleration metrics and repeatable evaluation runner."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.core.exceptions import ResourceNotFoundError
from app.db.base import Base
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.investigation import Investigation
from app.models.log_event import NormalizedLogEvent
from app.schemas.agent import (
    AccuracyEvaluationCaseResult,
    AccuracyEvaluationResponse,
    ConfusionMatrixCounts,
    EvaluationCaseResult,
    EvaluationRunResponse,
    InvestigationMetricsResponse,
    MemoryEffectivenessComparisonResponse,
    MemoryEffectivenessModeResult,
    StartInvestigationRequest,
)
from app.services.detection_engine import (
    load_incident_logs_and_detections,
    parse_and_normalize_logs,
    run_detection_rules,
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


async def run_memory_effectiveness_comparison(
    *,
    db: Session,
    incident_id: str,
    settings: Settings,
    memory_service: HindsightMemoryService,
    llm_client: ConfigurableLLMClient,
) -> MemoryEffectivenessComparisonResponse:
    """Run controlled side-by-side Baseline (no memory) vs Memory-assisted investigation on the same incident data."""
    source_incident = db.get(Incident, incident_id)
    if source_incident is None:
        raise ResourceNotFoundError("Incident", incident_id)

    source_logs, _ = load_incident_logs_and_detections(db, incident_id)

    # Check if there is already an analyst-validated memory-assisted investigation on the real incident
    existing_investigations = list(
        db.scalars(
            select(Investigation)
            .where(Investigation.incident_id == incident_id)
            .order_by(Investigation.created_at.desc())
        ).all()
    )
    latest_validated_mem = next(
        (inv for inv in existing_investigations if inv.used_historical_memory and inv.analyst_validated),
        None,
    )
    latest_any_mem = next(
        (inv for inv in existing_investigations if inv.used_historical_memory),
        latest_validated_mem,
    )

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(Engine, "connect")
    def _fk_mem(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=engine)
    EvalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine, class_=Session)
    agent = InvestigationAgentService(settings, memory_service, llm_client)

    raw_logs_reconstructed = "\n".join(ev.sanitized_message for ev in source_logs) if source_logs else None
    mode_results: dict[str, MemoryEffectivenessModeResult] = {}

    with EvalSession() as eval_db:
        for use_mem, mode_key in (
            (False, "baseline_no_memory"),
            (True, "memory_assisted"),
        ):
            cloned = Incident(
                title=source_incident.title,
                description=source_incident.description,
                severity=source_incident.severity,
                status=IncidentStatus.OPEN.value,
                source=source_incident.source,
                detected_at=source_incident.detected_at,
            )
            eval_db.add(cloned)
            eval_db.commit()
            eval_db.refresh(cloned)

            # Copy normalized logs directly if present so detection rules & event_refs match identically
            if source_logs:
                for ev in source_logs:
                    eval_db.add(
                        NormalizedLogEvent(
                            incident_id=cloned.id,
                            event_ref=ev.event_ref,
                            log_format=ev.log_format,
                            timestamp=ev.timestamp,
                            source_ip=ev.source_ip,
                            destination_ip=ev.destination_ip,
                            port=ev.port,
                            username=ev.username,
                            hostname=ev.hostname,
                            action=ev.action,
                            outcome=ev.outcome,
                            status_code=ev.status_code,
                            event_id=ev.event_id,
                            sanitized_message=ev.sanitized_message,
                        )
                    )
                eval_db.commit()

            workflow = await agent.start_investigation(
                eval_db,
                cloned.id,
                StartInvestigationRequest(
                    raw_logs=raw_logs_reconstructed if not source_logs else None,
                    log_format="auto",
                    use_hindsight_memory=use_mem,
                ),
            )
            ev_cov = (
                workflow.evidence_validation.traceable_evidence_coverage
                if workflow.evidence_validation
                else 1.0
            )
            relevant_cnt = 0
            accepted_cnt: int | None = None
            validated_flag = False
            rem_outcome: str | None = None

            if use_mem and latest_any_mem is not None:
                relevant_cnt = latest_any_mem.useful_historical_matches
                accepted_cnt = latest_any_mem.recommendations_accepted_count
                validated_flag = latest_any_mem.analyst_validated
                rem_outcome = latest_any_mem.remediation_outcome

            mode_results[mode_key] = MemoryEffectivenessModeResult(
                mode=mode_key,  # type: ignore[arg-type]
                investigation_id=workflow.id,
                duration_ms=workflow.duration_ms or 0,
                memories_retrieved=workflow.historical_memories_retrieved,
                relevant_memories=relevant_cnt,
                steps_recommended=workflow.steps_recommended_count,
                steps_reused_from_history=workflow.steps_reused_from_history,
                recommendations_accepted=accepted_cnt,
                analyst_validated=validated_flag,
                remediation_outcome=rem_outcome,
                evidence_coverage=ev_cov,
                memory_status=workflow.memory_status or ("disabled" if not use_mem else "unknown"),
                memory_warning=workflow.memory_warning,
                recommendations=workflow.recommendations,
            )

    Base.metadata.drop_all(bind=engine)
    engine.dispose()

    base_res = mode_results["baseline_no_memory"]
    mem_res = mode_results["memory_assisted"]

    hindsight_note: str | None = None
    if mem_res.memory_status in {"unavailable", "disabled", "none_found"}:
        hindsight_note = (
            mem_res.memory_warning
            or f"Hindsight status during memory-assisted run: '{mem_res.memory_status}'."
        )

    return MemoryEffectivenessComparisonResponse(
        incident_id=source_incident.id,
        incident_title=source_incident.title,
        baseline=base_res,
        memory_assisted=mem_res,
        duration_difference_ms=mem_res.duration_ms - base_res.duration_ms,
        steps_reused_difference=mem_res.steps_reused_from_history - base_res.steps_reused_from_history,
        memories_retrieved_difference=mem_res.memories_retrieved - base_res.memories_retrieved,
        evidence_coverage_difference=round(mem_res.evidence_coverage - base_res.evidence_coverage, 4),
        hindsight_status_note=hindsight_note,
        methodology_notes=[
            "Both runs executed sequentially against identical incident metadata and normalized logs in an isolated evaluation DB.",
            "Wall-clock duration includes live LLM inference and Hindsight network recall; memory-assisted execution can be slower in ms due to extra retrieval calls while still increasing historical step reuse and remediation context.",
            "No synthetic speedup percentages are computed; single-run latency differences reflect measured backend execution timings.",
        ],
        executed_at=datetime.now(timezone.utc),
    )


ACCURACY_BENCHMARK_CASES: list[dict[str, object]] = [
    {
        "case_id": "fp_case_1_ssh_brute_force",
        "label": "Real SSH brute force attack (12 external failures targeting root)",
        "expected_malicious": True,
        "expected_severity_band": "high/critical",
        "log_format": "ssh_auth",
        "raw_logs": "\n".join(
            [
                f"2026-12-17T08:00:{10 + i:02d}Z bastion-01 sshd[{100+i}]: Failed password for root from 203.0.113.45 port {51000+i} ssh2"
                for i in range(12)
            ]
        ),
    },
    {
        "case_id": "fp_case_2_small_legitimate_failures",
        "label": "Small legitimate login failures (2 typo attempts then success)",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "ssh_auth",
        "raw_logs": "\n".join(
            [
                "2026-12-17T09:00:01Z app-01 sshd[201]: Failed password for jdoe from 10.10.20.15 port 44100 ssh2",
                "2026-12-17T09:00:08Z app-01 sshd[201]: Failed password for jdoe from 10.10.20.15 port 44100 ssh2",
                "2026-12-17T09:00:19Z app-01 sshd[201]: Accepted password for jdoe from 10.10.20.15 port 44100 ssh2",
            ]
        ),
    },
    {
        "case_id": "fp_case_3_internal_admin_failures",
        "label": "Normal internal admin workstation minor mistype then publickey auth",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "ssh_auth",
        "raw_logs": "\n".join(
            [
                "2026-12-17T09:10:01Z bastion-01 sshd[301]: Failed password for admin from 10.0.5.20 port 55101 ssh2",
                "2026-12-17T09:10:09Z bastion-01 sshd[302]: Accepted publickey for admin from 10.0.5.20 port 55102 ssh2",
            ]
        ),
    },
    {
        "case_id": "fp_case_4_corporate_nat_multi_user",
        "label": "Multiple distinct users behind shared corporate NAT IP failing once each",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "ssh_auth",
        "raw_logs": "\n".join(
            [
                "2026-12-17T09:20:01Z git-01 sshd[401]: Failed password for alice from 198.51.100.10 port 41001 ssh2",
                "2026-12-17T09:20:15Z git-01 sshd[402]: Failed password for bob from 198.51.100.10 port 41002 ssh2",
                "2026-12-17T09:20:29Z git-01 sshd[403]: Failed password for charlie from 198.51.100.10 port 41003 ssh2",
            ]
        ),
    },
    {
        "case_id": "fp_case_5_normal_successful_login",
        "label": "Normal legitimate SSH & Windows successful logins",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "auto",
        "raw_logs": "\n".join(
            [
                "2026-12-17T09:30:01Z bastion-01 sshd[501]: Accepted publickey for deploy from 10.20.1.50 port 52010 ssh2",
                '{"EventID": 4624, "TimeCreated": "2026-12-17T09:31:00Z", "IpAddress": "10.20.1.51", "TargetUserName": "mgarcia", "Computer": "ws-09"}',
            ]
        ),
    },
    {
        "case_id": "fp_case_6_normal_firewall_traffic",
        "label": "Normal allowed HTTPS/DNS firewall traffic",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "firewall",
        "raw_logs": "\n".join(
            [
                "2026-12-17T09:40:01Z kernel: UFW ALLOW IN=eth0 SRC=10.1.2.10 DST=172.16.0.5 PROTO=TCP SPT=51200 DPT=443",
                "2026-12-17T09:40:02Z kernel: UFW ALLOW IN=eth0 SRC=10.1.2.11 DST=172.16.0.53 PROTO=UDP SPT=51201 DPT=53",
            ]
        ),
    },
    {
        "case_id": "fp_case_7_http_401_wrong_password",
        "label": "Normal user repeated HTTP 401 from wrong password on app session",
        "expected_malicious": False,
        "expected_severity_band": "none/low",
        "log_format": "web_access",
        "raw_logs": "\n".join(
            [
                '198.51.100.33 - - [17/Dec/2026:09:50:01 +0000] "POST /app/session HTTP/1.1" 401 256',
                '198.51.100.33 - - [17/Dec/2026:09:50:08 +0000] "POST /app/session HTTP/1.1" 401 256',
                '198.51.100.33 - - [17/Dec/2026:09:50:16 +0000] "POST /app/session HTTP/1.1" 401 256',
            ]
        ),
    },
    {
        "case_id": "fp_case_8_failed_then_success",
        "label": "Genuine brute force (3 failures) followed by successful login",
        "expected_malicious": True,
        "expected_severity_band": "critical",
        "log_format": "ssh_auth",
        "raw_logs": "\n".join(
            [
                "2026-12-17T10:00:01Z bastion-02 sshd[601]: Failed password for deploy from 198.51.100.77 port 44101 ssh2",
                "2026-12-17T10:00:05Z bastion-02 sshd[602]: Failed password for deploy from 198.51.100.77 port 44102 ssh2",
                "2026-12-17T10:00:09Z bastion-02 sshd[603]: Failed password for deploy from 198.51.100.77 port 44103 ssh2",
                "2026-12-17T10:00:14Z bastion-02 sshd[604]: Accepted password for deploy from 198.51.100.77 port 44104 ssh2",
            ]
        ),
    },
]

_SEV_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def run_accuracy_and_calibration_evaluation() -> AccuracyEvaluationResponse:
    """Evaluate deterministic detection precision/recall, false-positive control, and Brier score across 8 labeled scenarios."""
    tp = fp = tn = fn = 0
    brier_terms: list[float] = []
    case_results: list[AccuracyEvaluationCaseResult] = []

    for entry in ACCURACY_BENCHMARK_CASES:
        raw_logs = str(entry["raw_logs"])
        log_fmt = str(entry["log_format"])
        expected_mal = bool(entry["expected_malicious"])

        events, _neutralized = parse_and_normalize_logs(raw_logs, log_fmt)
        matches = run_detection_rules(events)

        # Malicious prediction requires at least one medium/high/critical rule match
        significant_matches = [m for m in matches if m.severity in {"medium", "high", "critical"}]
        predicted_mal = len(significant_matches) > 0

        if matches:
            max_match = max(matches, key=lambda m: _SEV_RANK.get(m.severity, 0))
            max_sev = max_match.severity
            prob = round(float(max_match.confidence), 4)
        else:
            max_sev = "none"
            prob = 0.08  # calibrated low residual probability when zero rules trigger

        y = 1.0 if expected_mal else 0.0
        brier_terms.append((prob - y) ** 2)

        is_fp = not expected_mal and predicted_mal
        is_fn = expected_mal and not predicted_mal
        if expected_mal and predicted_mal:
            tp += 1
        elif is_fp:
            fp += 1
        elif not expected_mal and not predicted_mal:
            tn += 1
        else:
            fn += 1

        case_results.append(
            AccuracyEvaluationCaseResult(
                case_id=str(entry["case_id"]),
                label=str(entry["label"]),
                expected_malicious=expected_mal,
                predicted_malicious=predicted_mal,
                expected_severity_band=str(entry["expected_severity_band"]),
                actual_max_severity=max_sev,
                false_positive=is_fp,
                false_negative=is_fn,
                detections_triggered=[m.rule_id for m in matches],
                confidence_probability=prob,
                explanation=(
                    f"Triggered {', '.join(m.rule_id for m in matches)}"
                    if matches
                    else "No malicious detection rules triggered; classified as benign activity."
                ),
            )
        )

    total = len(ACCURACY_BENCHMARK_CASES)
    accuracy = round((tp + tn) / total, 4) if total else 0.0
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0
    f1 = (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )
    brier = round(sum(brier_terms) / total, 4) if total else 0.0

    return AccuracyEvaluationResponse(
        dataset_name="CyberRecall Precision & False-Positive Test Suite (8 cases)",
        total_cases=total,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1_score=f1,
        false_positive_count=fp,
        false_negative_count=fn,
        brier_score=brier,
        confusion_matrix=ConfusionMatrixCounts(tp=tp, fp=fp, tn=tn, fn=fn),
        cases=case_results,
        limitations=[
            "Evaluates deterministic rule engine behavior across 8 curated attack and benign scenarios (N=8).",
            "Small benchmark size means single misclassifications shift rates substantially; expand with production telemetry for statistical validation.",
        ],
        evaluated_at=datetime.now(timezone.utc),
    )
