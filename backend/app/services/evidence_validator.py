"""Server-side evidence-reference validation and confidence calibration layer.

Ensures every confirmed finding traces strictly to existing current evidence
(incident metadata, normalized log events, or deterministic detections) and
demotes fabricated/unsupported statements into AI hypotheses.
"""

from __future__ import annotations

import re
from typing import Iterable

from app.models.incident import Incident
from app.models.log_event import DetectionFinding, NormalizedLogEvent
from app.schemas.agent import AttributedFinding, EvidenceValidationSummary
from app.schemas.detection import ExtractedIndicators
from app.services.llm_provider import LLMFindingPayload

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_USER_MENTION_RE = re.compile(
    r"\b(?:user(?:name)?|account)\s+['\"`]?([A-Za-z0-9_.\-]{2,40})['\"`]?",
    re.IGNORECASE,
)
_USER_STOPWORDS = {
    "name",
    "names",
    "account",
    "accounts",
    "credential",
    "credentials",
    "login",
    "logins",
    "logon",
    "session",
    "sessions",
    "invalid",
    "unknown",
    "target",
    "targeted",
    "privileged",
    "service",
    "local",
    "remote",
    "system",
}


def build_valid_evidence_refs(
    *,
    incident: Incident,
    log_events: Iterable[NormalizedLogEvent],
    detections: Iterable[DetectionFinding],
) -> set[str]:
    """Collect every legitimate current-incident evidence reference identifier."""
    refs: set[str] = {
        "incident:title",
        "incident:description",
        "incident:source",
        "incident:detected_at",
        f"incident:{incident.id}",
    }
    for ev in log_events:
        refs.add(ev.event_ref)
    for det in detections:
        refs.add(f"detection:{det.rule_id}")
        refs.add(f"detection:{det.id}")
    return refs


def validate_confirmed_evidence(
    *,
    raw_findings: list[LLMFindingPayload],
    incident: Incident,
    indicators: ExtractedIndicators,
    log_events: list[NormalizedLogEvent],
    detections: list[DetectionFinding],
) -> tuple[list[AttributedFinding], list[AttributedFinding], EvidenceValidationSummary]:
    """Validate LLM-proposed confirmed findings against real evidence and observed indicators.

    Any finding with missing/invalid/historical-only evidence references or
    fabricated IP addresses / unsupported usernames is demoted to `ai_hypotheses`.
    """
    valid_refs = build_valid_evidence_refs(
        incident=incident,
        log_events=log_events,
        detections=detections,
    )
    observed_ips = set(indicators.ip_addresses)
    observed_users = {u.lower() for u in indicators.usernames}

    validated_findings: list[AttributedFinding] = []
    demoted_hypotheses: list[AttributedFinding] = []
    rejected_refs: list[str] = []
    fabricated_indicators: list[str] = []
    notes: list[str] = []

    for item in raw_findings:
        kept_refs: list[str] = []
        item_rejected: list[str] = []
        for ref in item.evidence_refs:
            clean_ref = ref.strip()
            if clean_ref in valid_refs:
                kept_refs.append(clean_ref)
            else:
                item_rejected.append(clean_ref)
                if clean_ref not in rejected_refs:
                    rejected_refs.append(clean_ref)

        # Detect fabricated IP addresses not present in current incident or logs
        mentioned_ips = set(_IPV4_RE.findall(item.statement))
        unknown_ips = sorted(ip for ip in mentioned_ips if ip not in observed_ips)

        # Detect unsupported usernames explicitly cited as user/account <name>
        unknown_users: list[str] = []
        for m in _USER_MENTION_RE.finditer(item.statement):
            candidate = m.group(1).strip().rstrip(".,;:")
            cand_lower = candidate.lower()
            if cand_lower in _USER_STOPWORDS:
                continue
            if cand_lower not in observed_users and candidate not in unknown_users:
                unknown_users.append(candidate)

        for ip in unknown_ips:
            tag = f"ip:{ip}"
            if tag not in fabricated_indicators:
                fabricated_indicators.append(tag)
        for usr in unknown_users:
            tag = f"user:{usr}"
            if tag not in fabricated_indicators:
                fabricated_indicators.append(tag)

        failure_reasons: list[str] = []
        if not item.evidence_refs:
            failure_reasons.append("missing evidence reference")
        elif not kept_refs:
            failure_reasons.append(
                f"invalid or non-current evidence ref(s): {', '.join(item_rejected)}"
            )
        if unknown_ips:
            failure_reasons.append(f"unobserved IP(s): {', '.join(unknown_ips)}")
        if unknown_users:
            failure_reasons.append(f"unsupported username(s): {', '.join(unknown_users)}")

        if failure_reasons:
            reason_str = "; ".join(failure_reasons)
            notes.append(f"Demoted finding to AI hypothesis ({reason_str}).")
            demoted_hypotheses.append(
                AttributedFinding(
                    statement=f"{item.statement} [Flagged by Evidence Validator: {reason_str}]",
                    source="ai_hypothesis",
                    evidence_refs=kept_refs or ["unverified"],
                )
            )
            continue

        if item_rejected:
            notes.append(
                f"Stripped unsupported ref(s) {', '.join(item_rejected)} from confirmed finding."
            )

        src = (
            "log_detection"
            if any(ref.startswith("detection:") for ref in kept_refs)
            else "current_evidence"
        )
        validated_findings.append(
            AttributedFinding(
                statement=item.statement,
                source=src,
                evidence_refs=kept_refs,
            )
        )

    total_checked = len(raw_findings)
    valid_count = len(validated_findings)
    coverage = round(valid_count / total_checked, 4) if total_checked > 0 else 1.0

    summary = EvidenceValidationSummary(
        validated=len(demoted_hypotheses) == 0 and len(rejected_refs) == 0 and len(fabricated_indicators) == 0,
        total_confirmed_checked=total_checked,
        valid_findings_count=valid_count,
        flagged_or_demoted_count=len(demoted_hypotheses),
        rejected_evidence_refs=rejected_refs,
        fabricated_indicators_detected=fabricated_indicators,
        traceable_evidence_coverage=coverage,
        notes=notes,
    )
    return validated_findings, demoted_hypotheses, summary


def calibrate_confidence(
    *,
    llm_score: float,
    llm_level: str,
    llm_explanation: str,
    llm_uncertainty: list[str],
    log_events: list[NormalizedLogEvent],
    detections: list[DetectionFinding],
    evidence_validation: EvidenceValidationSummary,
) -> tuple[float, str, str, list[str]]:
    """Enforce evidence-grounded confidence bounds and level/score consistency."""
    score = max(0.0, min(1.0, float(llm_score)))
    uncertainty = list(llm_uncertainty)
    adjustments: list[str] = []

    if not log_events and not detections:
        if score > 0.65:
            score = 0.65
            adjustments.append(
                "Capped confidence at 0.65 because no raw security logs or deterministic rule detections were attached."
            )
        if not any("log" in note.lower() for note in uncertainty):
            uncertainty.append(
                "No raw security log telemetry was ingested; assessment relies solely on incident metadata."
            )
    elif log_events and not detections:
        if score > 0.72:
            score = 0.72
            adjustments.append(
                "Capped confidence at 0.72 because ingested logs did not trigger deterministic attack detections."
            )

    if evidence_validation.flagged_or_demoted_count > 0:
        penalty = min(0.25, 0.1 * evidence_validation.flagged_or_demoted_count)
        score = round(max(0.15, score - penalty), 2)
        adjustments.append(
            f"Reduced confidence by {penalty:.2f} after demoting {evidence_validation.flagged_or_demoted_count} unsupported finding(s)."
        )
        uncertainty.append(
            "One or more AI-proposed findings lacked valid current-incident evidence references and were moved to AI hypotheses."
        )

    score = round(score, 2)
    if score >= 0.75:
        level = "high"
    elif score >= 0.45:
        level = "medium"
    else:
        level = "low"

    explanation = llm_explanation.strip()
    if adjustments:
        explanation = f"{explanation} Calibration note: {' '.join(adjustments)}"
    elif level != llm_level:
        explanation = (
            f"{explanation} Calibration note: aligned level to '{level}' for score {score:.2f}."
        )

    return score, level, explanation, uncertainty
