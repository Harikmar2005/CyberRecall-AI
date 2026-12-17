"""Repeatable two-incident SSH brute-force Hackathon Demo scenario service.

Maintains isolated demo incidents (`is_demo=True`, unique UUIDs) and safe demo reset
without touching operational incidents (`is_demo=False`) or deleting Hindsight bank data.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.investigation import Investigation
from app.schemas.agent import DemoResetResponse, DemoScenarioSpec, DemoStateResponse
from app.schemas.incident import IncidentResponse
from app.services.detection_engine import ingest_and_detect_for_incident

INCIDENT_A_LOGS = "\n".join(
    [
        "2026-12-17T06:15:01Z bastion-01 sshd[4410]: Failed password for root from 203.0.113.45 port 54110 ssh2",
        "2026-12-17T06:15:04Z bastion-01 sshd[4411]: Failed password for root from 203.0.113.45 port 54111 ssh2",
        "2026-12-17T06:15:07Z bastion-01 sshd[4412]: Failed password for root from 203.0.113.45 port 54112 ssh2",
        "2026-12-17T06:15:11Z bastion-01 sshd[4413]: Failed password for root from 203.0.113.45 port 54113 ssh2",
        "2026-12-17T06:15:14Z bastion-01 sshd[4414]: Failed password for root from 203.0.113.45 port 54114 ssh2",
        "2026-12-17T06:15:18Z bastion-01 sshd[4415]: Failed password for invalid user admin from 203.0.113.45 port 54115 ssh2",
        "2026-12-17T06:15:22Z bastion-01 sshd[4416]: Failed password for root from 203.0.113.45 port 54116 ssh2",
        "2026-12-17T06:15:26Z bastion-01 sshd[4417]: Connection closed by authenticating user root 203.0.113.45 port 54116 [preauth]",
    ]
)

INCIDENT_B_LOGS = "\n".join(
    [
        "2026-12-17T14:42:10Z bastion-02 sshd[8821]: Failed password for invalid user admin from 198.51.100.77 port 60201 ssh2",
        "2026-12-17T14:42:13Z bastion-02 sshd[8822]: Failed password for invalid user admin from 198.51.100.77 port 60202 ssh2",
        "2026-12-17T14:42:16Z bastion-02 sshd[8823]: Failed password for admin from 198.51.100.77 port 60203 ssh2",
        "2026-12-17T14:42:19Z bastion-02 sshd[8824]: Failed password for admin from 198.51.100.77 port 60204 ssh2",
        "2026-12-17T14:42:23Z bastion-02 sshd[8825]: Failed password for admin from 198.51.100.77 port 60205 ssh2",
        "2026-12-17T14:42:27Z bastion-02 sshd[8826]: Failed password for admin from 198.51.100.77 port 60206 ssh2",
        "2026-12-17T14:42:31Z bastion-02 sshd[8827]: Disconnected from authenticating user admin 198.51.100.77 port 60206 [preauth]",
    ]
)

DEMO_SPECS: dict[Literal["incident_a", "incident_b"], DemoScenarioSpec] = {
    "incident_a": DemoScenarioSpec(
        key="incident_a",
        title="SSH Brute Force Attack on Production Bastion",
        severity=IncidentSeverity.HIGH.value,
        source="SIEM",
        target_host="bastion-01",
        attacker_ip="203.0.113.45",
        target_port=22,
        target_username="root",
        log_format="ssh_auth",
        sample_logs=INCIDENT_A_LOGS,
        suggested_root_cause=(
            "External automated SSH credential brute-force campaign from 203.0.113.45 "
            "targeting port 22 and privileged user root on bastion-01 (no successful login observed)."
        ),
        suggested_remediation=(
            "Block attacker IP 203.0.113.45 at perimeter firewall, enforce Fail2ban SSH throttling, "
            "disable root password SSH authentication (PermitRootLogin prohibit-password), and require SSH keys."
        ),
    ),
    "incident_b": DemoScenarioSpec(
        key="incident_b",
        title="Repeated SSH Authentication Attack on Edge Bastion",
        severity=IncidentSeverity.HIGH.value,
        source="EDR",
        target_host="bastion-02",
        attacker_ip="198.51.100.77",
        target_port=22,
        target_username="admin",
        log_format="ssh_auth",
        sample_logs=INCIDENT_B_LOGS,
        suggested_root_cause=(
            "External automated SSH password-guessing attack from 198.51.100.77 "
            "targeting port 22 and administrative account admin on edge host bastion-02."
        ),
        suggested_remediation=(
            "Require analyst approval to block 198.51.100.77 at the edge firewall, verify no Accepted login occurred "
            "on bastion-02, apply Fail2ban rate limiting, and restrict port 22 SSH access to trusted bastion CIDRs."
        ),
    ),
}


def get_demo_specs() -> list[DemoScenarioSpec]:
    return [DEMO_SPECS["incident_a"], DEMO_SPECS["incident_b"]]


def get_demo_state(db: Session) -> DemoStateResponse:
    """Return scenario specs and current persisted state for active demo Incident A and B."""
    inc_a = db.scalar(
        select(Incident)
        .where(Incident.is_demo.is_(True), Incident.demo_scenario_key == "incident_a")
        .order_by(Incident.created_at.desc())
        .limit(1)
    )
    inc_b = db.scalar(
        select(Incident)
        .where(Incident.is_demo.is_(True), Incident.demo_scenario_key == "incident_b")
        .order_by(Incident.created_at.desc())
        .limit(1)
    )

    inv_a = (
        db.scalar(
            select(Investigation)
            .where(Investigation.incident_id == inc_a.id)
            .order_by(Investigation.created_at.desc())
            .limit(1)
        )
        if inc_a
        else None
    )
    inv_b = (
        db.scalar(
            select(Investigation)
            .where(Investigation.incident_id == inc_b.id)
            .order_by(Investigation.created_at.desc())
            .limit(1)
        )
        if inc_b
        else None
    )

    return DemoStateResponse(
        specs=get_demo_specs(),
        incident_a_id=inc_a.id if inc_a else None,
        incident_a_investigation_id=inv_a.id if inv_a else None,
        incident_a_validated=bool(inv_a and inv_a.analyst_validated),
        incident_a_retained_doc_id=inv_a.hindsight_document_id if inv_a else None,
        incident_b_id=inc_b.id if inc_b else None,
        incident_b_investigation_id=inv_b.id if inv_b else None,
        incident_b_used_memory=bool(inv_b and inv_b.used_historical_memory),
    )


def create_demo_incident(
    db: Session,
    scenario_key: str,
) -> tuple[IncidentResponse, int, int]:
    """Create a fresh, unique-ID demo incident (`incident_a` or `incident_b`) and ingest its SSH logs."""
    if scenario_key not in DEMO_SPECS:
        raise ResourceNotFoundError("DemoScenario", scenario_key)

    spec = DEMO_SPECS[scenario_key]  # type: ignore[index]
    detected_ts = (
        datetime(2026, 12, 17, 6, 15, 1, tzinfo=timezone.utc)
        if scenario_key == "incident_a"
        else datetime(2026, 12, 17, 14, 42, 10, tzinfo=timezone.utc)
    )
    description = (
        f"Detected repeated SSH authentication failures targeting host={spec.target_host} "
        f"from external attacker IP {spec.attacker_ip} on port={spec.target_port} "
        f"for username={spec.target_username} (source: {spec.source})."
    )

    incident = Incident(
        title=spec.title,
        description=description,
        severity=spec.severity,
        status=IncidentStatus.OPEN.value,
        source=spec.source,
        detected_at=detected_ts,
        is_demo=True,
        demo_scenario_key=scenario_key,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    events, detections, _neutralized, _indicators = ingest_and_detect_for_incident(
        db,
        incident,
        raw_logs=spec.sample_logs,
        log_format=spec.log_format,
        replace_existing=True,
    )
    return IncidentResponse.model_validate(incident), len(events), len(detections)


def reset_demo_scenario(db: Session) -> DemoResetResponse:
    """Delete ONLY `is_demo=True` incidents & cascade children while preserving operational data and Hindsight bank."""
    demo_ids = list(
        db.scalars(select(Incident.id).where(Incident.is_demo.is_(True))).all()
    )
    deleted_count = len(demo_ids)
    if demo_ids:
        db.execute(delete(Incident).where(Incident.id.in_(demo_ids)))
        db.commit()

    preserved_count = int(
        db.scalar(
            select(func.count()).select_from(Incident).where(Incident.is_demo.is_(False))
        )
        or 0
    )

    return DemoResetResponse(
        deleted_demo_incidents=deleted_count,
        preserved_operational_incidents=preserved_count,
        hindsight_bank_untouched=True,
        note=(
            f"Removed {deleted_count} demo incident(s) and preserved {preserved_count} "
            "operational incident(s). Hindsight bank 'cyberrecall-soc' was left untouched."
        ),
    )
