"""Integration tests against a real Hindsight server instance.

These tests are skipped automatically unless RUN_HINDSIGHT_INTEGRATION_TESTS=true
and HINDSIGHT_ENABLED=true with HINDSIGHT_API_URL configured.
"""

from __future__ import annotations

import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.routes.memory import get_memory_service
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db
from app.main import create_application
from app.services.hindsight_memory import HindsightMemoryService

pytestmark = pytest.mark.integration


def _integration_enabled() -> bool:
    return (
        os.getenv("RUN_HINDSIGHT_INTEGRATION_TESTS", "").lower() == "true"
        and os.getenv("HINDSIGHT_ENABLED", "").lower() == "true"
        and bool(os.getenv("HINDSIGHT_API_URL", "").strip())
    )


@pytest.mark.skipif(
    not _integration_enabled(),
    reason="Real Hindsight integration tests require RUN_HINDSIGHT_INTEGRATION_TESTS=true, HINDSIGHT_ENABLED=true, and HINDSIGHT_API_URL.",
)
def test_real_hindsight_end_to_end_scenarios_a_b_c(tmp_path) -> None:
    db_file = tmp_path / "integration_cyberrecall.db"
    db_url = f"sqlite:///{db_file}"
    bank_id = os.getenv("HINDSIGHT_BANK_ID", "cyberrecall-soc")

    settings = Settings(
        HINDSIGHT_ENABLED=True,
        HINDSIGHT_API_URL=os.environ["HINDSIGHT_API_URL"],
        HINDSIGHT_API_KEY=os.getenv("HINDSIGHT_API_KEY", ""),
        HINDSIGHT_BANK_ID=bank_id,
    )

    def make_app_and_engine():
        engine = create_engine(
            db_url,
            connect_args={"check_same_thread": False},
            future=True,
        )

        @event.listens_for(Engine, "connect")
        def _fk(dbapi_conn, _rec):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(bind=engine)
        LocalSession = sessionmaker(
            autocommit=False, autoflush=False, bind=engine, class_=Session
        )
        app = create_application()

        def _db_override():
            sess = LocalSession()
            try:
                yield sess
            finally:
                sess.close()

        app.dependency_overrides[get_db] = _db_override
        app.dependency_overrides[get_memory_service] = lambda: HindsightMemoryService(
            settings
        )
        return app, engine

    unique_marker = uuid.uuid4().hex[:8]

    # Scenario A & B
    app1, engine1 = make_app_and_engine()
    with TestClient(app1) as client1:
        health = client1.get("/api/memory/health")
        assert health.status_code == 200
        assert health.json()["reachable"] is True

        inc_a = client1.post(
            "/api/incidents",
            json={
                "title": f"SSH Brute Force Bastion ({unique_marker})",
                "description": "High-rate SSH brute force targeting root account on port 22.",
                "severity": "high",
                "status": "resolved",
                "source": "SIEM",
            },
        ).json()

        retain = client1.post(
            "/api/memory/retain",
            json={
                "incident_id": inc_a["id"],
                "attack_category": "ssh_brute_force",
                "observed_indicators": ["203.0.113.45", "port:22", f"tag:{unique_marker}"],
                "investigation_steps": [
                    "Inspected auth.log for failed SSH root attempts",
                    "Verified no successful authentication occurred",
                ],
                "root_cause": "Publicly reachable SSH service with password auth enabled",
                "confirmed_findings": [
                    f"Confirmed SSH brute force burst ({unique_marker}) from 203.0.113.45"
                ],
                "remediation_performed": "Blocked 203.0.113.45 and disabled SSH password authentication.",
                "remediation_outcome": "successful",
                "analyst_validated": True,
            },
        )
        assert retain.status_code == 200
        assert retain.json()["retained"] is True

        inc_b = client1.post(
            "/api/incidents",
            json={
                "title": "New SSH Root Login Failures on Edge Host",
                "description": "Repeated failed SSH password attempts on port 22.",
                "severity": "high",
                "status": "open",
                "source": "EDR",
            },
        ).json()

        recall = client1.post(
            f"/api/memory/incidents/{inc_b['id']}/recall",
            json={
                "attack_category": "ssh_brute_force",
                "observed_indicators": ["port:22", unique_marker],
            },
        )
        assert recall.status_code == 200
        assert recall.json()["total_results"] >= 1
    engine1.dispose()

    # Scenario C: Fresh backend instance after restart
    app2, engine2 = make_app_and_engine()
    with TestClient(app2) as client2:
        reflect = client2.post(
            "/api/memory/reflect",
            json={
                "query": f"Summarize validated SSH brute-force remediations including {unique_marker}",
            },
        )
        assert reflect.status_code == 200
        assert reflect.json()["summary"]
    engine2.dispose()
