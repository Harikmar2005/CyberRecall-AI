"""Mocked unit and acceptance tests for Hindsight persistent memory integration."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.api.routes.memory import get_memory_service
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db
from app.main import create_application
from app.models.investigation import Investigation
from app.services.hindsight_memory import HindsightMemoryService


def _enabled_settings(secret_key: str = "super-secret-hindsight-key-123") -> Settings:
    return Settings(
        HINDSIGHT_ENABLED=True,
        HINDSIGHT_API_URL="http://hindsight.local:8888",
        HINDSIGHT_API_KEY=secret_key,
        HINDSIGHT_BANK_ID="cyberrecall-soc",
        HINDSIGHT_TIMEOUT_SECONDS=5.0,
        HINDSIGHT_MAX_ATTEMPTS=2,
        HINDSIGHT_RETRY_BASE_DELAY_SECONDS=0.0,
    )


class _StatefulMockHindsightClient:
    """In-memory mock mimicking Hindsight SDK responses across operations."""

    def __init__(self, fail_once_on_recall: bool = False, always_fail: bool = False):
        self.fail_once_on_recall = fail_once_on_recall
        self.always_fail = always_fail
        self.retain_calls: list[dict] = []
        self.recall_calls: list[dict] = []
        self.reflect_calls: list[dict] = []
        self.stored_docs: dict[str, dict] = {}
        self.recall_attempts = 0
        self.closed = False

    async def aget_version(self):
        if self.always_fail:
            raise aiohttp.ClientConnectionError("Connection refused")
        return SimpleNamespace(
            api_version="1.3.2",
            features=["retain", "recall", "reflect"],
        )

    async def acreate_bank(self, **kwargs):
        return SimpleNamespace(bank_id=kwargs["bank_id"])

    async def aretain(self, **kwargs):
        if self.always_fail:
            raise TimeoutError("Hindsight retain timed out")
        self.retain_calls.append(kwargs)
        doc_id = kwargs["document_id"]
        self.stored_docs[doc_id] = kwargs
        return SimpleNamespace(
            success=True,
            bank_id=kwargs["bank_id"],
            items_count=1,
            operation_id=f"op-{len(self.retain_calls)}",
        )

    async def arecall(self, **kwargs):
        self.recall_attempts += 1
        if self.always_fail:
            raise aiohttp.ClientConnectionError("Hindsight unreachable")
        if self.fail_once_on_recall and self.recall_attempts == 1:
            raise TimeoutError("Transient timeout")
        self.recall_calls.append(kwargs)

        results = []
        for doc_id, doc in self.stored_docs.items():
            results.append(
                SimpleNamespace(
                    id=f"mem-{doc_id}",
                    text=doc["content"],
                    type="experience",
                    context=doc.get("context"),
                    document_id=doc_id,
                    occurred_start="2026-12-17T08:00:00Z",
                    occurred_end=None,
                    mentioned_at="2026-12-17T08:05:00Z",
                    tags=doc.get("tags", []),
                    metadata=doc.get("metadata", {}),
                    scores={"final": 0.91, "semantic": 0.89},
                    entities=["sshd", "203.0.113.45"],
                )
            )
        return SimpleNamespace(results=results)

    async def areflect(self, **kwargs):
        if self.always_fail:
            raise aiohttp.ClientConnectionError("Hindsight unreachable")
        self.reflect_calls.append(kwargs)
        facts = [
            SimpleNamespace(
                id=f"mem-{doc_id}",
                text=doc["content"][:180],
                type="experience",
                context=doc.get("context"),
            )
            for doc_id, doc in self.stored_docs.items()
        ]
        return SimpleNamespace(
            text=(
                "Historical SSH brute-force investigations confirmed credential "
                "stuffing against exposed port 22. Verified remediation: block "
                "source IP via firewall, disable password auth, enforce SSH keys."
            ),
            based_on=facts,
        )

    async def aclose(self):
        self.closed = True


def test_memory_health_disabled_and_never_exposes_api_key(client: TestClient) -> None:
    response = client.get("/api/memory/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "disabled"
    assert body["enabled"] is False
    assert body["reachable"] is False
    assert body["bank_id"] == "cyberrecall-soc"
    assert "api_key" not in str(body).lower()


def test_memory_health_connected_and_secret_redacted(client: TestClient) -> None:
    mock_sdk = _StatefulMockHindsightClient()
    secret_value = "secret-token-must-never-appear-in-response"
    service = HindsightMemoryService(
        _enabled_settings(secret_key=secret_value),
        client_factory=lambda _s: mock_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: service

    response = client.get("/api/memory/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "connected"
    assert data["reachable"] is True
    assert data["bank_id"] == "cyberrecall-soc"
    assert data["api_version"] == "1.3.2"
    assert secret_value not in response.text
    assert mock_sdk.closed is True


def test_memory_health_unreachable_reports_error(client: TestClient) -> None:
    mock_sdk = _StatefulMockHindsightClient(always_fail=True)
    service = HindsightMemoryService(
        _enabled_settings(),
        client_factory=lambda _s: mock_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: service

    response = client.get("/api/memory/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "error"
    assert data["reachable"] is False
    assert data["bank_id"] == "cyberrecall-soc"


def test_retain_rejects_unvalidated_investigation_and_hypotheses_only(
    client: TestClient,
) -> None:
    mock_sdk = _StatefulMockHindsightClient()
    service = HindsightMemoryService(
        _enabled_settings(),
        client_factory=lambda _s: mock_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: service

    inc = client.post(
        "/api/incidents",
        json={
            "title": "Suspicious Auth Activity",
            "description": "Unconfirmed alert from SIEM",
            "severity": "medium",
            "status": "investigating",
            "source": "SIEM",
        },
    ).json()

    # Unvalidated investigation must be rejected
    res = client.post(
        "/api/memory/retain",
        json={
            "incident_id": inc["id"],
            "attack_category": "ssh_brute_force",
            "observed_indicators": ["src_ip:198.51.100.12"],
            "investigation_steps": ["Reviewed auth.log"],
            "root_cause": "Suspected botnet scan",
            "confirmed_findings": ["High volume failed attempts"],
            "ai_hypotheses": ["Possibly nation-state lateral movement"],
            "remediation_performed": "Pending verification",
            "remediation_outcome": "inconclusive",
            "analyst_validated": False,
        },
    )
    assert res.status_code == 422
    assert res.json()["error"]["code"] == "MEMORY_VALIDATION_ERROR"
    assert len(mock_sdk.retain_calls) == 0

    # Validated=True but missing confirmed_findings must also be rejected
    res_empty_findings = client.post(
        "/api/memory/retain",
        json={
            "incident_id": inc["id"],
            "attack_category": "ssh_brute_force",
            "observed_indicators": ["src_ip:198.51.100.12"],
            "investigation_steps": ["Reviewed auth.log"],
            "root_cause": "Automated scanner",
            "confirmed_findings": [],
            "ai_hypotheses": ["Unconfirmed hypothesis only"],
            "remediation_performed": "Monitored host",
            "remediation_outcome": "inconclusive",
            "analyst_validated": True,
        },
    )
    assert res_empty_findings.status_code == 422
    assert len(mock_sdk.retain_calls) == 0


def test_acceptance_scenarios_a_and_b_and_deduplication(
    client: TestClient,
    db_session: Session,
) -> None:
    mock_sdk = _StatefulMockHindsightClient()
    service = HindsightMemoryService(
        _enabled_settings(),
        client_factory=lambda _s: mock_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: service

    # Scenario A: Store an analyst-confirmed SSH brute-force investigation
    inc_a = client.post(
        "/api/incidents",
        json={
            "title": "SSH Brute Force on Bastion Host",
            "description": "412 failed SSH root login attempts from 203.0.113.45.",
            "severity": "high",
            "status": "resolved",
            "source": "SIEM",
            "detected_at": "2026-12-17T08:00:00Z",
        },
    ).json()

    retain_payload = {
        "incident_id": inc_a["id"],
        "attack_category": "ssh_brute_force",
        "observed_indicators": ["203.0.113.45", "port:22", "user:root", "sshd"],
        "investigation_steps": [
            "Inspected /var/log/auth.log for failed publickey and password events",
            "Confirmed zero successful logins for root from 203.0.113.45",
        ],
        "root_cause": "Exposed SSH port 22 with password authentication enabled",
        "confirmed_findings": [
            "412 failed password login attempts from 203.0.113.45 over 12 minutes",
            "No valid session established",
        ],
        "ai_hypotheses": [
            "Potential follow-on credential stuffing against internal database"
        ],
        "remediation_performed": "Blocked 203.0.113.45 at perimeter firewall and disabled SSH password authentication.",
        "remediation_outcome": "successful",
        "event_timestamp": "2026-12-17T08:00:00Z",
        "analyst_validated": True,
        "analyst_notes": "Confirmed containment with infrastructure team.",
    }

    retain_res = client.post("/api/memory/retain", json=retain_payload)
    assert retain_res.status_code == 200
    retain_data = retain_res.json()
    assert retain_data["retained"] is True
    assert retain_data["duplicate_prevented"] is False
    assert retain_data["bank_id"] == "cyberrecall-soc"
    assert retain_data["document_id"].startswith(f"cyberrecall-incident-{inc_a['id']}")

    # Verify AI hypotheses were excluded from confirmed Hindsight content
    retained_doc = mock_sdk.retain_calls[0]
    assert retained_doc["bank_id"] == "cyberrecall-soc"
    assert "412 failed password login attempts" in retained_doc["content"]
    assert "Blocked 203.0.113.45" in retained_doc["content"]
    assert "Potential follow-on credential stuffing" not in retained_doc["content"]
    assert retained_doc["metadata"]["validation_status"] == "analyst_confirmed"

    # Verify SQLite Investigation linkage preserved & hypotheses stored separately
    inv_row = db_session.get(Investigation, retain_data["investigation_id"])
    assert inv_row is not None
    assert inv_row.hindsight_document_id == retain_data["document_id"]
    assert inv_row.hindsight_bank_id == "cyberrecall-soc"
    assert inv_row.analyst_validated is True
    assert "Potential follow-on credential stuffing" in (inv_row.ai_hypotheses or "")

    # Duplicate prevention test (same incident/investigation, overwrite=False)
    dup_res = client.post("/api/memory/retain", json=retain_payload)
    assert dup_res.status_code == 200
    dup_data = dup_res.json()
    assert dup_data["retained"] is False
    assert dup_data["duplicate_prevented"] is True
    assert len(mock_sdk.retain_calls) == 1

    # Explicit overwrite uses same stable document_id + update_mode="replace"
    overwrite_res = client.post(
        "/api/memory/retain",
        json={**retain_payload, "overwrite": True},
    )
    assert overwrite_res.status_code == 200
    assert overwrite_res.json()["retained"] is True
    assert len(mock_sdk.retain_calls) == 2
    assert mock_sdk.retain_calls[1]["document_id"] == retain_data["document_id"]
    assert mock_sdk.retain_calls[1]["update_mode"] == "replace"

    # Scenario B: Submit a second similar SSH incident and recall historical investigation
    inc_b = client.post(
        "/api/incidents",
        json={
            "title": "Repeated SSH Login Failures on Edge Bastion",
            "description": "Burst of failed SSH root authentications targeting port 22.",
            "severity": "high",
            "status": "open",
            "source": "EDR",
        },
    ).json()

    recall_res = client.post(
        f"/api/memory/incidents/{inc_b['id']}/recall",
        json={
            "attack_category": "ssh_brute_force",
            "observed_indicators": ["port:22", "user:root"],
            "investigation_context": "Check prior SSH brute force remediations",
        },
    )
    assert recall_res.status_code == 200
    recall_data = recall_res.json()
    assert recall_data["bank_id"] == "cyberrecall-soc"
    assert recall_data["total_results"] == 1
    assert "Blocked 203.0.113.45" in recall_data["results"][0]["text"]
    assert mock_sdk.recall_calls[0]["tags"] == ["validated-investigation"]
    assert mock_sdk.recall_calls[0]["tags_match"] == "all_strict"

    # Reflect across historical incidents
    reflect_res = client.post(
        "/api/memory/reflect",
        json={
            "query": "What remediation worked for SSH brute-force incidents?",
            "incident_id": inc_b["id"],
        },
    )
    assert reflect_res.status_code == 200
    reflect_data = reflect_res.json()
    assert reflect_data["bank_id"] == "cyberrecall-soc"
    assert "disable password auth" in reflect_data["summary"].lower()
    assert len(reflect_data["based_on"]) == 1


def test_recall_retries_transient_timeout_and_never_fabricates_on_failure(
    client: TestClient,
) -> None:
    # Transient single timeout should recover via retry
    flaky_sdk = _StatefulMockHindsightClient(fail_once_on_recall=True)
    flaky_sdk.stored_docs["doc-1"] = {
        "content": "Validated SSH incident remediation",
        "tags": ["validated-investigation"],
        "metadata": {"attack_category": "ssh_brute_force"},
    }
    service = HindsightMemoryService(
        _enabled_settings(),
        client_factory=lambda _s: flaky_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: service

    ok_res = client.post(
        "/api/memory/recall",
        json={"query": "ssh brute force port 22"},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["total_results"] == 1
    assert flaky_sdk.recall_attempts == 2

    # Persistent failure must return 503 and zero fake results
    down_sdk = _StatefulMockHindsightClient(always_fail=True)
    down_service = HindsightMemoryService(
        _enabled_settings(),
        client_factory=lambda _s: down_sdk,
    )
    client.app.dependency_overrides[get_memory_service] = lambda: down_service

    err_res = client.post(
        "/api/memory/recall",
        json={"query": "ssh brute force port 22"},
    )
    assert err_res.status_code == 503
    assert err_res.json()["error"]["code"] == "HINDSIGHT_UNAVAILABLE"


def test_scenario_c_persistence_across_backend_restart(tmp_path) -> None:
    """Simulate backend restart using a persistent SQLite file + shared Hindsight store."""
    db_file = tmp_path / "cyberrecall_restart.db"
    db_url = f"sqlite:///{db_file}"
    persistent_hindsight = _StatefulMockHindsightClient()

    def build_test_app_client():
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

        test_app = create_application()

        def _db_override():
            sess = LocalSession()
            try:
                yield sess
            finally:
                sess.close()

        test_app.dependency_overrides[get_db] = _db_override
        test_app.dependency_overrides[get_memory_service] = lambda: (
            HindsightMemoryService(
                _enabled_settings(),
                client_factory=lambda _s: persistent_hindsight,
            )
        )
        return test_app, engine

    # Boot 1: Create incident and retain validated investigation
    app1, engine1 = build_test_app_client()
    with TestClient(app1) as client1:
        inc = client1.post(
            "/api/incidents",
            json={
                "title": "SSH Brute Force Before Restart",
                "description": "Repeated failed logins on sshd.",
                "severity": "high",
                "status": "resolved",
                "source": "SIEM",
            },
        ).json()
        retain = client1.post(
            "/api/memory/retain",
            json={
                "incident_id": inc["id"],
                "attack_category": "ssh_brute_force",
                "observed_indicators": ["203.0.113.45", "port:22"],
                "investigation_steps": ["Checked auth.log"],
                "root_cause": "Password auth enabled on public SSH",
                "confirmed_findings": ["Brute force blocked"],
                "remediation_performed": "Disabled password auth",
                "remediation_outcome": "successful",
                "analyst_validated": True,
            },
        )
        assert retain.status_code == 200
        doc_id = retain.json()["document_id"]
    engine1.dispose()

    # Boot 2: Fresh app & DB engine reading same SQLite file & Hindsight bank
    app2, engine2 = build_test_app_client()
    with TestClient(app2) as client2:
        detail = client2.get(f"/api/incidents/{inc['id']}")
        assert detail.status_code == 200
        investigations = detail.json()["investigations"]
        assert len(investigations) == 1
        assert investigations[0]["hindsight_document_id"] == doc_id
        assert investigations[0]["hindsight_bank_id"] == "cyberrecall-soc"

        recall = client2.post(
            "/api/memory/recall",
            json={
                "attack_category": "ssh_brute_force",
                "observed_indicators": ["port:22"],
            },
        )
        assert recall.status_code == 200
        assert recall.json()["total_results"] == 1
        assert recall.json()["results"][0]["document_id"] == doc_id
    engine2.dispose()
