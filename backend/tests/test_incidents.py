"""Automated tests for incident CRUD endpoints and model relationships."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.models.investigation import Investigation


def test_list_incidents_empty(client: TestClient) -> None:
    response = client.get("/api/incidents")
    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0}


def test_create_and_get_incident_lifecycle(client: TestClient) -> None:
    payload = {
        "title": "Suspicious IAM Privilege Escalation",
        "description": "Detected AssumeRole spike from unrecognized external IP.",
        "severity": "critical",
        "status": "open",
        "source": "AWS CloudTrail",
        "detected_at": "2026-12-17T08:15:00Z",
    }

    create_res = client.post("/api/incidents", json=payload)
    assert create_res.status_code == 201
    created = create_res.json()
    assert created["id"]
    assert created["title"] == payload["title"]
    assert created["severity"] == "critical"
    assert created["status"] == "open"
    assert created["source"] == "AWS CloudTrail"
    assert "created_at" in created

    incident_id = created["id"]

    list_res = client.get("/api/incidents")
    assert list_res.status_code == 200
    list_data = list_res.json()
    assert list_data["total"] == 1
    assert list_data["items"][0]["id"] == incident_id

    detail_res = client.get(f"/api/incidents/{incident_id}")
    assert detail_res.status_code == 200
    detail_data = detail_res.json()
    assert detail_data["id"] == incident_id
    assert detail_data["investigations"] == []


def test_filter_incidents_by_severity_status_and_search(client: TestClient) -> None:
    client.post(
        "/api/incidents",
        json={
            "title": "Ransomware Beacon Detected",
            "description": "Outbound C2 beacon observed on workstation-14.",
            "severity": "critical",
            "status": "investigating",
            "source": "EDR",
        },
    )
    client.post(
        "/api/incidents",
        json={
            "title": "Expired TLS Certificate",
            "description": "Internal staging endpoint certificate expired.",
            "severity": "low",
            "status": "open",
            "source": "Scanner",
        },
    )

    crit_res = client.get("/api/incidents?severity=critical")
    assert crit_res.status_code == 200
    assert crit_res.json()["total"] == 1
    assert crit_res.json()["items"][0]["title"] == "Ransomware Beacon Detected"

    search_res = client.get("/api/incidents?search=certificate")
    assert search_res.status_code == 200
    assert search_res.json()["total"] == 1
    assert search_res.json()["items"][0]["severity"] == "low"


def test_delete_incident_and_cascade_investigations(
    client: TestClient,
    db_session: Session,
) -> None:
    create_res = client.post(
        "/api/incidents",
        json={
            "title": "Brute Force SSH Attempt",
            "description": "Repeated failed SSH logins on bastion host.",
            "severity": "high",
            "status": "open",
            "source": "SIEM",
        },
    )
    incident_id = create_res.json()["id"]

    investigation = Investigation(
        incident_id=incident_id,
        status="pending",
        summary="Initial triage awaiting Hindsight memory correlation.",
    )
    db_session.add(investigation)
    db_session.commit()

    detail_res = client.get(f"/api/incidents/{incident_id}")
    assert detail_res.status_code == 200
    assert len(detail_res.json()["investigations"]) == 1

    delete_res = client.delete(f"/api/incidents/{incident_id}")
    assert delete_res.status_code == 200
    assert delete_res.json() == {"deleted": True, "id": incident_id}

    after_get = client.get(f"/api/incidents/{incident_id}")
    assert after_get.status_code == 404
    assert after_get.json()["error"]["code"] == "NOT_FOUND"
    assert db_session.get(Incident, incident_id) is None
    assert db_session.get(Investigation, investigation.id) is None


def test_create_incident_validation_rejects_blank_fields(client: TestClient) -> None:
    response = client.post(
        "/api/incidents",
        json={
            "title": "   ",
            "description": "Valid description",
            "severity": "invalid_level",
            "source": "SIEM",
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_get_nonexistent_incident_returns_404(client: TestClient) -> None:
    response = client.get("/api/incidents/nonexistent-id")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "NOT_FOUND"
