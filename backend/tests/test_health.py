"""Automated tests for health check and CORS configuration."""

from fastapi.testclient import TestClient


def test_health_check_returns_healthy_status(client: TestClient) -> None:
    response = client.get("/api/health")
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"
    assert data["service"] == "CyberRecall AI"
    assert data["hindsight_memory"]["enabled"] is False
    assert data["hindsight_memory"]["status"] == "disabled"
    assert data["hindsight_memory"]["bank_id"] == "cyberrecall-soc"
    assert "timestamp" in data


def test_root_health_check_matches_api_health(client: TestClient) -> None:
    root_resp = client.get("/health")
    api_resp = client.get("/api/health")
    assert root_resp.status_code == 200
    assert api_resp.status_code == 200

    root_data = root_resp.json()
    api_data = api_resp.json()
    assert root_data["status"] == api_data["status"] == "healthy"
    assert root_data["database"] == api_data["database"] == "connected"
    assert root_data["service"] == "CyberRecall AI"


def test_cors_headers_allow_configured_frontend_origin(client: TestClient) -> None:
    for origin in (
        "http://localhost:3000",
        "https://ais-dev-gd7sq7atv2pr7nhluzmusc-389722754987.asia-southeast1.run.app",
        "https://ais-pre-gd7sq7atv2pr7nhluzmusc-389722754987.asia-southeast1.run.app",
        "https://ais-dev-preview123abc.run.app",
        "https://ais-pre-preview123abc.run.app",
        "https://ais-dev-gd7sq7atv2pr7nhluzmusc-389722754987.run.app",
    ):
        response = client.options(
            "/api/incidents",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == origin
        assert response.headers.get("access-control-allow-credentials") == "true"


def test_cors_rejects_unrelated_origin(client: TestClient) -> None:
    for origin in (
        "https://evil.example.com",
        "http://ais-dev-preview123abc.run.app",
        "https://ais-dev-preview123abc.run.app.evil.com",
        "https://ais-dev-preview123abc.foo.bar.run.app",
        "https://other-service.run.app",
    ):
        preflight = client.options(
            "/api/incidents",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.status_code == 400
        assert preflight.headers.get("access-control-allow-origin") is None

        simple_get = client.get("/api/health", headers={"Origin": origin})
        assert simple_get.status_code == 200
        assert simple_get.headers.get("access-control-allow-origin") is None


def test_cors_options_preflight_for_start_investigation(client: TestClient) -> None:
    incident_res = client.post(
        "/api/incidents",
        json={
            "title": "CORS Preflight Incident",
            "description": "Verify preflight for starting an AI investigation.",
            "severity": "high",
            "source": "SIEM",
        },
    )
    assert incident_res.status_code == 201
    incident_id = incident_res.json()["id"]

    allowed_origin = "https://ais-dev-aistudio999.run.app"
    preflight = client.options(
        f"/api/investigations/incidents/{incident_id}/start",
        headers={
            "Origin": allowed_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == allowed_origin
    assert preflight.headers.get("access-control-allow-credentials") == "true"
    assert "POST" in (preflight.headers.get("access-control-allow-methods") or "")
    assert "content-type" in (
        preflight.headers.get("access-control-allow-headers") or ""
    ).lower()

    rejected = client.options(
        f"/api/investigations/incidents/{incident_id}/start",
        headers={
            "Origin": "https://unrelated.example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert rejected.status_code == 400
    assert rejected.headers.get("access-control-allow-origin") is None

