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

