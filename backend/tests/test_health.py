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


def test_cors_headers_allow_configured_frontend_origin(client: TestClient) -> None:
    response = client.options(
        "/api/incidents",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"
