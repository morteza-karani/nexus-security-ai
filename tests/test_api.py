from fastapi.testclient import TestClient

from nexus.api import app

client = TestClient(app)


def test_health_reports_model_not_configured(monkeypatch):
    monkeypatch.delenv("NEXUS_API_BASE_URL", raising=False)
    monkeypatch.delenv("NEXUS_API_KEY", raising=False)
    monkeypatch.delenv("NEXUS_MODEL", raising=False)

    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["model_configured"] is False


def test_chat_requires_provider_configuration(monkeypatch):
    monkeypatch.delenv("NEXUS_API_BASE_URL", raising=False)
    monkeypatch.delenv("NEXUS_API_KEY", raising=False)
    monkeypatch.delenv("NEXUS_MODEL", raising=False)

    response = client.post(
        "/api/chat",
        json={"messages": [{"role": "user", "content": "سلام"}]},
    )

    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "model_not_configured"


def test_chat_rejects_empty_message():
    response = client.post(
        "/api/chat",
        json={"messages": [{"role": "user", "content": ""}]},
    )

    assert response.status_code == 422
