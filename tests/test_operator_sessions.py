from fastapi.testclient import TestClient

from nexus.api import app

client = TestClient(app)


def configure(monkeypatch):
    monkeypatch.setenv("NEXUS_UI_PASSWORD", "test-operator-password")
    monkeypatch.setenv("NEXUS_UI_SESSION_SECRET", "s" * 48)
    monkeypatch.setenv("NEXUS_COOKIE_SECURE", "false")
    client.cookies.clear()


def test_login_sets_http_only_same_site_cookie_and_status(monkeypatch):
    configure(monkeypatch)
    response = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "test-operator-password"},
    )
    assert response.status_code == 200
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert client.get("/api/session/status").json()["authenticated"] is True
    client.cookies.clear()


def test_login_rejects_wrong_password_and_cross_origin(monkeypatch):
    configure(monkeypatch)
    wrong = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "wrong"},
    )
    assert wrong.status_code == 401
    cross_origin = client.post(
        "/api/session/login",
        headers={"Origin": "https://attacker.example", "Host": "testserver"},
        json={"password": "test-operator-password"},
    )
    assert cross_origin.status_code == 403
    client.cookies.clear()


def test_browser_chat_accepts_valid_session_but_rejects_cross_origin(monkeypatch):
    from nexus import api
    configure(monkeypatch)
    monkeypatch.setattr(api, "_chat_providers", lambda: [])
    login = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "test-operator-password"},
    )
    assert login.status_code == 200
    payload = {"messages": [{"role": "user", "content": "سلام"}]}
    allowed = client.post(
        "/api/chat", headers={"Origin": "https://testserver", "Host": "testserver"}, json=payload
    )
    # Authentication succeeds; the test environment has no model provider.
    assert allowed.status_code == 503
    denied = client.post(
        "/api/chat", headers={"Origin": "https://attacker.example", "Host": "testserver"}, json=payload
    )
    assert denied.status_code == 403
    client.cookies.clear()


def test_expired_or_tampered_session_is_rejected(monkeypatch):
    configure(monkeypatch)
    login = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "test-operator-password"},
    )
    assert login.status_code == 200
    raw = client.cookies.get("nexus_session")
    issued, signature = raw.split(".", 1)
    client.cookies.set("nexus_session", issued + "." + ("0" * 64))
    assert client.get("/api/session/status").json()["authenticated"] is False
    client.cookies.clear()


def test_session_configuration_fails_closed(monkeypatch):
    client.cookies.clear()
    monkeypatch.delenv("NEXUS_UI_PASSWORD", raising=False)
    monkeypatch.delenv("NEXUS_UI_SESSION_SECRET", raising=False)
    response = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "anything"},
    )
    assert response.status_code == 503


def test_operator_login_rate_limits_repeated_failures(monkeypatch):
    from nexus import api
    configure(monkeypatch)
    api._login_attempts.clear()
    headers = {"Origin": "https://testserver", "Host": "testserver"}
    for _ in range(5):
        response = client.post(
            "/api/session/login", headers=headers, json={"password": "wrong-password"}
        )
        assert response.status_code == 401
    limited = client.post(
        "/api/session/login", headers=headers, json={"password": "test-operator-password"}
    )
    assert limited.status_code == 429
    api._login_attempts.clear()
    client.cookies.clear()
