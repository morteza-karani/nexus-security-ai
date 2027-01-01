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

    monkeypatch.setenv("NEXUS_CHAT_API_TOKEN", "test-chat-token")
    response = client.post(
        "/api/chat",
        headers={"Authorization": "Bearer test-chat-token"},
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



def test_kali_agent_tool_inventory_is_authenticated_and_bounded(monkeypatch):
    from nexus import api, hackerone_api

    async def eligible_host_stub(handle, host):
        return {"eligible": True, "asset_identifier": host}

    monkeypatch.setattr(hackerone_api, "assert_eligible_host", eligible_host_stub)

    async def public_dns_stub(host):
        return ["203.0.113.10"]

    monkeypatch.setattr(api, "_public_dns_check", public_dns_stub)
    monkeypatch.setenv("NEXUS_AGENT_TOKEN", "test-agent-token")
    api._agent_jobs.clear()
    api._agent_pending.clear()
    headers = {"Authorization": "Bearer test-agent-token"}

    created = client.post(
        "/api/agent/jobs",
        headers=headers,
        json={
            "program_handle": "test-program",
            "target": "app.heavendesigns.in",
            "tool": "tool_inventory",
            "authorization_confirmed": True,
        },
    )
    assert created.status_code == 200
    job_id = created.json()["job"]["job_id"]

    polled = client.get("/api/agent/poll", headers=headers)
    assert polled.status_code == 200
    assert polled.json()["job"]["tool"] == "tool_inventory"

    submitted = client.post(
        "/api/agent/result",
        headers=headers,
        json={
            "job_id": job_id,
            "status": "completed",
            "result": {
                "inventory": [
                    {"name": "nmap", "category": "network", "installed": True, "path": "/private/path"},
                    {"name": "sqlmap", "category": "web", "installed": False},
                ],
            },
        },
    )
    assert submitted.status_code == 200

    saved = client.get(f"/api/agent/jobs/{job_id}", headers=headers).json()["job"]
    assert saved["result"]["detected_count"] == 1
    assert saved["result"]["inventory"][0] == {
        "name": "nmap", "category": "network", "installed": True, "adapter": "inventory_only"
    }
    assert "path" not in saved["result"]["inventory"][0]
    assert client.get("/api/agent/poll").status_code == 401



def test_kali_passive_recon_job_is_authenticated_and_sanitized(monkeypatch):
    from nexus import api, hackerone_api

    async def eligible_host_stub(handle, host):
        return {"eligible": True, "asset_identifier": host}

    monkeypatch.setattr(hackerone_api, "assert_eligible_host", eligible_host_stub)

    async def public_dns_stub(host):
        return ["203.0.113.10"]

    monkeypatch.setattr(api, "_public_dns_check", public_dns_stub)
    monkeypatch.setenv("NEXUS_AGENT_TOKEN", "test-agent-token")
    api._agent_jobs.clear()
    api._agent_pending.clear()
    headers = {"Authorization": "Bearer test-agent-token"}

    created = client.post(
        "/api/agent/jobs",
        headers=headers,
        json={
            "program_handle": "test-program",
            "target": "app.heavendesigns.in",
            "tool": "passive_recon",
            "authorization_confirmed": True,
        },
    )
    assert created.status_code == 200
    job_id = created.json()["job"]["job_id"]
    client.get("/api/agent/poll", headers=headers)

    submitted = client.post(
        "/api/agent/result",
        headers=headers,
        json={
            "job_id": job_id,
            "status": "completed",
            "result": {
                "records": [
                    {"record_type": "A", "output": "203.0.113.10", "returncode": 0, "secret": "drop"},
                    {"record_type": "TXT", "output": "v=spf1 ...", "returncode": 0},
                ],
                "ignored": "drop",
            },
        },
    )
    assert submitted.status_code == 200
    saved = client.get(f"/api/agent/jobs/{job_id}", headers=headers).json()["job"]
    assert saved["result"]["records"][0] == {
        "record_type": "A", "output": "203.0.113.10", "returncode": 0
    }
    assert "ignored" not in saved["result"]
    assert client.get("/api/agent/poll").status_code == 401



def test_kali_ui_dispatch_is_scope_limited_and_returns_status(monkeypatch):
    from nexus import api, agent_ui
    from nexus.agent_ui import _dispatch_last_run

    async def eligible_host_stub(handle, host):
        return {"eligible": True, "asset_identifier": host}

    monkeypatch.setattr(agent_ui, "assert_eligible_host", eligible_host_stub)

    async def public_dns_stub(host):
        return ["203.0.113.10"]

    monkeypatch.setattr(api, "_public_dns_check", public_dns_stub)
    monkeypatch.setattr(agent_ui, "_public_dns_check", public_dns_stub)
    monkeypatch.setenv("NEXUS_UI_PASSWORD", "test-ui-password")
    monkeypatch.setenv("NEXUS_UI_SESSION_SECRET", "x" * 48)
    monkeypatch.setenv("NEXUS_COOKIE_SECURE", "false")
    client.cookies.clear()
    login = client.post("/api/session/login", headers={"Origin": "https://testserver", "Host": "testserver"}, json={"password": "test-ui-password"})
    assert login.status_code == 200
    api._agent_jobs.clear()
    api._agent_pending.clear()
    _dispatch_last_run.clear()
    monkeypatch.setenv("NEXUS_AGENT_TOKEN", "test-agent-token")

    cross_origin = client.post(
        "/api/agent/dispatch",
        headers={"Origin": "https://attacker.example", "Host": "testserver"},
        json={
            "program_handle": "test-program",
            "target": "app.heavendesigns.in",
            "tool": "passive_recon",
            "authorization_confirmed": True,
        },
    )
    assert cross_origin.status_code == 403

    denied = client.post(
        "/api/agent/dispatch",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={
            "program_handle": "test-program",
            "target": "app.heavendesigns.in",
            "tool": "passive_recon",
            "authorization_confirmed": False,
        },
    )
    assert denied.status_code == 403

    created = client.post(
        "/api/agent/dispatch",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={
            "program_handle": "test-program",
            "target": "https://outside.example/",
            "tool": "passive_recon",
            "authorization_confirmed": True,
        },
    )
    assert created.status_code == 200
    job_id = created.json()["job"]["job_id"]

    queued = client.get(f"/api/agent/status/{job_id}")
    assert queued.status_code == 200
    assert queued.json()["job"]["status"] == "queued"

    headers = {"Authorization": "Bearer test-agent-token"}
    polled = client.get("/api/agent/poll", headers=headers)
    assert polled.status_code == 200
    assert polled.json()["job"]["tool"] == "passive_recon"
    assert polled.json()["job"]["scope_host"] == "outside.example"
    assert polled.json()["job"]["authorization_confirmed"] is True

    submitted = client.post(
        "/api/agent/result",
        headers=headers,
        json={
            "job_id": job_id,
            "status": "completed",
            "result": {"records": [{"record_type": "A", "output": "203.0.113.10", "returncode": 0}]},
        },
    )
    assert submitted.status_code == 200
    completed = client.get(f"/api/agent/status/{job_id}")
    assert completed.json()["job"]["status"] == "completed"
    client.post("/api/session/logout", headers={"Origin": "https://testserver", "Host": "testserver"})
    client.cookies.clear()


def test_chat_provider_is_pinned_to_openrouter_free_router(monkeypatch):
    from nexus.api import _chat_providers

    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-openrouter-key")
    monkeypatch.setenv("NEXUS_MODEL", "some/paid-model")
    monkeypatch.setenv("NEXUS_FALLBACK_API_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai")
    monkeypatch.setenv("NEXUS_FALLBACK_API_KEY", "must-not-be-used")
    monkeypatch.setenv("NEXUS_FALLBACK_MODEL", "gemini-pro")

    providers = _chat_providers()

    assert len(providers) == 1
    assert providers[0]["name"] == "OpenRouter Free Router"
    assert providers[0]["model"] == "openrouter/free"
    assert providers[0]["api_key"] == "test-openrouter-key"


def test_chat_provider_rejects_non_openrouter_base_url(monkeypatch):
    from nexus.api import _chat_providers

    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://example.com/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-key")

    assert _chat_providers() == []



def test_chat_continues_when_provider_hits_output_limit(monkeypatch):
    from nexus import api
    monkeypatch.setenv("NEXUS_CHAT_API_TOKEN", "test-chat-token")

    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-openrouter-key")
    replies = [
        {"choices": [{"message": {"content": "بخش اول"}, "finish_reason": "length"}], "model": "free/test"},
        {"choices": [{"message": {"content": "بخش دوم"}, "finish_reason": "stop"}], "model": "free/test"},
    ]
    sent_payloads = []

    class FakeResponse:
        def __init__(self, data):
            self.data = data

        def raise_for_status(self):
            return None

        def json(self):
            return self.data

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers, json):
            sent_payloads.append(json)
            return FakeResponse(replies.pop(0))

    monkeypatch.setattr(api.httpx, "AsyncClient", FakeAsyncClient)

    response = client.post(
        "/api/chat",
        headers={"Authorization": "Bearer test-chat-token"},
        json={"messages": [{"role": "user", "content": "یک گزارش کامل بده"}]},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["reply"] == "بخش اول\n\nبخش دوم"
    assert body["completion_status"] == "complete"
    assert body["finish_reason"] == "stop"
    assert body["continuation_count"] == 1
    assert sent_payloads[0]["max_tokens"] == 3000
    assert sent_payloads[1]["messages"][-2] == {"role": "assistant", "content": "بخش اول"}
    assert "ادامه پاسخ قبلی" in sent_payloads[1]["messages"][-1]["content"]


def test_chat_reports_truncated_when_continuation_budget_is_exhausted(monkeypatch):
    from nexus import api
    monkeypatch.setenv("NEXUS_CHAT_API_TOKEN", "test-chat-token")

    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-openrouter-key")

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "قسمت"}, "finish_reason": "length"}], "model": "free/test"}

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            self.calls = 0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, headers, json):
            self.calls += 1
            return FakeResponse()

    monkeypatch.setattr(api.httpx, "AsyncClient", FakeAsyncClient)

    response = client.post(
        "/api/chat",
        headers={"Authorization": "Bearer test-chat-token"},
        json={"messages": [{"role": "user", "content": "یک گزارش کامل بده"}]},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["completion_status"] == "truncated"
    assert body["finish_reason"] == "length"
    assert body["continuation_count"] == 2


def test_chat_provider_supports_abliteration_and_openrouter_fallback(monkeypatch):
    from nexus.api import _chat_providers

    monkeypatch.setenv("NEXUS_MODEL_PROVIDER", "abliteration")
    monkeypatch.setenv("NEXUS_ABLITERATION_API_KEY", "test-ablit-key")
    monkeypatch.delenv("NEXUS_ABLITERATION_MODEL", raising=False)
    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-openrouter-key")

    providers = _chat_providers()

    assert [item["name"] for item in providers] == ["Abliteration", "OpenRouter Free Router"]
    assert providers[0]["base_url"] == "https://api.abliteration.ai/v1"
    assert providers[0]["model"] == "abliterated-model"
    assert providers[0]["api_key"] == "test-ablit-key"
    assert providers[1]["model"] == "openrouter/free"


def test_chat_provider_uses_openrouter_when_abliteration_key_missing(monkeypatch):
    from nexus.api import _chat_providers

    monkeypatch.setenv("NEXUS_MODEL_PROVIDER", "abliteration")
    monkeypatch.delenv("NEXUS_ABLITERATION_API_KEY", raising=False)
    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "test-openrouter-key")

    providers = _chat_providers()

    assert len(providers) == 1
    assert providers[0]["name"] == "OpenRouter Free Router"



def test_chat_rejects_missing_authentication(monkeypatch):
    monkeypatch.setenv("NEXUS_CHAT_API_TOKEN", "test-chat-token")
    response = client.post(
        "/api/chat",
        json={"messages": [{"role": "user", "content": "سلام"}]},
    )
    assert response.status_code == 401


def test_live_assessment_requires_server_verified_program_scope(monkeypatch):
    monkeypatch.setenv("NEXUS_UI_PASSWORD", "test-ui-password")
    monkeypatch.setenv("NEXUS_UI_SESSION_SECRET", "x" * 48)
    monkeypatch.setenv("NEXUS_COOKIE_SECURE", "false")
    client.cookies.clear()
    login = client.post(
        "/api/session/login",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"password": "test-ui-password"},
    )
    assert login.status_code == 200
    response = client.post(
        "/api/assessment",
        headers={"Origin": "https://testserver", "Host": "testserver"},
        json={"target": "example.com", "authorization_confirmed": True},
    )
    assert response.status_code == 403
    client.post("/api/session/logout", headers={"Origin": "https://testserver", "Host": "testserver"})
    client.cookies.clear()


def test_kali_ui_dispatch_requires_agent_token(monkeypatch):
    from nexus import agent_ui
    from nexus.agent_ui import _dispatch_last_run

    _dispatch_last_run.clear()
    response = client.post(
        "/api/agent/dispatch",
        headers={
            "Origin": "https://nexus-security-ai-cqwz.onrender.com",
            "Host": "nexus-security-ai-cqwz.onrender.com",
        },
        json={
            "program_handle": "test-program",
            "target": "app.heavendesigns.in",
            "tool": "passive_recon",
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 401
