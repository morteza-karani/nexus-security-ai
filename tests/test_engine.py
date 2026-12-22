from nexus.engine import assessment_plan, authorize_exact_host, build_owasp_coverage, score_findings


def test_scope_is_exact_host_only():
    allowed = {"example.com"}
    assert authorize_exact_host("example.com", allowed)
    assert not authorize_exact_host("sub.example.com", allowed)
    assert not authorize_exact_host("example.net", allowed)


def test_scope_normalizes_case_and_idna():
    assert authorize_exact_host("EXAMPLE.COM.", {"example.com"})


def test_plan_is_fixed_and_bounded():
    plan = assessment_plan()
    assert len(plan) == 6
    assert all(item.method in {"GET", "OPTIONS"} for item in plan)
    assert all(item.path.startswith("/") for item in plan)


def test_risk_summary_does_not_call_findings_confirmed_without_evidence():
    summary = score_findings([{"severity": "medium", "confidence": "needs_review"}])
    assert summary["confirmed_count"] == 0
    assert summary["needs_manual_validation_count"] == 1
    assert summary["risk_indicator"] == "low"



def test_owasp_matrix_never_marks_unchecked_categories_as_passed():
    coverage = build_owasp_coverage([], [])
    assert coverage["summary"]["categories_total"] == 20
    assert coverage["summary"]["not_assessed"] == 20
    assert coverage["summary"]["partially_assessed"] == 0
    assert all(
        row["status"] == "not_assessed"
        for row in coverage["web_application"] + coverage["api"]
    )


def test_owasp_matrix_only_marks_domains_supported_by_observations():
    observations = [
        {"path": "/", "method": "GET", "status_code": 200},
        {"path": "/login", "method": "GET", "status_code": 200},
        {"path": "/", "method": "OPTIONS", "status_code": 204},
    ]
    coverage = build_owasp_coverage(observations, [])
    web = {row["id"]: row for row in coverage["web_application"]}
    api = {row["id"]: row for row in coverage["api"]}
    assert web["A02:2025"]["status"] == "partially_assessed"
    assert web["A04:2025"]["status"] == "partially_assessed"
    assert web["A07:2025"]["status"] == "partially_assessed"
    assert web["A05:2025"]["status"] == "not_assessed"
    assert api["API8:2023"]["status"] == "partially_assessed"
    assert api["API2:2023"]["status"] == "partially_assessed"
    assert api["API1:2023"]["status"] == "not_assessed"



def test_api_inventory_is_only_partially_assessed_when_docs_path_is_checked():
    observations = [
        {"path": "/openapi.json", "method": "HEAD", "status_code": 200},
        {"path": "/.env", "method": "HEAD", "status_code": 404},
    ]
    coverage = build_owasp_coverage(observations, [])
    api = {row["id"]: row for row in coverage["api"]}
    assert api["API9:2023"]["status"] == "partially_assessed"
    assert api["API1:2023"]["status"] == "not_assessed"


def test_chat_provider_configuration_uses_only_complete_providers(monkeypatch):
    from nexus.api import _chat_providers

    monkeypatch.setenv("NEXUS_API_BASE_URL", "https://openrouter.ai/api/v1")
    monkeypatch.setenv("NEXUS_API_KEY", "primary-secret")
    monkeypatch.setenv("NEXUS_MODEL", "openrouter/free")
    monkeypatch.setenv("NEXUS_FALLBACK_API_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai")
    monkeypatch.setenv("NEXUS_FALLBACK_API_KEY", "gemini-secret")
    monkeypatch.setenv("NEXUS_FALLBACK_MODEL", "gemini-3.8-flash")

    providers = _chat_providers()
    assert [item["name"] for item in providers] == ["OpenRouter", "Gemini"]
    assert providers[1]["model"] == "gemini-3.8-flash"

    monkeypatch.delenv("NEXUS_FALLBACK_API_KEY")
    providers = _chat_providers()
    assert [item["name"] for item in providers] == ["OpenRouter"]
