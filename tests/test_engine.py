from nexus.engine import assessment_plan, authorize_exact_host, score_findings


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
