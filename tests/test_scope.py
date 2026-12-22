import pytest

from nexus.scope import ScopeController, ScopePolicy


def policy(**overrides):
    data = {
        "program": "test-program",
        "authorized": True,
        "allowed_hosts": frozenset({"app.example.com"}),
        "excluded_hosts": frozenset({"admin.example.com"}),
        "active_testing_allowed": True,
        "max_requests_per_minute": 10,
    }
    data.update(overrides)
    return ScopePolicy(**data)


def test_exact_allowed_host():
    ok, reason = ScopeController(policy()).check_host("APP.example.com")
    assert ok is True
    assert reason == "allowed"


def test_subdomain_is_not_implicitly_allowed():
    ok, reason = ScopeController(policy()).check_host("api.app.example.com")
    assert ok is False
    assert reason == "not-in-exact-allowlist"


def test_excluded_host_wins():
    ok, reason = ScopeController(policy()).check_host("admin.example.com")
    assert ok is False
    assert reason == "explicitly-excluded"


def test_unconfirmed_program_is_denied():
    ok, reason = ScopeController(policy(authorized=False)).check_host("app.example.com")
    assert ok is False
    assert reason == "program-not-marked-authorized"


def test_active_test_requires_permission():
    ok, reason = ScopeController(policy(active_testing_allowed=False)).check_host(
        "app.example.com", active=True
    )
    assert ok is False
    assert reason == "active-testing-not-authorized"


def test_bad_hostname_is_denied():
    ok, reason = ScopeController(policy()).check_host("https://app.example.com/path")
    assert ok is False
    assert reason == "invalid-host"
