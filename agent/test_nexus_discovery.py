import os
import pytest
from nexus_discovery import DEFAULT_PORTS, run_discovery

def test_port_set_is_fixed_and_bounded():
    assert len(DEFAULT_PORTS) <= 32
    assert all(isinstance(p, int) and 1 <= p <= 65535 for p in DEFAULT_PORTS)

def test_rejects_non_allowlisted_target(monkeypatch):
    monkeypatch.setenv("NEXUS_AGENT_ALLOWED_TARGETS", "example.com")
    with pytest.raises(ValueError, match="allowlisted"):
        run_discovery("https://example.net/")
