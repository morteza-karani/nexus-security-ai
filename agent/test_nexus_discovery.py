import pytest
from nexus_discovery import FULL_TCP_PORTS, run_discovery


def test_scans_complete_tcp_port_range():
    assert len(FULL_TCP_PORTS) == 65535
    assert FULL_TCP_PORTS.start == 1
    assert FULL_TCP_PORTS.stop == 65536


def test_rejects_non_allowlisted_target(monkeypatch):
    monkeypatch.setenv("NEXUS_AGENT_ALLOWED_TARGETS", "example.com")
    with pytest.raises(ValueError, match="allowlisted"):
        run_discovery("https://example.net/")
