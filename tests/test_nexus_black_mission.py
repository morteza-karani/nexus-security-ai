from __future__ import annotations

from agent import kali_agent


def test_nexus_black_mission_report_contains_plan_and_timing(monkeypatch):
    monkeypatch.setattr(kali_agent, "validate_scoped_target", lambda *args: (None, "authorized.example"))
    monkeypatch.setattr(kali_agent, "run_passive_recon", lambda *args: {"records": []})
    monkeypatch.setattr(kali_agent, "run_http_headers", lambda *args: {"status_code": 200, "headers": {}})
    monkeypatch.setattr(kali_agent, "run_live_surface_assessment", lambda *args: {"results": []})

    report = kali_agent.run_autonomous_assessment(
        "https://authorized.example/",
        "authorized.example",
        True,
    )

    assert report["agent"] == "NEXUS-BLACK"
    assert report["mission_status"] == "completed"
    assert report["target"] == "authorized.example"
    assert report["completed_stages"] == report["total_stages"] == 3
    assert len(report["mission_id"]) >= 20
    assert report["duration_seconds"] >= 0
    assert [stage["stage"] for stage in report["stages"]] == [
        "dns_recon",
        "http_headers",
        "live_surface",
    ]
    assert all(stage["status"] == "completed" for stage in report["stages"])
    assert all(stage["duration_seconds"] >= 0 for stage in report["stages"])


def test_nexus_black_mission_continues_and_marks_partial_failure(monkeypatch):
    monkeypatch.setattr(kali_agent, "validate_scoped_target", lambda *args: (None, "authorized.example"))
    monkeypatch.setattr(kali_agent, "run_passive_recon", lambda *args: {"records": []})

    def fail_headers(*args):
        raise RuntimeError("synthetic test failure")

    monkeypatch.setattr(kali_agent, "run_http_headers", fail_headers)
    monkeypatch.setattr(kali_agent, "run_live_surface_assessment", lambda *args: {"results": []})

    report = kali_agent.run_autonomous_assessment(
        "https://authorized.example/",
        "authorized.example",
        True,
    )

    assert report["mission_status"] == "partial"
    assert report["completed_stages"] == 2
    assert report["total_stages"] == 3
    assert report["stages"][1]["status"] == "failed"
    assert "synthetic test failure" in report["stages"][1]["error"]
    assert report["stages"][2]["status"] == "completed"
