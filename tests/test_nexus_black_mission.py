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
    assert report["completed_stages"] == report["total_stages"] == 5
    assert len(report["mission_id"]) >= 20
    assert report["duration_seconds"] >= 0
    assert [stage["stage"] for stage in report["stages"]] == [
        "dns_recon",
        "http_headers",
        "http_security_posture",
        "live_surface",
        "surface_triage",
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
    assert report["completed_stages"] == 3
    assert report["total_stages"] == 5
    assert report["stages"][1]["status"] == "failed"
    assert "synthetic test failure" in report["stages"][1]["error"]
    assert report["stages"][2]["status"] == "skipped"
    assert report["stages"][3]["status"] == "completed"
    assert report["stages"][4]["status"] == "completed"



def test_http_security_posture_reports_hardening_gaps_without_claiming_vulnerability():
    report = kali_agent.analyze_http_security_posture({
        "status_code": 200,
        "headers": {"Server": "example", "Strict-Transport-Security": "max-age=31536000"},
    })

    assert report["network_requests_made"] == 0
    assert report["classification"] == "configuration_hardening_review"
    titles = [item["title"] for item in report["hardening_findings"]]
    assert "Missing HSTS response header" not in titles
    assert "Missing CSP response header" in titles
    assert all(item["type"] == "hardening_gap" for item in report["hardening_findings"])
    assert all("not proof" in item["interpretation"] for item in report["hardening_findings"])


def test_http_security_posture_checks_cookie_flags_conservatively():
    report = kali_agent.analyze_http_security_posture({
        "status_code": 200,
        "headers": {"Set-Cookie": "session=abc; Path=/"},
    })

    titles = [item["title"] for item in report["hardening_findings"]]
    assert "Cookie missing Secure attribute" in titles
    assert "Cookie missing Httponly attribute" in titles
    assert "Cookie missing Samesite attribute" in titles

def test_planner_stops_active_surface_checks_after_rate_limit(monkeypatch):
    monkeypatch.setattr(kali_agent, "validate_scoped_target", lambda *args: (None, "authorized.example"))
    monkeypatch.setattr(kali_agent, "run_passive_recon", lambda *args: {"records": []})
    monkeypatch.setattr(kali_agent, "run_http_headers", lambda *args: {"status_code": 429, "headers": {}})
    monkeypatch.setattr(kali_agent, "run_live_surface_assessment", lambda *args: (_ for _ in ()).throw(AssertionError("active scan must stop")))

    report = kali_agent.run_autonomous_assessment(
        "https://authorized.example/",
        "authorized.example",
        True,
    )

    assert report["mission_status"] == "partial"
    assert report["stages"][-2]["stage"] == "live_surface"
    assert report["stages"][-2]["status"] == "skipped"
    assert report["stages"][-1]["stage"] == "surface_triage"
    assert report["stages"][-1]["status"] == "skipped"
    assert any(item["decision"] == "stop_active_checks" for item in report["next_step_decisions"])



def test_surface_triage_extracts_candidates_without_claiming_confirmed_vulnerabilities():
    report = kali_agent.analyze_live_surface_evidence({
        "results": [
            {"tool": "nmap_tcp_top100", "output": "443/tcp open https nginx 1.18.0\\n22/tcp open ssh OpenSSH 8.0"},
            {"tool": "sslscan_tls", "output": "TLS 1.0 enabled\\nRC4 cipher accepted"},
            {"tool": "whatweb_fingerprint", "output": "nginx[1.18.0]"},
        ]
    })

    assert report["network_requests_made"] == 0
    assert report["confirmed_vulnerability_count"] == 0
    assert any(item["type"] == "attack_surface" for item in report["security_findings"])
    assert any("TLS 1.0" in item["title"] for item in report["security_findings"])
    assert any("RC4" in item["title"] for item in report["security_findings"])
    assert all(item["validation_required"] for item in report["security_findings"])
