from pathlib import Path

from agent.lab_simulations import run_input_logger, run_lab_exercise, simulate_trojan
from agent.kali_agent import run_lab_exercise as run_agent_lab_exercise


def test_input_logger_records_only_supplied_terminal_input(tmp_path: Path):
    values = iter(["hello lab", "second line", ":q"])
    output = tmp_path / "logs" / "input.jsonl"

    count = run_input_logger(output, reader=lambda _prompt: next(values))

    rows = output.read_text(encoding="utf-8").splitlines()
    assert count == 2
    assert '"source": "program_stdin_only"' in rows[0]
    assert '"text": "hello lab"' in rows[0]
    assert '"text": "second line"' in rows[1]


def test_trojan_simulator_creates_plain_text_marker_only(tmp_path: Path):
    marker = simulate_trojan(tmp_path)

    assert marker.name == "test.exe"
    content = marker.read_text(encoding="utf-8")
    assert "NOT a Windows executable" in content
    assert "No payload was run" in content



def test_autonomous_lab_runner_executes_and_verifies_all_safe_exercises(tmp_path: Path):
    result = run_lab_exercise("all", workspace=tmp_path)

    assert result["all_checks_passed"] is True
    assert {item["name"] for item in result["checks"]} == {
        "terminal_input_recording",
        "trojan_marker_is_inert_text",
    }
    assert len(result["artifacts"]) == 2
    assert (tmp_path / result["run_id"] / "report.json").is_file()


def test_autonomous_lab_runner_rejects_unknown_exercise(tmp_path: Path):
    import pytest

    with pytest.raises(ValueError):
        run_lab_exercise("arbitrary-code", workspace=tmp_path)



def test_installed_kali_agent_has_self_contained_lab_runner(tmp_path: Path):
    result = run_agent_lab_exercise("all", workspace=tmp_path)

    assert result["all_checks_passed"] is True
    assert len(result["checks"]) == 2
    assert (tmp_path / result["run_id"] / "report.json").is_file()
