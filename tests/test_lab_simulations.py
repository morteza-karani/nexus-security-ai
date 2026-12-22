from pathlib import Path

from agent.lab_simulations import run_input_logger, simulate_trojan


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
