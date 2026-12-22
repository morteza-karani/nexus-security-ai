#!/usr/bin/env python3
"""Benign, local-only exercises for NEXUS defensive malware training.

This module does not install hooks, monitor the keyboard, execute generated
files, persist, hide itself, or communicate over a network.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import uuid
from typing import Callable


def run_input_logger(output: Path, reader: Callable[[str], str] = input) -> int:
    """Record only text explicitly typed into this program's own prompt."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with output.open("a", encoding="utf-8") as stream:
        print("NEXUS lab input recorder. Type :q to stop. Do not enter passwords.")
        while True:
            try:
                value = reader("lab> ")
            except EOFError:
                break
            if value.strip() == ":q":
                break
            event = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source": "program_stdin_only",
                "text": value[:2000],
            }
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")
            stream.flush()
            count += 1
    return count


def simulate_trojan(output_dir: Path) -> Path:
    """Create a harmless text marker named test.exe; never create executable code."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    marker = output_dir / "test.exe"
    marker.write_text(
        "NEXUS DEFENSIVE LAB SIMULATION\n"
        "This is a plain-text marker, NOT a Windows executable.\n"
        "No payload was run and no system changes were made.\n",
        encoding="utf-8",
    )
    print(f"[NEXUS LAB] Harmless simulation marker created: {marker}")
    print("[NEXUS LAB] No executable payload was created or launched.")
    return marker



def run_lab_exercise(exercise: str, workspace: Path | None = None) -> dict:
    """Run only named, local defensive exercises and verify their harmless outputs."""
    if exercise not in {"input_recorder", "trojan_sim", "all"}:
        raise ValueError("Unsupported lab exercise.")

    root = Path(workspace) if workspace is not None else Path.home() / ".nexus" / "labs"
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    run_dir = root / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    checks = []
    artifacts = []

    if exercise in {"input_recorder", "all"}:
        log_path = run_dir / "input-lab.jsonl"
        samples = iter([
            "NEXUS defensive lab sample: hello",
            "This is synthetic training data, not a password",
            ":q",
        ])
        recorded = run_input_logger(log_path, reader=lambda _prompt: next(samples))
        rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        valid = (
            recorded == 2
            and len(rows) == 2
            and all(row.get("source") == "program_stdin_only" for row in rows)
        )
        checks.append({"name": "terminal_input_recording", "passed": valid, "details": "Only two synthetic lines supplied to this function were recorded."})
        artifacts.append({"kind": "jsonl_input_log", "path": str(log_path), "bytes": log_path.stat().st_size})

    if exercise in {"trojan_sim", "all"}:
        marker = simulate_trojan(run_dir / "trojan-simulation")
        marker_text = marker.read_text(encoding="utf-8")
        valid = "NOT a Windows executable" in marker_text and "No payload was run" in marker_text
        checks.append({"name": "trojan_marker_is_inert_text", "passed": valid, "details": "A plain-text marker was created; it was not executed."})
        artifacts.append({"kind": "plain_text_marker", "path": str(marker), "bytes": marker.stat().st_size})

    report = {
        "schema_version": 1,
        "run_id": run_id,
        "exercise": exercise,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "artifacts": artifacts,
        "all_checks_passed": all(item["passed"] for item in checks),
        "safety": {
            "local_only": True,
            "global_keyboard_hooks": False,
            "network_access": False,
            "executable_payload": False,
            "persistence_or_stealth": False,
        },
    }
    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\\n", encoding="utf-8")
    return {
        "run_id": run_id,
        "exercise": exercise,
        "all_checks_passed": report["all_checks_passed"],
        "checks": checks,
        "artifacts": artifacts,
        "report_path": str(report_path),
        "summary": "All defensive lab checks passed." if report["all_checks_passed"] else "One or more lab checks failed.",
        "safety": report["safety"],
    }

def main() -> None:
    parser = argparse.ArgumentParser(description="NEXUS defensive malware lab simulations")
    sub = parser.add_subparsers(dest="command", required=True)
    logger = sub.add_parser("input-log", help="Record only text typed into this terminal prompt")
    logger.add_argument("--output", type=Path, default=Path("lab-input.jsonl"))
    trojan = sub.add_parser("trojan-sim", help="Create a harmless, non-executable test.exe marker")
    trojan.add_argument("--output-dir", type=Path, default=Path("nexus-lab-output"))
    args = parser.parse_args()

    if args.command == "input-log":
        total = run_input_logger(args.output)
        print(f"Saved {total} manually-entered line(s) to {args.output}")
    elif args.command == "trojan-sim":
        simulate_trojan(args.output_dir)


if __name__ == "__main__":
    main()
