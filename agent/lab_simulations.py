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
