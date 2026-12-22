"""Command-line entry point."""
from __future__ import annotations

import json

from .agents import AGENTS
from .core import NexusCore
from .scope import ScopeController, ScopePolicy


def main() -> None:
    print("NEXUS Security AI 0.1.0 — foundation")
    print("No model or live network scanner is connected in this milestone.")
    print("\nSpecialist agents:")
    for spec in AGENTS.values():
        print(f"- {spec.role.value}: {spec.purpose}")
    print("\nDefault safety posture: deny targets unless an explicit scope policy is loaded.")
    print("Example scope policy format: examples/scope.example.json")


if __name__ == "__main__":
    main()
