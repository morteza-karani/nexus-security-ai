"""Default-deny scope validation for authorized security research.

This module deliberately supports exact hostnames only in the first milestone.
Wildcard and URL parsing support will be introduced only with dedicated tests.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re


_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


@dataclass(frozen=True)
class ScopePolicy:
    program: str
    authorized: bool
    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    excluded_hosts: frozenset[str] = field(default_factory=frozenset)
    active_testing_allowed: bool = False
    max_requests_per_minute: int = 0

    @classmethod
    def from_json(cls, path: str | Path) -> "ScopePolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            program=str(data.get("program", "")),
            authorized=bool(data.get("authorized", False)),
            allowed_hosts=frozenset(_normalize_host(x) for x in data.get("allowed_hosts", [])),
            excluded_hosts=frozenset(_normalize_host(x) for x in data.get("excluded_hosts", [])),
            active_testing_allowed=bool(data.get("active_testing_allowed", False)),
            max_requests_per_minute=int(data.get("max_requests_per_minute", 0)),
        )


def _normalize_host(host: str) -> str:
    value = host.strip().lower().rstrip(".")
    if not _HOST_RE.fullmatch(value):
        raise ValueError(f"Invalid exact hostname in scope policy: {host!r}")
    return value


@dataclass
class ScopeController:
    policy: ScopePolicy

    def check_host(self, host: str, *, active: bool = False) -> tuple[bool, str]:
        try:
            normalized = _normalize_host(host)
        except ValueError:
            return False, "invalid-host"

        if not self.policy.authorized:
            return False, "program-not-marked-authorized"
        if normalized in self.policy.excluded_hosts:
            return False, "explicitly-excluded"
        if normalized not in self.policy.allowed_hosts:
            return False, "not-in-exact-allowlist"
        if active and not self.policy.active_testing_allowed:
            return False, "active-testing-not-authorized"
        if active and self.policy.max_requests_per_minute < 1:
            return False, "active-rate-limit-not-configured"
        return True, "allowed"

    def audit_event(self, host: str, *, active: bool, allowed: bool, reason: str) -> dict:
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "program": self.policy.program,
            "host": host,
            "active": active,
            "allowed": allowed,
            "reason": reason,
        }
