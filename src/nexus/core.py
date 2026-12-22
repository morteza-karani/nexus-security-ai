"""Minimal deterministic coordinator; model integration comes in a later milestone."""
from __future__ import annotations

from dataclasses import dataclass, field
from uuid import uuid4

from .agents import AGENTS, AgentRole, AgentTask
from .scope import ScopeController


@dataclass
class NexusCore:
    scope: ScopeController
    audit_log: list[dict] = field(default_factory=list)

    def plan(self, objective: str, target_host: str | None = None, *, active: bool = False) -> list[AgentTask]:
        if target_host:
            allowed, reason = self.scope.check_host(target_host, active=active)
            self.audit_log.append(self.scope.audit_event(
                target_host, active=active, allowed=allowed, reason=reason
            ))
            if not allowed:
                raise PermissionError(f"Target rejected by scope controller: {reason}")

        roles = [
            AgentRole.RECON,
            AgentRole.BUG_HUNTER,
            AgentRole.RESEARCH,
            AgentRole.ANALYSIS,
            AgentRole.REPORT,
        ]
        if active:
            roles.insert(3, AgentRole.PENTEST)

        return [
            AgentTask(
                task_id=str(uuid4()),
                role=role,
                objective=objective,
                target_host=target_host,
                active=active and AGENTS[role].active_operations,
            )
            for role in roles
        ]
