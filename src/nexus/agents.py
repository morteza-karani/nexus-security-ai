"""Specialist definitions and typed task/result contracts."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class AgentRole(StrEnum):
    RECON = "recon"
    BUG_HUNTER = "bug_hunter"
    PENTEST = "pentest"
    ANALYSIS = "analysis"
    RESEARCH = "research"
    REPORT = "report"


@dataclass(frozen=True)
class AgentSpec:
    role: AgentRole
    purpose: str
    active_operations: bool = False


AGENTS: dict[AgentRole, AgentSpec] = {
    AgentRole.RECON: AgentSpec(AgentRole.RECON, "Passive review of authorized assets and public documentation."),
    AgentRole.BUG_HUNTER: AgentSpec(AgentRole.BUG_HUNTER, "Review source, configuration, and evidence for vulnerability hypotheses."),
    AgentRole.PENTEST: AgentSpec(AgentRole.PENTEST, "Perform explicitly authorized, non-destructive validation.", True),
    AgentRole.ANALYSIS: AgentSpec(AgentRole.ANALYSIS, "Validate evidence, impact, and false-positive likelihood."),
    AgentRole.RESEARCH: AgentSpec(AgentRole.RESEARCH, "Research relevant standards, advisories, and remediation guidance."),
    AgentRole.REPORT: AgentSpec(AgentRole.REPORT, "Draft clear responsible-disclosure reports for human review."),
}


@dataclass
class AgentTask:
    task_id: str
    role: AgentRole
    objective: str
    target_host: str | None = None
    active: bool = False
    metadata: dict = field(default_factory=dict)


@dataclass
class AgentResult:
    task_id: str
    role: AgentRole
    status: str
    summary: str
    evidence: list[dict] = field(default_factory=list)
    requires_human_review: bool = True
