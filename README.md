# NEXUS Security AI

An independent, multi-agent security research assistant for **authorized vulnerability research and responsible disclosure**.

## Project status

**Milestone 0 — foundation.** This repository starts with a small, testable Python core. It does not claim to be an autonomous pentester yet. Live testing adapters will be added only after scope validation, explicit authorization, conservative rate limits, and audit logging are implemented and tested.

## Initial architecture

- **NEXUS Core:** task coordinator and shared run context.
- **Recon Agent:** passive asset and documentation review.
- **Bug Hunter:** source/configuration review and vulnerability hypotheses.
- **Pentest Agent:** controlled, non-destructive validation in explicitly authorized scope.
- **Analysis Agent:** evidence review and false-positive reduction.
- **Research Agent:** standards, advisories, and technical research.
- **Report Agent:** responsible-disclosure report drafting.
- **Scope & Safety Controller:** default-deny scope enforcement and audit trail.

## Safety model

- No target is considered authorized by default.
- Out-of-scope hosts, wildcard ambiguity, redirects to unapproved hosts, and unknown targets are denied.
- Active checks require explicit authorization metadata and a defined program policy.
- Destructive actions, credential theft, persistence, stealth, data exfiltration, and denial-of-service behavior are out of scope.
- Findings are drafts; submission to a bounty platform always remains a human decision.

## Quick start

Requires Python 3.11 or newer.

```cmd
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .[dev]
python -m nexus
```

Run tests:

```cmd
python -m pytest
```

## Next milestones

1. Scope policy loader and unit tests.
2. Agent orchestration and structured task/result contracts.
3. Local audit log and evidence store.
4. Read-only program/policy ingestion.
5. Safe validation adapters for explicitly authorized targets.
6. Model-provider interface, then model selection and fine-tuning experiments.

## License

MIT. See [LICENSE](LICENSE).
