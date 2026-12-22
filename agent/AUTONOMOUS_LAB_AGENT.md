# NEXUS Autonomous Defensive Lab Runner

The local lab runner is dispatched from the NEXUS chat UI to the connected Kali
agent. It uses the existing outbound polling channel; it does not open an SSH
listener or require a new inbound port.

## Chat commands

- `/lab run all` — run both safe exercises and verify their outputs.
- `/lab run input-recorder` — write two synthetic sample lines to a JSONL file.
- `/lab run trojan-sim` — create a plain-text `test.exe` marker; it is not executable.
- `/lab test all` — run the same exercises and their built-in checks.

A quick-action button in the UI runs `/lab run all`.

## Execution model

1. The UI posts a fixed exercise enum to `/api/agent/lab/dispatch`.
2. The API queues a job without a target, shell string, file path, or user-supplied code.
3. The Kali agent receives the job through its existing authenticated outbound poll.
4. The agent runs a fixed Python implementation under `~/.nexus/labs/<run-id>/`.
5. It returns a bounded result; the API sanitizes it before the UI displays it.
6. The configured AI provider explains the observed result. The model does not execute generated code.

## Safety properties

- No global keyboard hooks and no monitoring of other applications.
- Input exercise uses synthetic sample lines only.
- No network calls, persistence, stealth, credential capture, or executable payload.
- No arbitrary shell, command arguments, or user-selected output paths.
- Each run creates a new directory and a JSON report.
- The Kali VM and its agent service must be running and connected; this is not an always-on cloud worker.

This is the first autonomous local workflow, not a claim that every NEXUS feature
or arbitrary tool-building task is fully autonomous.
