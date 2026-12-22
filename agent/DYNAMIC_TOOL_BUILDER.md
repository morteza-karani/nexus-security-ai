# Dynamic Tool Builder

NEXUS can accept a requested Kali executable name and create a typed adapter
manifest for it. The builder checks whether the executable is present on PATH,
validates the manifest, and records the tool as `adapter_required`.

Example from Python:

```python
from agent.tool_builder import build_tool_request, save_manifest

request = build_tool_request(
    name="nmap-basic",
    executable="nmap",
    category="network",
    description="Bounded TCP service inventory for an explicitly authorized host",
)
save_manifest(request["manifest"], "agent/tool_manifests")
```

## Readiness lifecycle

- `requested`: user asked for a tool.
- `manifest_created`: its typed interface has been drafted.
- `adapter_required`: the executable exists, but no reviewed adapter exists.
- `validated`: a dedicated adapter passed its tests and policy checks.
- `runnable`: the trusted registry explicitly enables that adapter.

The manifest is declarative JSON data. The builder does not execute binaries,
generate shell commands, import generated Python, or let a model provide raw
arguments. Each executable needs a dedicated typed adapter that defines allowed
inputs, fixed argument construction, output parsing, timeouts, output limits,
and scope checks. This makes it possible to add new tools without hard-coding
every tool name into the central agent, while preventing an arbitrary-command
runner from becoming the execution interface.

A request for any tool can therefore produce its manifest and implementation
plan; it becomes runnable only after the adapter is implemented, reviewed, and
tested. High-impact tools may require additional authorization and controls.
