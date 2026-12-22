"""NEXUS dynamic tool adapter builder.

Creates and validates declarative adapter manifests for tools installed on Kali.
It intentionally does not execute generated commands or load model-authored code.
A manifest becomes runnable only after a dedicated reviewed adapter implementation
is registered in the trusted adapter registry.
"""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

MANIFEST_VERSION = 1
NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,63}$")
EXECUTABLE_RE = re.compile(r"^[A-Za-z0-9_.+-]{1,128}$")
CATEGORIES = {
    "recon", "web", "network", "tls", "frameworks", "password_audit",
    "forensics", "mobile", "analysis", "other",
}
RISK_LEVELS = {"low", "moderate", "high", "critical"}
READINESS = {"requested", "manifest_created", "adapter_required", "validated", "runnable"}


@dataclass(frozen=True)
class ToolManifest:
    manifest_version: int
    name: str
    executable: str
    category: str
    description: str
    input_schema: dict[str, Any]
    output_format: str
    timeout_seconds: int
    max_output_bytes: int
    risk_level: str
    requires_authorized_scope: bool
    adapter_id: str | None
    readiness: str


def validate_manifest(raw: dict[str, Any]) -> list[str]:
    """Return validation errors; never imports or executes manifest content."""
    errors: list[str] = []
    if raw.get("manifest_version") != MANIFEST_VERSION:
        errors.append("manifest_version must be 1")
    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        errors.append("name must be a lowercase plugin identifier (2-64 chars)")
    executable = raw.get("executable")
    if not isinstance(executable, str) or not EXECUTABLE_RE.fullmatch(executable):
        errors.append("executable must be a simple executable name, not a path or command")
    if raw.get("category") not in CATEGORIES:
        errors.append("category is not supported")
    if raw.get("risk_level") not in RISK_LEVELS:
        errors.append("risk_level is not supported")
    if raw.get("readiness") not in READINESS:
        errors.append("readiness is not supported")
    timeout = raw.get("timeout_seconds")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 300:
        errors.append("timeout_seconds must be between 1 and 300")
    output_limit = raw.get("max_output_bytes")
    if not isinstance(output_limit, int) or isinstance(output_limit, bool) or not 256 <= output_limit <= 1_000_000:
        errors.append("max_output_bytes must be between 256 and 1000000")
    if not isinstance(raw.get("input_schema"), dict):
        errors.append("input_schema must be a JSON object")
    if raw.get("output_format") not in {"text", "json", "xml", "html", "binary_metadata"}:
        errors.append("output_format is not supported")
    if not isinstance(raw.get("requires_authorized_scope"), bool):
        errors.append("requires_authorized_scope must be boolean")
    adapter_id = raw.get("adapter_id")
    if adapter_id is not None and (not isinstance(adapter_id, str) or not NAME_RE.fullmatch(adapter_id)):
        errors.append("adapter_id must be null or a valid adapter identifier")
    return errors


def build_manifest(
    name: str,
    executable: str,
    category: str = "other",
    description: str = "",
    risk_level: str = "moderate",
    input_schema: dict[str, Any] | None = None,
    timeout_seconds: int = 60,
    max_output_bytes: int = 16000,
) -> dict[str, Any]:
    """Create a safe, non-runnable manifest draft for a requested Kali tool."""
    clean_name = name.strip().lower().replace(" ", "-")
    raw = asdict(ToolManifest(
        manifest_version=MANIFEST_VERSION,
        name=clean_name,
        executable=executable.strip(),
        category=category,
        description=description[:500],
        input_schema=input_schema or {"type": "object", "properties": {}, "additionalProperties": False},
        output_format="text",
        timeout_seconds=timeout_seconds,
        max_output_bytes=max_output_bytes,
        risk_level=risk_level,
        requires_authorized_scope=True,
        adapter_id=None,
        readiness="adapter_required",
    ))
    errors = validate_manifest(raw)
    if errors:
        raise ValueError("; ".join(errors))
    return raw


def inspect_tool(executable: str) -> dict[str, Any]:
    """Read-only PATH presence check; does not launch the binary."""
    if not isinstance(executable, str) or not EXECUTABLE_RE.fullmatch(executable):
        raise ValueError("Provide a simple executable name.")
    path = shutil.which(executable)
    return {
        "executable": executable,
        "installed": path is not None,
        "path": path,
        "readiness": "adapter_required" if path else "missing",
        "discovery_method": "PATH lookup only; executable was not launched",
    }


def save_manifest(manifest: dict[str, Any], directory: str | Path) -> Path:
    """Persist a validated JSON manifest beneath the chosen plugin directory."""
    errors = validate_manifest(manifest)
    if errors:
        raise ValueError("; ".join(errors))
    root = Path(directory).resolve()
    root.mkdir(parents=True, exist_ok=True)
    destination = (root / f"{manifest['name']}.json").resolve()
    if destination.parent != root:
        raise ValueError("Invalid manifest destination.")
    if destination.exists():
        raise FileExistsError(f"Manifest already exists: {destination.name}")
    destination.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return destination


def load_registry(directory: str | Path) -> list[dict[str, Any]]:
    """Load valid JSON manifests as data; never imports Python plugins."""
    root = Path(directory)
    if not root.exists():
        return []
    entries = []
    for path in sorted(root.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            errors = validate_manifest(raw)
            if errors:
                entries.append({"file": path.name, "valid": False, "errors": errors})
                continue
            status = inspect_tool(raw["executable"])
            entry = dict(raw)
            entry.update(status)
            entry["valid"] = True
            if entry["installed"]:
                entry["readiness"] = "adapter_required"
            entries.append(entry)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            entries.append({"file": path.name, "valid": False, "errors": [str(exc)]})
    return entries


def build_tool_request(name: str, executable: str, category: str = "other", description: str = "") -> dict[str, Any]:
    """One-call workflow: inspect the binary and create a manifest draft."""
    manifest = build_manifest(name, executable, category, description)
    presence = inspect_tool(executable)
    return {
        "manifest": manifest,
        "tool": presence,
        "next_step": "Implement and review a typed adapter before this tool can run.",
        "execution_enabled": False,
    }
