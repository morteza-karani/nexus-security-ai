"""Model-assisted NEXUS tool factory using a constrained, declarative workflow DSL.

The model may propose a workflow, never executable code or shell commands. A blueprint
is only a draft until a trusted adapter is implemented and independently reviewed.
"""
from __future__ import annotations

import json
import re
from typing import Any

NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
ALLOWED_OPERATIONS = {"dns_records", "http_headers", "tls_certificate", "tcp_connect"}
MAX_STEPS = 12


def blueprint_prompt(request: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": (
            "Design a NEXUS security-assessment tool as JSON only. Never output code, "
            "shell commands, URLs, credentials, payloads, or arbitrary arguments. "
            "Use only these fixed operations: dns_records, http_headers, "
            "tls_certificate, tcp_connect. Each step is an object with operation and "
            "a short purpose. tcp_connect may contain ports: an array of 1-32 integers "
            "between 1 and 1024. Other operations take no parameters. "
            "Return exactly: {name, description, category, steps}. "
            "name must be lowercase kebab-case. category is recon, web, network, tls, "
            "analysis, or other. Keep steps bounded and non-destructive."
        )},
        {"role": "user", "content": request[:3000]},
    ]


def validate_blueprint(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("Blueprint must be a JSON object.")
    name = raw.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("Invalid blueprint name.")
    description = raw.get("description", "")
    if not isinstance(description, str) or not description.strip() or len(description) > 500:
        raise ValueError("Description must contain 1-500 characters.")
    category = raw.get("category", "other")
    if category not in {"recon", "web", "network", "tls", "analysis", "other"}:
        raise ValueError("Unsupported category.")
    steps = raw.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ValueError("Blueprint must contain 1-12 steps.")
    clean_steps = []
    for step in steps:
        if not isinstance(step, dict) or set(step) - {"operation", "purpose", "ports"}:
            raise ValueError("Step contains unsupported fields.")
        operation = step.get("operation")
        if operation not in ALLOWED_OPERATIONS:
            raise ValueError("Unsupported operation.")
        purpose = step.get("purpose", "")
        if not isinstance(purpose, str) or len(purpose) > 180:
            raise ValueError("Invalid step purpose.")
        clean = {"operation": operation, "purpose": purpose}
        if operation == "tcp_connect":
            ports = step.get("ports", [])
            if (not isinstance(ports, list) or not 1 <= len(ports) <= 32
                    or any(type(p) is not int or p < 1 or p > 1024 for p in ports)):
                raise ValueError("tcp_connect ports must be 1-32 integers from 1 to 1024.")
            clean["ports"] = sorted(set(ports))
        elif "ports" in step:
            raise ValueError("ports is only valid for tcp_connect.")
        clean_steps.append(clean)
    return {
        "schema_version": 1,
        "name": name,
        "description": description.strip(),
        "category": category,
        "steps": clean_steps,
        "readiness": "blueprint_validated_pending_adapter",
        "execution_enabled": False,
        "safety": {
            "requires_exact_allowlisted_target": True,
            "no_generated_code": True,
            "no_shell_commands": True,
            "no_arbitrary_arguments": True,
            "human_review_required": True,
        },
    }


def parse_blueprint_response(content: str) -> dict[str, Any]:
    if not isinstance(content, str) or len(content) > 16000:
        raise ValueError("Model blueprint response is missing or too large.")
    text = content.strip()
    if text.startswith("```"):
        text = text.removeprefix("```json").removeprefix("```").removesuffix("```").strip()
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Model did not return valid blueprint JSON.") from exc
    return validate_blueprint(raw)
