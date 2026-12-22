# NEXUS AI Tool Factory

A slash command in the NEXUS chat now asks the configured OpenRouter model to design a tool blueprint. Example:

```text
/build a web security header auditor that checks HSTS, CSP and clickjacking headers
/tool design a bounded TLS certificate metadata checker
```

The model returns a declarative JSON workflow, not Python, shell, or executable code. The server validates the schema and only permits these fixed operations:

- `dns_records`
- `http_headers`
- `tls_certificate`
- `tcp_connect` (maximum 32 ports, each 1-1024)

The operator supplies an HTTPS target for each request; no fixed `NEXUS_ALLOWED_TARGETS` list is used. Each request requires explicit authorization confirmation, exact target/scope matching, and public-DNS validation on the server and Kali Agent. The blueprint is queued for the connected Kali Agent, validated again on Kali, and saved under `~/.nexus/tool_registry/`.

## Readiness lifecycle

- `blueprint_validated_pending_adapter`: the AI-designed workflow passed schema and bounds checks and was stored in the local registry.
- `validated`: a fixed adapter implementation and automated tests have passed.
- `runnable`: a trusted registry explicitly enables the reviewed adapter.

**A saved blueprint is not yet an executable tool.** This first factory milestone does not generate or run arbitrary code, does not execute shell commands, and does not auto-enable a tool. A later adapter implementation must map each declared operation to a fixed implementation, test it, and pass human review before registration for execution. Existing fixed adapters remain separate.
