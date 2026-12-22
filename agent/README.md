# NEXUS Kali Agent Bridge

The Kali bridge uses outbound HTTPS polling; Kali needs no inbound port. It does not execute model-generated shell commands or arbitrary code.

## Server configuration

Set `NEXUS_AGENT_TOKEN` on the NEXUS Render service to a long random secret (at least 32 characters). Keep it private.

## Kali setup

Copy `agent/kali_agent.py` to Kali and run:

```bash
export NEXUS_API_URL="https://nexus-security-ai-cqwz.onrender.com"
export NEXUS_AGENT_TOKEN="YOUR_SECRET"
python3 kali_agent.py
```

No `NEXUS_AGENT_ALLOWED_TARGETS` environment variable is required. The exact target is supplied per job.

## Per-job target scope

Every target-based job must include:
- the exact HTTPS hostname for this request;
- `authorization_confirmed: true`, an explicit operator attestation that the asset is owned or authorized for testing.

NEXUS validates hostname syntax and public DNS on the server. Kali independently verifies that the job target exactly matches its per-job `scope_host`, checks authorization confirmation, and rejects private, loopback, link-local, or mixed private/public DNS results. HTTPS origin-only requests are used; redirects are not followed. Each job is scoped independently, so no fixed hostname list is embedded in the code.

Example authenticated request:

```bash
curl -sS -X POST "$NEXUS_API_URL/api/agent/jobs" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"your-authorized-domain.example","tool":"http_headers","authorization_confirmed":true}'
```

The example hostname is a placeholder. Replace it with the exact asset covered by your authorization.

## Available operations

- `http_headers`: one HTTPS GET to the origin; no response body is stored or returned.
- `passive_recon`: five fixed DNS lookups (A, AAAA, MX, NS, TXT).
- `live_surface_assessment`: bounded TCP top-100 port identification, low-aggression web fingerprinting, TLS metadata, and fixed HEAD-only exposure metadata checks.
- `tool_inventory` and `package_inventory`: local read-only inventory; no target scanning.
- `tool_manifest_build`: validates and stores a declarative AI-generated tool blueprint; it does not execute generated code.

These checks are bounded and non-destructive. The authorization checkbox is an operator attestation, not independent proof of ownership. Only run tests on assets you own or are explicitly authorized to assess. This bridge does not enable arbitrary shell execution, destructive testing, denial of service, credential attacks, or unrestricted exploit payloads.

## Queue and retrieve jobs

The authenticated job endpoint returns a job ID. Retrieve status/results with:

```bash
curl -sS "$NEXUS_API_URL/api/agent/jobs/JOB_ID" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN"
```

The queue is currently in memory and is lost on service restart/redeploy; use one NEXUS web instance for this MVP.

## Tool registry

A blueprint is stored under `~/.nexus/tool_registry/`. It remains disabled until a reviewed fixed adapter and automated tests exist. Tool inventory is detection only: a program being installed does not mean NEXUS is allowed or able to execute it.
