# NEXUS Kali Agent Bridge (MVP)

This bridge uses outbound HTTPS polling; Kali needs no inbound port. It does **not** execute shell commands or model-generated commands.

## Server configuration

Set `NEXUS_AGENT_TOKEN` on the NEXUS Render web service to a long random secret (at least 32 characters), then deploy. Keep it private.

## Kali setup

Copy `agent/kali_agent.py` to Kali. Set these environment variables in the Kali terminal:

```bash
export NEXUS_API_URL="https://nexus-security-ai-cqwz.onrender.com"
export NEXUS_AGENT_TOKEN="YOUR_SECRET"
export NEXUS_AGENT_ALLOWED_TARGETS="app.heavendesigns.in"
python3 kali_agent.py
```

The token must match the Render environment variable. Do not commit it or paste it into public logs.

## Queue a job

A job can only request `http_headers`, only for an exact hostname in `NEXUS_ALLOWED_TARGETS`, and requires explicit authorization confirmation:

```bash
curl -sS -X POST "$NEXUS_API_URL/api/agent/jobs" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"app.heavendesigns.in","tool":"http_headers","authorization_confirmed":true}'
```

For `http_headers`, the agent performs one HTTPS GET to the origin, does not follow redirects, does not read or return response bodies, and sends bounded response headers back. For `tool_inventory`, it only checks whether curated executable names exist on PATH using Python `shutil.which`; no binary is executed.

## MVP limitations

The queue is in memory and is lost on service restart/redeploy; use one NEXUS web instance for this MVP. Do not treat this as a durable job system. Only the current fixed operations are HTTP response-header collection and PATH-only tool inventory. Inventory checks whether curated Kali executables are present; it never launches them. More adapters will be added individually with explicit scope and impact limits. No arbitrary shell, crawling, exploitation, credential handling, or out-of-scope targets.


## Request a Kali tool inventory

Use the same authenticated job endpoint, with the currently allowlisted host as the scope anchor:

```bash
curl -sS -X POST "$NEXUS_API_URL/api/agent/jobs" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"app.heavendesigns.in","tool":"tool_inventory","authorization_confirmed":true}'
```

The response includes a job ID. After the Agent reports completion, retrieve it with:

```bash
curl -sS "$NEXUS_API_URL/api/agent/jobs/JOB_ID" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN"
```

The result contains the detected tool names, categories, and installed flags. It does not expose local filesystem paths.


## Fixed passive DNS adapter

The `passive_recon` job runs only five fixed DNS record lookups (A, AAAA, MX, NS, TXT) through `dig` for the exact allowlisted hostname. It does not crawl, scan ports, enumerate paths, authenticate, exploit, or accept arbitrary command arguments. Each query has a short timeout and bounded output. The API sanitizer retains only the record type, bounded output, and return code.

Queue it with:

```bash
curl -sS -X POST "$NEXUS_API_URL/api/agent/jobs" \
  -H "Authorization: Bearer $NEXUS_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target":"app.heavendesigns.in","tool":"passive_recon","authorization_confirmed":true}'
```


## Adapter readiness

The inventory response includes an `adapter` field for each discovered executable:
- `passive_dns`: the fixed DNS metadata adapter is available through the `passive_recon` job (requires `dig`).
- `http_headers`: the bridge's fixed HTTPS header operation is available (does not launch the local curl binary).
- `inventory_only`: the executable is detected, but no execution adapter is currently implemented.

This distinction is intentional: detection does not mean that NEXUS can safely invoke every installed binary. New adapters are added as fixed, typed operations with bounded output and exact scope checks, not as arbitrary shell execution.


## Curated security-tool readiness catalog

The `tool_inventory` response now includes a `security_tools` catalog for high-value Kali tools across recon, web testing, network analysis, TLS, frameworks, password auditing, forensics, mobile, and reverse engineering. Each entry reports whether the executable is installed and whether NEXUS has a fixed adapter for it.

Current fixed adapter mappings are deliberately explicit:
- `dig` → `passive_recon`
- `curl` → `http_headers` (the operation uses Python's HTTPS client; it does not launch curl)
- `nmap`, `whatweb`, `sslscan` → `live_surface_assessment`

Tools such as Metasploit, Nuclei, SQLmap, Burp Suite, Ghidra, Frida, and Hashcat may appear in the curated catalog when installed, but are marked `inventory_only` until a dedicated, reviewed adapter is implemented. Listing a tool is not a claim that it can already be run. No arbitrary shell or model-generated command execution is provided.


## Build a tool from the NEXUS chat

After updating and restarting the Kali Agent, type a request such as:

```text
ابزار nmap بساز
ابزار msfconsole بساز
ابزار nuclei بساز
```

NEXUS recognizes the request, checks the exact authorized scope, and sends a build job to the connected Kali Agent. Kali checks whether the executable is present and writes two files under:

```text
~/.nexus/tool_manifests/
```

- `<tool>.json`: validated manifest, category, input/output contract, timeout and readiness.
- `<tool>_adapter.py`: a deliberately disabled Python adapter scaffold.

The executable is never launched during this build step. The scaffold raises `NotImplementedError` until a reviewed, fixed-argument implementation is added and tested. A generated manifest is not a claim that the tool is ready to run. Existing fixed adapters continue to work independently.
