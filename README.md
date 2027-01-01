# NEXUS Security AI

A Persian-first, multi-agent assistant for **authorized security research and responsible disclosure**.

## Project status

NEXUS includes a responsive Persian RTL chat UI, a FastAPI backend with ordered OpenAI-compatible providers, a connected Kali polling agent, and a bounded multi-stage assessment workflow. Provider credentials remain server-side and are never exposed to the browser or repository.

Live assessment capabilities are limited to the fixed, documented adapters. Tool inventory is not proof that every listed tool can be executed. AI-generated tool blueprints are declarative only until a reviewed fixed adapter and tests are implemented.


## NEXUS-BLACK — controlled autonomous assessment

NEXUS-BLACK is the autonomous assessment profile and mission-reporting mode.
It plans a fixed sequence of bounded checks against the exact HTTPS host
submitted and confirmed by the operator:

1. Public DNS metadata.
2. HTTP response headers.
3. Bounded TCP/TLS/web fingerprinting and HEAD-only exposure metadata.

Each mission returns a unique mission ID, timestamps, per-stage duration,
completed/failed status, evidence, and a decision summary. The Kali agent prints
`NEXUS-BLACK ONLINE` when it starts and waits for an approved mission.

It can identify a reflected untrusted CORS Origin combined with credentialed CORS as a high-confidence candidate; this still requires authorized validation against a sensitive read-only endpoint. It stops active validation on HTTP 429/503. It does **not** choose arbitrary public targets or implement exploitation,
credential attacks, keylogging, trojans, persistence, stealth, log wiping,
denial-of-service, data extraction, or out-of-scope testing. AI-designed tool
blueprints remain declarative until a reviewed fixed adapter and tests exist.
The agent VM must be running and connected for live missions.

## Run locally (Windows CMD)

Requires Python 3.11 or newer.

```cmd
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .
uvicorn nexus.api:app --reload
```

Open http://127.0.0.1:8000

## Configure OpenRouter free models

NEXUS uses the existing OpenRouter API key and the `openrouter/free` router. OpenRouter selects an available zero-priced text model for each request; no separate Gemini, NVIDIA, Groq, or other provider key is needed.

Set only these server-side environment variables in Render:

- `NEXUS_API_BASE_URL=https://openrouter.ai/api/v1`
- `NEXUS_API_KEY=your_existing_openrouter_key`

NEXUS pins chat requests to `openrouter/free`; it does not accept a paid model ID from `NEXUS_MODEL` and does not use the old Gemini fallback variables. The response reports the actual model returned by OpenRouter when available.

Free-model availability, provider capacity, and rate limits can change. OpenRouter documents a 50-request/day limit for free-variant models on accounts that have not purchased credits. A zero-priced model is not a guarantee of unlimited uptime or production capacity. NEXUS must not silently switch to a paid model.

Example for Windows CMD (values are placeholders; never commit real keys):

```cmd
set NEXUS_API_BASE_URL=https://openrouter.ai/api/v1
set NEXUS_API_KEY=YOUR_EXISTING_OPENROUTER_KEY
uvicorn nexus.api:app --reload
```

If these values are absent or the base URL is not OpenRouter, the chat API reports that a model is not configured.

## Render deployment

Keep the existing OpenRouter key in Render Environment Variables. Set the base URL to `https://openrouter.ai/api/v1`. No additional provider key is required. Remove obsolete `NEXUS_FALLBACK_*` variables after deployment; they are no longer used.

## Safety model

- No target is considered authorized by default.
- Out-of-scope hosts and unknown targets are denied.
- Active checks require explicit authorization and a defined program policy.
- Destructive actions, credential theft, persistence, stealth, data exfiltration, and denial-of-service behavior are out of scope.
- Findings remain drafts for human review; bounty submissions are never automatic.

## Tests

```cmd
python -m pip install -e .[dev]
python -m pytest
```

MIT license. See [LICENSE](LICENSE).


## AI tool factory (first milestone)

The chat accepts slash commands such as `/build a bounded TLS certificate metadata checker`. The configured OpenRouter model proposes a declarative workflow; NEXUS validates it against a small fixed operation set and the connected Kali Agent stores it in `~/.nexus/tool_registry/`. The operator supplies the exact HTTPS target for each job; no static target list is required. Each request requires explicit authorization confirmation and public-DNS validation.

This milestone stores validated blueprints, **not executable generated code**. A blueprint remains disabled until a fixed adapter is implemented, tested, reviewed, and explicitly registered. Arbitrary shell execution and model-authored Python are intentionally unavailable.


## Optional HackerOne scope integration

HackerOne is an optional scope source only. NEXUS does not require a HackerOne account or API token: an owner or authorized operator can enter a target manually for each assessment. If desired, configure these secrets on the server (for example, Render Environment) to import program scopes:

- `HACKERONE_API_USERNAME`: the API token identifier (HTTP Basic username).
- `HACKERONE_API_TOKEN`: the API token value (HTTP Basic password), with minimum read permissions for programs and structured scopes.

Read-only endpoints:

- `GET /api/integrations/hackerone/programs`
- `GET /api/integrations/hackerone/programs/{handle}/scope`

The web interface can load all paginated programs and structured-scope assets visible to the account (up to HackerOne's documented 10,000-scope pagination limit). It shows assets marked eligible or ineligible by HackerOne. When a HackerOne program is selected, requests are revalidated server-side against its live structured scope; only an exact eligible HTTPS root host is accepted. When no program is selected, the manually entered HTTPS host is accepted only with explicit per-request owner/authorized-operator confirmation and public-DNS validation. Wildcards and path-scoped entries are not widened into host-level permission. The integration does not submit reports or change HackerOne data.

This is a dynamic scope feed, not blanket permission to test every asset. Program policy, asset eligibility, exclusions, rate limits, and current program state must be reviewed before testing. The per-run authorization confirmation and server-side public-DNS checks remain in force in both modes. A structured-scope entry alone does not override program policy or authorize destructive, credential-based, or denial-of-service testing.


## NEXUS AI Engine — hybrid runtime architecture

### Goal

NEXUS AI is a model-runtime and routing layer, not a newly trained foundation model. It provides one stable interface for local GGUF models and optional OpenAI-compatible cloud providers. The default policy is zero required API spend: no paid fallback, no automatic credit purchase, and no cloud request unless an operator has configured and enabled that provider.

### Architecture

```text
NEXUS UI / Security Agents / Business Agents
                  |
          NEXUS API Gateway
          (auth, quotas, audit)
                  |
          NEXUS Model Router
          (policy + capability)
             /          \
            /            \
   Local Runtime      Cloud Adapters
   llama.cpp          OpenAI-compatible
   GGUF models        OpenRouter Free (optional)
            \            /
             \          /
          Common Chat Interface
                  |
        Memory / Retrieval (RAG)
                  |
       Approved NEXUS Agent Tools
```

### Runtime decisions

- **Local inference:** use `llama.cpp` server with a small quantized GGUF model. The local runtime is optional and runs on the operator's own machine; it is not installed in the existing Render web service.
- **Compatibility:** expose an OpenAI-compatible `/v1/chat/completions` interface from the local runtime. An optional Ollama adapter may be added for `/api/chat` and `/api/generate` compatibility, without making Ollama a hard dependency.
- **Cloud inference:** retain the existing OpenRouter `openrouter/free` adapter as opt-in fallback. Only explicitly configured zero-priced routes are allowed by default.
- **Routing:** select local first when healthy and sufficiently capable; otherwise use an enabled free cloud route. If no eligible free route exists, return a clear unavailable response rather than selecting a paid model.
- **Spend guard:** cloud adapters must expose provider, model, price class, and estimated usage metadata. Paid routes are disabled unless separately enabled with an explicit spending cap. No auto top-up or subscription.
- **Memory:** begin with local file-backed conversation and knowledge storage. Add embeddings/vector retrieval only after measuring RAM and disk use; do not add a hosted database or paid embedding service in the first milestone.
- **Security:** provider secrets stay server-side; local runtime binds to loopback by default; remote access requires authenticated gateway access. Prompts and retrieved documents are untrusted input. Agent tool execution remains separately allowlisted and authorization-gated.

### Hardware profile and deployment boundary

The initial target is a Windows 10 machine with 8 GB RAM and an older mobile CPU. The first local model must therefore be small and quantized; model download is deferred until disk space, network conditions, and exact model size are checked. The Render Free service remains a lightweight API/control plane and must not host local model weights or inference workloads.

### Delivery milestones

1. **Architecture and provider contracts:** define runtime interfaces, configuration, health checks, and no-paid-fallback policy.
2. **Local runtime proof of concept:** run a small GGUF model with llama.cpp on the operator PC; measure memory, response time, and stability before selecting a default model.
3. **Router integration:** add local and cloud adapters behind one interface; preserve existing NEXUS chat contract.
4. **Memory and retrieval:** add local knowledge indexing and source-aware retrieval.
5. **Agent integration:** expose model capabilities to approved NEXUS agents, retaining explicit target scope and human authorization for security actions.
6. **Hardening:** authentication, per-user/global quotas, audit logs, prompt-injection defenses, and tests.

### Initial configuration contract

- `NEXUS_LOCAL_ENABLED=false` until local runtime is installed and health-checked.
- `NEXUS_LOCAL_BASE_URL=http://127.0.0.1:8080/v1` for the local OpenAI-compatible endpoint.
- `NEXUS_LOCAL_MODEL` identifies the locally loaded model.
- `NEXUS_CLOUD_ENABLED=false` unless the operator explicitly enables the existing free cloud adapter.
- `NEXUS_ALLOW_PAID_MODELS=false` always by default.
- `NEXUS_MAX_CLOUD_SPEND_USD=0` by default; a positive cap requires explicit operator approval.

This document describes the target architecture only. It does not claim that a local model runtime has been installed, that inference has been tested, or that any production deployment has changed.
