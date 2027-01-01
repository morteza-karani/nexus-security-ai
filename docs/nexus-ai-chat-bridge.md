# NEXUS AI chat bridge

The `nexus.ai_chat_bridge` module translates NEXUS chat messages into the hybrid `ModelRouter` contract.

## Safety and routing

- Both providers are disabled by default.
- Local inference is instantiated only when `NEXUS_LOCAL_ENABLED=true` and is restricted by the existing loopback-only llama.cpp adapter.
- Cloud inference is instantiated only when `NEXUS_CLOUD_ENABLED=true`, requires `NEXUS_API_KEY`, and accepts only the official OpenRouter HTTPS endpoint.
- Cloud requests use the fixed `openrouter/free` router model. The runtime rejects paid and unknown-price providers.
- Provider calls run in a worker thread so synchronous adapters do not block the FastAPI event loop.
- The bridge does not log prompts, API keys, or provider response bodies on failure.

## Configuration

Defaults remain disabled:

```ini
NEXUS_LOCAL_ENABLED=false
NEXUS_LOCAL_BASE_URL=http://127.0.0.1:8080/v1
NEXUS_LOCAL_MODEL=local-model
NEXUS_CLOUD_ENABLED=false
NEXUS_CLOUD_BASE_URL=https://openrouter.ai/api/v1
NEXUS_API_KEY=
NEXUS_ALLOW_PAID_MODELS=false
NEXUS_MAX_CLOUD_SPEND_USD=0
```

## Integration boundary

This bridge is not yet connected to `/api/chat`. That route currently has its own provider selection and needs authentication plus a matching frontend token flow before replacement. Keep the bridge isolated until those controls are reviewed and tested. No provider is called by importing this module or constructing the router; network activity occurs only when `run_hybrid_chat` is invoked and an explicitly enabled provider is selected.
