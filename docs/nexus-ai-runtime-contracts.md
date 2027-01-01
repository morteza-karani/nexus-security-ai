## NEXUS AI provider-contract milestone

The runtime-contract milestone adds `nexus.ai_runtime` with typed request /
response and provider metadata contracts plus a local-first router.

The optional `nexus.ai_local.LlamaCppHTTPProvider` adapter speaks the
OpenAI-compatible chat-completions API exposed by a llama.cpp server. It is
restricted to plain HTTP on localhost / loopback addresses, rejects redirects,
and uses bounded request timeouts. It does not start the server or download
model weights. The adapter is not enabled or wired into the application API
automatically.

Policy guarantees:
- Local inference is considered only when `NEXUS_LOCAL_ENABLED=true`.
- Cloud is considered only when `NEXUS_CLOUD_ENABLED=true`.
- Cloud providers must explicitly declare `price_class="free"`; paid and
  unknown-price routes are rejected, including when the paid-model flag is set.
- If no eligible healthy provider exists, the router raises
  `NoEligibleProvider` instead of silently choosing another route.
- `NEXUS_MAX_CLOUD_SPEND_USD` defaults to zero. Paid routing is not implemented
  in this milestone and requires a separately reviewed change.

Unit tests use mocked HTTP responses and fake providers; they do not require a
running llama.cpp process, model files, network access, or API keys. The
provider contracts are not yet connected to `/api/chat`; that integration
requires compatibility review and a separate change.
