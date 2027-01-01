## NEXUS AI provider-contract milestone

The first runtime-contract milestone adds `nexus.ai_runtime` with typed
request/response and provider metadata contracts plus a local-first router.
Provider adapters are injected; this module does not make network requests,
download model weights, load native runtimes, or execute agent tools.

Policy guarantees:
- Local inference is considered only when `NEXUS_LOCAL_ENABLED=true`.
- Cloud is considered only when `NEXUS_CLOUD_ENABLED=true`.
- Cloud providers must explicitly declare `price_class="free"`; paid and
  unknown-price routes are rejected, including when the paid-model flag is set.
- If no eligible healthy provider exists, the router raises
  `NoEligibleProvider` instead of silently choosing another route.
- `NEXUS_MAX_CLOUD_SPEND_USD` defaults to zero. Paid routing is not implemented
  in this milestone and requires a separately reviewed change.

The provider contracts are not yet connected to `/api/chat`. That integration
will follow after adapter tests and compatibility review. The current milestone
uses fake providers in unit tests and requires no external service or API key.
