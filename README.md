# NEXUS Security AI

A Persian-first, multi-agent assistant for **authorized security research and responsible disclosure**.

## Project status

**Milestone 1 — chat API and web interface.** The repository includes a responsive Persian RTL chat UI and a FastAPI backend. The backend supports OpenAI-compatible chat-completions providers configured through server-side environment variables. No provider credentials are stored in the browser or repository.

The app does not claim to perform live scans. Security testing tools are not connected yet.

## Run locally (Windows CMD)

Requires Python 3.11 or newer.

```cmd
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .
uvicorn nexus.api:app --reload
```

Open http://127.0.0.1:8000

## Configure an OpenAI-compatible model

Set these environment variables in the server environment (never in frontend JavaScript):

- `NEXUS_API_BASE_URL`: provider API base URL, without the trailing `/chat/completions` path.
- `NEXUS_API_KEY`: secret provider key.
- `NEXUS_MODEL`: exact model identifier supported by the provider.

Example for Windows CMD (values are placeholders; do not commit real keys):

```cmd
set NEXUS_API_BASE_URL=https://YOUR-PROVIDER.example/v1
set NEXUS_API_KEY=YOUR_SECRET_KEY
set NEXUS_MODEL=YOUR_MODEL_ID
uvicorn nexus.api:app --reload
```

If these values are absent, the chat API returns a clear configuration message instead of pretending an AI model is connected.

## Render deployment

The repository includes a free-plan Render Blueprint in `render.yaml`. Deploy it from the Render Dashboard and add the three provider environment variables only after choosing a compatible provider. Free service availability and provider access depend on their current terms and quotas.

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
