"""Opt-in bridge from NEXUS chat messages to the hybrid model router.

This module is intentionally not wired into the production /api/chat route yet.
It can be integrated after the API authentication/UI contract is hardened.
"""
from __future__ import annotations

import asyncio
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from nexus.ai_local import LlamaCppHTTPProvider
from nexus.ai_runtime import (
    ChatMessage,
    ChatRequest,
    ModelRouter,
    ProviderInfo,
    RuntimeConfig,
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class OpenRouterFreeProvider:
    """Explicitly free-only OpenRouter adapter; no paid model IDs are accepted."""

    def __init__(self, api_key: str, *, base_url: str, timeout_seconds: float = 30.0) -> None:
        parsed = urlsplit(base_url)
        if (parsed.scheme != "https" or parsed.hostname != "openrouter.ai"
                or parsed.path not in ("", "/api/v1") or parsed.username
                or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("Cloud endpoint must be the official OpenRouter HTTPS API without credentials or URL extras.")
        if not api_key.strip():
            raise ValueError("OpenRouter API key is required when the free cloud route is enabled.")
        if not 0 < timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be between 0 and 60.")
        self.base_url = "https://openrouter.ai/api/v1"
        self.api_key = api_key.strip()
        self.timeout_seconds = timeout_seconds
        self.info = ProviderInfo("OpenRouter Free Router", "openrouter/free", "free")
        self._opener = build_opener(_NoRedirect)

    def health(self) -> bool:
        # Do not make a billable or network probe just to select a provider.
        # Availability is established by the bounded chat request itself.
        return True

    def chat(self, request: ChatRequest) -> str:
        payload = {
            "model": "openrouter/free",
            "messages": [{"role": item.role, "content": item.content} for item in request.messages],
            "max_tokens": min(max(int(request.max_tokens), 1), 3000),
            "stream": False,
        }
        http_request = Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with self._opener.open(http_request, timeout=self.timeout_seconds) as response:
                result = json.loads(response.read(1_000_000).decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            raise RuntimeError("OpenRouter free route request failed.") from exc
        try:
            content = result["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError("OpenRouter returned no assistant content.") from exc
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("OpenRouter returned empty assistant content.")
        return content


def build_chat_router() -> ModelRouter:
    """Build only explicitly enabled providers; defaults remain fully disabled."""
    config = RuntimeConfig.from_env()
    local = None
    cloud = None
    if config.local_enabled:
        local = LlamaCppHTTPProvider(
            base_url=os.getenv("NEXUS_LOCAL_BASE_URL", "http://127.0.0.1:8080/v1"),
            model=os.getenv("NEXUS_LOCAL_MODEL", "local-model"),
        )
    if config.cloud_enabled:
        cloud = OpenRouterFreeProvider(
            os.getenv("NEXUS_API_KEY", ""),
            base_url=os.getenv("NEXUS_CLOUD_BASE_URL", "https://openrouter.ai/api/v1"),
        )
    return ModelRouter(config, local=local, cloud=cloud)


async def run_hybrid_chat(messages: list[dict[str, str]], *, max_tokens: int = 512) -> dict[str, object]:
    """Run synchronous provider adapters off the event loop and return safe metadata."""
    chat_messages = [ChatMessage(role=item["role"], content=item["content"]) for item in messages]
    request = ChatRequest(messages=chat_messages, max_tokens=min(max(int(max_tokens), 1), 3000))
    router = build_chat_router()
    response = await asyncio.to_thread(router.chat, request)
    return {
        "reply": response.content,
        "provider": response.provider.name,
        "model": response.provider.model,
        "elapsed_seconds": response.elapsed_seconds,
    }
