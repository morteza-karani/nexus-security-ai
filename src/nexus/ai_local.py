"""Loopback-only adapter for llama.cpp's OpenAI-compatible HTTP server.

No server is started and no model is downloaded by importing this module.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from nexus.ai_runtime import ChatRequest, ProviderInfo


class LocalProviderError(RuntimeError):
    """The local inference endpoint is unavailable or returned invalid data."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_loopback_host(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        # Reject arbitrary hostnames: resolving them here would introduce DNS rebinding.
        return False


class LlamaCppHTTPProvider:
    """Talk to a llama.cpp server bound to loopback using /health and /v1/chat/completions."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080/v1",
        model: str = "local-model",
        timeout_seconds: float = 8.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if parsed.scheme != "http" or not parsed.hostname or not _is_loopback_host(parsed.hostname):
            raise ValueError("Local inference URL must use plain HTTP on localhost/loopback only.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Credentials, query strings, and fragments are not allowed in local URL.")
        if not 0 < timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be between 0 and 60.")
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.info = ProviderInfo("llama.cpp", model, "free")
        self._opener = build_opener(_NoRedirect)

    def _request(self, path: str, *, payload: dict | None = None) -> dict | None:
        url = self.base_url.rsplit("/v1", 1)[0] + path if path.startswith("/") else self.base_url + path
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method="GET" if data is None else "POST")
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                raw = response.read()
            if not raw:
                return None
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise LocalProviderError("Local provider returned a non-object JSON response.")
            return parsed
        except (OSError, URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            raise LocalProviderError(f"Local provider request failed: {exc}") from exc

    def health(self) -> bool:
        try:
            self._request("/health")
            return True
        except LocalProviderError:
            return False

    def chat(self, request: ChatRequest) -> str:
        payload = {
            "model": self.info.model,
            "messages": [{"role": item.role, "content": item.content} for item in request.messages],
            "max_tokens": request.max_tokens,
            "stream": False,
        }
        result = self._request("/v1/chat/completions", payload=payload)
        try:
            content = result["choices"][0]["message"]["content"]  # type: ignore[index]
        except (TypeError, KeyError, IndexError) as exc:
            raise LocalProviderError("Local provider response is missing assistant content.") from exc
        if not isinstance(content, str):
            raise LocalProviderError("Local provider assistant content is not text.")
        return content
