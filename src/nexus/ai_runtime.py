"""NEXUS AI provider contracts and fail-closed local-first routing.

This milestone intentionally contains no model downloads, network client, API route,
or agent-tool execution. Concrete adapters can implement Provider after review.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence
import os
import time


@dataclass(frozen=True)
class ChatMessage:
    role: str
    content: str


@dataclass(frozen=True)
class ChatRequest:
    messages: Sequence[ChatMessage]
    task: str = "general"
    max_tokens: int = 512


@dataclass(frozen=True)
class ProviderInfo:
    name: str
    model: str
    price_class: str  # "free", "paid", or "unknown"


@dataclass(frozen=True)
class ChatResponse:
    content: str
    provider: ProviderInfo
    elapsed_seconds: float


class Provider(Protocol):
    info: ProviderInfo

    def health(self) -> bool:
        """Return True only when the provider is ready to serve requests."""

    def chat(self, request: ChatRequest) -> str:
        """Run inference and return assistant text."""


@dataclass(frozen=True)
class RuntimeConfig:
    local_enabled: bool = False
    cloud_enabled: bool = False
    allow_paid_models: bool = False
    max_cloud_spend_usd: float = 0.0

    @classmethod
    def from_env(cls) -> "RuntimeConfig":
        return cls(
            local_enabled=_env_bool("NEXUS_LOCAL_ENABLED", False),
            cloud_enabled=_env_bool("NEXUS_CLOUD_ENABLED", False),
            allow_paid_models=_env_bool("NEXUS_ALLOW_PAID_MODELS", False),
            max_cloud_spend_usd=_env_float("NEXUS_MAX_CLOUD_SPEND_USD", 0.0),
        )


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        parsed = float(value)
    except ValueError:
        return default
    return parsed if parsed >= 0 else default


class NoEligibleProvider(RuntimeError):
    """No explicitly enabled, healthy, policy-compliant provider is available."""


class ModelRouter:
    """Local-first router; never silently upgrades to a paid or unknown-price model."""

    def __init__(
        self,
        config: RuntimeConfig,
        *,
        local: Provider | None = None,
        cloud: Provider | None = None,
    ) -> None:
        self.config = config
        self.local = local
        self.cloud = cloud

    def _eligible(self, provider: Provider | None, *, cloud: bool) -> bool:
        if provider is None or not provider.health():
            return False
        if cloud:
            if not self.config.cloud_enabled:
                return False
            # Paid routes are deliberately unsupported in this first runtime milestone.
            if provider.info.price_class != "free":
                return False
        return True

    def select_provider(self) -> Provider:
        if self.config.local_enabled and self._eligible(self.local, cloud=False):
            return self.local  # type: ignore[return-value]
        if self._eligible(self.cloud, cloud=True):
            return self.cloud  # type: ignore[return-value]
        raise NoEligibleProvider(
            "No eligible provider: enable a healthy local runtime or explicitly "
            "configure a healthy zero-priced cloud route."
        )

    def chat(self, request: ChatRequest) -> ChatResponse:
        provider = self.select_provider()
        started = time.perf_counter()
        content = provider.chat(request)
        elapsed = max(0.0, time.perf_counter() - started)
        return ChatResponse(content, provider.info, elapsed)
