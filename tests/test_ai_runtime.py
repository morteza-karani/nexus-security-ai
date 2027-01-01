"""Policy tests for the NEXUS AI provider router; no network or model required."""
import unittest

from nexus.ai_runtime import (
    ChatMessage,
    ChatRequest,
    ModelRouter,
    NoEligibleProvider,
    ProviderInfo,
    RuntimeConfig,
)


class FakeProvider:
    def __init__(self, name, price_class="free", healthy=True):
        self.info = ProviderInfo(name, "test-model", price_class)
        self.healthy = healthy
        self.calls = 0

    def health(self):
        return self.healthy

    def chat(self, request):
        self.calls += 1
        return f"reply from {self.info.name}"


class RouterPolicyTests(unittest.TestCase):
    def setUp(self):
        self.request = ChatRequest([ChatMessage("user", "hello")])

    def test_local_is_preferred_when_enabled_and_healthy(self):
        local = FakeProvider("local")
        cloud = FakeProvider("cloud")
        router = ModelRouter(
            RuntimeConfig(local_enabled=True, cloud_enabled=True),
            local=local,
            cloud=cloud,
        )
        self.assertEqual(router.chat(self.request).provider.name, "local")
        self.assertEqual(local.calls, 1)
        self.assertEqual(cloud.calls, 0)

    def test_cloud_free_is_used_only_when_explicitly_enabled(self):
        cloud = FakeProvider("cloud")
        router = ModelRouter(RuntimeConfig(cloud_enabled=True), cloud=cloud)
        self.assertEqual(router.chat(self.request).provider.name, "cloud")

    def test_cloud_disabled_fails_closed(self):
        cloud = FakeProvider("cloud")
        router = ModelRouter(RuntimeConfig(cloud_enabled=False), cloud=cloud)
        with self.assertRaises(NoEligibleProvider):
            router.chat(self.request)
        self.assertEqual(cloud.calls, 0)

    def test_paid_cloud_is_never_selected_in_first_milestone(self):
        paid = FakeProvider("paid-cloud", price_class="paid")
        router = ModelRouter(
            RuntimeConfig(cloud_enabled=True, allow_paid_models=True, max_cloud_spend_usd=10),
            cloud=paid,
        )
        with self.assertRaises(NoEligibleProvider):
            router.chat(self.request)
        self.assertEqual(paid.calls, 0)

    def test_unknown_price_cloud_is_rejected(self):
        unknown = FakeProvider("unknown-cloud", price_class="unknown")
        router = ModelRouter(RuntimeConfig(cloud_enabled=True), cloud=unknown)
        with self.assertRaises(NoEligibleProvider):
            router.chat(self.request)

    def test_unhealthy_local_uses_enabled_free_cloud(self):
        local = FakeProvider("local", healthy=False)
        cloud = FakeProvider("cloud")
        router = ModelRouter(
            RuntimeConfig(local_enabled=True, cloud_enabled=True),
            local=local,
            cloud=cloud,
        )
        self.assertEqual(router.chat(self.request).provider.name, "cloud")

    def test_no_provider_returns_clear_unavailable_error(self):
        router = ModelRouter(RuntimeConfig())
        with self.assertRaisesRegex(NoEligibleProvider, "No eligible provider"):
            router.chat(self.request)


if __name__ == "__main__":
    unittest.main()
