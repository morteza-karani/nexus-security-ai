import unittest
from unittest.mock import patch

from nexus.ai_chat_bridge import OpenRouterFreeProvider, build_chat_router
from nexus.ai_runtime import NoEligibleProvider


class ChatBridgeConfigTests(unittest.TestCase):
    @patch.dict("os.environ", {}, clear=True)
    def test_providers_are_disabled_by_default(self):
        router = build_chat_router()
        with self.assertRaises(NoEligibleProvider):
            router.select_provider()

    def test_cloud_endpoint_must_be_official_https(self):
        with self.assertRaises(ValueError):
            OpenRouterFreeProvider("test-key", base_url="http://openrouter.ai/api/v1")
        with self.assertRaises(ValueError):
            OpenRouterFreeProvider("test-key", base_url="https://example.com/api/v1")
        with self.assertRaises(ValueError):
            OpenRouterFreeProvider("test-key", base_url="https://user:pass@openrouter.ai/api/v1")
        with self.assertRaises(ValueError):
            OpenRouterFreeProvider("test-key", base_url="https://openrouter.ai/api/v1?redirect=1")

    def test_cloud_requires_key_when_explicitly_enabled(self):
        with patch.dict("os.environ", {"NEXUS_CLOUD_ENABLED": "true"}, clear=True):
            with self.assertRaises(ValueError):
                build_chat_router()

    def test_cloud_route_is_marked_free_and_uses_fixed_router_model(self):
        provider = OpenRouterFreeProvider(
            "test-key", base_url="https://openrouter.ai/api/v1"
        )
        self.assertEqual(provider.info.price_class, "free")
        self.assertEqual(provider.info.model, "openrouter/free")
        self.assertIsNotNone(provider._opener)


if __name__ == "__main__":
    unittest.main()
