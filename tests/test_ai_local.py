import json
import unittest
from unittest.mock import patch

from nexus.ai_local import LlamaCppHTTPProvider, LocalProviderError
from nexus.ai_runtime import ChatMessage, ChatRequest


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self.body


class LocalProviderTests(unittest.TestCase):
    def test_rejects_non_loopback_hosts(self):
        with self.assertRaises(ValueError):
            LlamaCppHTTPProvider("http://example.com:8080/v1")

    def test_rejects_https_to_keep_local_endpoint_contract_explicit(self):
        with self.assertRaises(ValueError):
            LlamaCppHTTPProvider("https://127.0.0.1:8080/v1")

    @patch("nexus.ai_local.build_opener")
    def test_health_checks_local_health_endpoint(self, build_opener):
        opener = build_opener.return_value
        opener.open.return_value = FakeResponse(b'{"status":"ok"}')
        provider = LlamaCppHTTPProvider()
        self.assertTrue(provider.health())
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8080/health")

    @patch("nexus.ai_local.build_opener")
    def test_chat_uses_openai_compatible_endpoint(self, build_opener):
        body = {"choices": [{"message": {"content": "hello from local"}}]}
        opener = build_opener.return_value
        opener.open.return_value = FakeResponse(json.dumps(body).encode())
        provider = LlamaCppHTTPProvider(model="tiny-local")
        request = ChatRequest([ChatMessage("user", "hello")], max_tokens=64)
        self.assertEqual(provider.chat(request), "hello from local")
        http_request = opener.open.call_args.args[0]
        self.assertEqual(http_request.full_url, "http://127.0.0.1:8080/v1/chat/completions")
        sent = json.loads(http_request.data.decode())
        self.assertEqual(sent["model"], "tiny-local")
        self.assertEqual(sent["max_tokens"], 64)
        self.assertFalse(sent["stream"])

    @patch("nexus.ai_local.build_opener")
    def test_missing_content_is_reported(self, build_opener):
        opener = build_opener.return_value
        opener.open.return_value = FakeResponse(b'{"choices":[]}')
        provider = LlamaCppHTTPProvider()
        with self.assertRaises(LocalProviderError):
            provider.chat(ChatRequest([ChatMessage("user", "hello")]))

    @patch("nexus.ai_local.build_opener")
    def test_health_failure_returns_false(self, build_opener):
        opener = build_opener.return_value
        opener.open.side_effect = OSError("connection refused")
        self.assertFalse(LlamaCppHTTPProvider().health())


if __name__ == "__main__":
    unittest.main()
