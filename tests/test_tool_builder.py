import tempfile
import unittest
from pathlib import Path

from agent.tool_builder import build_manifest, build_tool_request, load_registry, save_manifest, validate_manifest


class ToolBuilderTests(unittest.TestCase):
    def test_builds_non_runnable_manifest(self):
        request = build_tool_request("nmap-basic", "nmap", "network")
        self.assertFalse(request["execution_enabled"])
        self.assertEqual(request["manifest"]["readiness"], "adapter_required")
        self.assertIsNone(request["manifest"]["adapter_id"])

    def test_rejects_command_or_path_as_executable(self):
        with self.assertRaises(ValueError):
            build_manifest("bad-tool", "/bin/sh; id")

    def test_manifest_round_trip(self):
        manifest = build_manifest("sample-tool", "sample-tool", "other")
        self.assertEqual(validate_manifest(manifest), [])
        with tempfile.TemporaryDirectory() as directory:
            saved = save_manifest(manifest, directory)
            self.assertTrue(saved.exists())
            registry = load_registry(directory)
            self.assertEqual(len(registry), 1)
            self.assertTrue(registry[0]["valid"])
            self.assertFalse(registry[0]["installed"])


if __name__ == "__main__":
    unittest.main()
