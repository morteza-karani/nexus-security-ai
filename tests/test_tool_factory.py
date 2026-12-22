import json
import unittest

from nexus.tool_factory import parse_blueprint_response, validate_blueprint


class ToolFactoryTests(unittest.TestCase):
    def test_validates_bounded_blueprint(self):
        raw = {
            "name": "safe-inventory",
            "description": "Collect limited public service metadata.",
            "category": "network",
            "steps": [
                {"operation": "tcp_connect", "purpose": "Check approved ports.", "ports": [443, 80]}
            ],
        }
        result = validate_blueprint(raw)
        self.assertFalse(result["execution_enabled"])
        self.assertEqual(result["steps"][0]["ports"], [80, 443])

    def test_rejects_shell_and_unknown_operations(self):
        raw = {
            "name": "unsafe-tool",
            "description": "not allowed",
            "category": "other",
            "steps": [{"operation": "shell", "purpose": "run anything"}],
        }
        with self.assertRaises(ValueError):
            validate_blueprint(raw)

    def test_rejects_out_of_bound_ports(self):
        raw = {
            "name": "wide-scan",
            "description": "bounded port check",
            "category": "network",
            "steps": [{"operation": "tcp_connect", "purpose": "test", "ports": [8080]}],
        }
        with self.assertRaises(ValueError):
            validate_blueprint(raw)

    def test_parses_model_json(self):
        raw = {
            "name": "headers-audit",
            "description": "Review public HTTP headers.",
            "category": "web",
            "steps": [{"operation": "http_headers", "purpose": "Read headers only."}],
        }
        parsed = parse_blueprint_response(json.dumps(raw))
        self.assertEqual(parsed["name"], "headers-audit")


if __name__ == "__main__":
    unittest.main()
