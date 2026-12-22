import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from nexus import hackerone_api


class HackerOneIntegrationTests(unittest.TestCase):
    def test_missing_credentials_are_reported_without_network_access(self):
        with patch.dict("os.environ", {"HACKERONE_USERNAME": "", "HACKERONE_API_TOKEN": ""}):
            with self.assertRaises(HTTPException) as caught:
                hackerone_api._credentials()
        self.assertEqual(caught.exception.status_code, 503)

    def test_program_list_is_normalized(self):
        payload = {"data": [{"id": "42", "attributes": {
            "handle": "sample-program", "name": "Sample Program", "state": "active",
            "offers_bounties": True,
        }}]}
        with patch.object(hackerone_api, "_get_all", new=AsyncMock(return_value=payload["data"])):
            result = asyncio.run(hackerone_api.programs())
        self.assertEqual(result["programs"][0]["handle"], "sample-program")
        self.assertEqual(result["programs"][0]["name"], "Sample Program")

    def test_scope_keeps_eligible_and_ineligible_assets_separate(self):
        payload = {"data": [
            {"id": "1", "attributes": {"asset_identifier": "app.example.com",
             "asset_type": "URL", "eligible_for_submission": True}},
            {"id": "2", "attributes": {"asset_identifier": "admin.example.com",
             "asset_type": "URL", "eligible_for_submission": False}},
        ]}
        with patch.object(hackerone_api, "_get_all", new=AsyncMock(side_effect=[payload["data"], []])), \
             patch.object(hackerone_api, "_get", new=AsyncMock(return_value={"data": {"attributes": {"policy": "Only test approved assets."}}})):
            result = asyncio.run(hackerone_api.program_scope("sample-program"))
        self.assertEqual(result["eligible_count"], 1)
        self.assertEqual(result["ineligible_count"], 1)
        self.assertTrue(result["assets"][0]["eligible"])
        self.assertFalse(result["assets"][1]["eligible"])


    def test_exact_eligible_host_is_required(self):
        scope = {"submission_state": "open", "assets": [
            {"asset_identifier": "https://app.example.com/", "eligible": True},
            {"asset_identifier": "*.example.com", "eligible": True},
            {"asset_identifier": "blocked.example.com", "eligible": False},
        ]}
        with patch.object(hackerone_api, "program_scope", new=AsyncMock(return_value=scope)):
            result = asyncio.run(hackerone_api.assert_eligible_host("sample-program", "app.example.com"))
            self.assertTrue(result["eligible"])
        with patch.object(hackerone_api, "program_scope", new=AsyncMock(return_value=scope)):
            with self.assertRaises(HTTPException) as caught:
                asyncio.run(hackerone_api.assert_eligible_host("sample-program", "sub.example.com"))
        self.assertEqual(caught.exception.status_code, 403)

    def test_invalid_program_handle_is_rejected(self):
        with self.assertRaises(HTTPException) as caught:
            asyncio.run(hackerone_api.program_scope("../other"))
        self.assertEqual(caught.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
