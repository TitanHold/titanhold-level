"""Validate tools/mock_level_api.py payloads against Level.io API v2 contract schemas.

Uses locally fetched api/schema/level-v2-rest-api.json when present (via
api/schema/Update-OpenApiSpec.ps1), and falls back to a minimal synthetic
contract schema fixture so offline tests pass without vendoring vendor specs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import sys
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import mock_level_api  # noqa: E402


def _resolve_schema(spec: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/components/schemas/"), f"Unsupported $ref: {ref}"
        name = ref.split("/")[-1]
        return spec["components"]["schemas"][name]
    return schema


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return (isinstance(value, (int, float)) and not isinstance(value, bool))
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    raise AssertionError(f"Unsupported JSON Schema type: {expected_type}")


def validate_against_schema(
    spec: dict[str, Any], value: Any, schema: dict[str, Any], path: str = "$"
) -> None:
    resolved = _resolve_schema(spec, schema)

    if "oneOf" in resolved:
        errors: list[str] = []
        for idx, branch in enumerate(resolved["oneOf"]):
            try:
                validate_against_schema(spec, value, branch, f"{path}.oneOf[{idx}]")
                return
            except AssertionError as exc:
                errors.append(str(exc))
        raise AssertionError(f"{path}: value did not match any oneOf branch: {errors}")

    expected = resolved.get("type")
    if expected is not None:
        allowed = expected if isinstance(expected, list) else [expected]
        if not any(_matches_type(value, t) for t in allowed):
            raise AssertionError(
                f"{path}: expected type {allowed}, got {type(value).__name__} ({value!r})"
            )

    if "enum" in resolved and value not in resolved["enum"]:
        raise AssertionError(f"{path}: {value!r} not in enum {resolved['enum']}")

    if isinstance(value, dict):
        for req_key in resolved.get("required", []):
            if req_key not in value:
                raise AssertionError(f"{path}: missing required key '{req_key}'")
        for prop_key, prop_schema in resolved.get("properties", {}).items():
            if prop_key in value:
                validate_against_schema(spec, value[prop_key], prop_schema, f"{path}.{prop_key}")

    if isinstance(value, list) and "items" in resolved:
        for idx, item in enumerate(value):
            validate_against_schema(spec, item, resolved["items"], f"{path}[{idx}]")


LOCAL_SPEC_PATH = ROOT / "api" / "schema" / "level-v2-rest-api.json"

# Minimal original synthetic contract fixture used when the gitignored vendor
# OpenAPI spec has not been fetched locally via api/schema/Update-OpenApiSpec.ps1.
SYNTHETIC_CONTRACT_SCHEMA: dict[str, Any] = {
    "components": {
        "schemas": {
            "alert": {
                "type": "object",
                "required": [
                    "id",
                    "device_id",
                    "device_hostname",
                    "name",
                    "severity",
                    "is_resolved",
                    "started_at",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "device_id": {"type": "string"},
                    "device_hostname": {"type": "string"},
                    "name": {"type": "string"},
                    "description": {"type": ["string", "null"]},
                    "payload": {"type": ["string", "null"]},
                    "severity": {"type": "string", "enum": ["info", "warning", "critical"]},
                    "is_resolved": {"type": "boolean"},
                    "started_at": {"type": "string"},
                    "resolved_at": {"type": ["string", "null"]},
                },
            },
            "update": {
                "type": "object",
                "required": [
                    "id",
                    "device_id",
                    "device_hostname",
                    "name",
                    "category",
                    "is_available",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "device_id": {"type": "string"},
                    "device_hostname": {"type": "string"},
                    "name": {"type": "string"},
                    "description": {"type": ["string", "null"]},
                    "category": {"type": "string"},
                    "version": {"type": ["string", "null"]},
                    "size": {"type": ["integer", "null"]},
                    "kb_ids": {"type": "array", "items": {"type": "string"}},
                    "is_available": {"type": "boolean"},
                    "error": {"type": ["string", "null"]},
                    "published_on": {"type": ["string", "null"]},
                    "installed_on": {"type": ["string", "null"]},
                },
            },
            "automation_webhook": {
                "type": "object",
                "required": [
                    "id",
                    "name",
                    "automation_id",
                    "automation_name",
                    "url",
                    "requires_authorization_header",
                    "parameters",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "name": {"type": "string"},
                    "automation_id": {"type": "string"},
                    "automation_name": {"type": "string"},
                    "automation_description": {"type": ["string", "null"]},
                    "group_id": {"type": ["string", "null"]},
                    "group_name": {"type": ["string", "null"]},
                    "url": {"type": "string"},
                    "requires_authorization_header": {"type": "boolean"},
                    "parameters": {"type": "array", "items": {"type": "string"}},
                },
            },
            "tag": {
                "type": "object",
                "required": ["id", "name", "device_count"],
                "properties": {
                    "id": {"type": "string"},
                    "name": {"type": "string"},
                    "device_count": {"type": "integer"},
                },
            },
            "alert_webhook_event": {
                "type": "object",
                "required": ["event_type", "event_id", "occurred_at", "data"],
                "properties": {
                    "event_type": {"type": "string", "enum": ["alert_active", "alert_resolved"]},
                    "event_id": {"type": "string"},
                    "occurred_at": {"type": "string"},
                    "data": {"$ref": "#/components/schemas/alert"},
                },
            },
        }
    }
}


class TestMockLevelApiSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if LOCAL_SPEC_PATH.is_file():
            cls.spec = json.loads(LOCAL_SPEC_PATH.read_text(encoding="utf-8"))
        else:
            cls.spec = SYNTHETIC_CONTRACT_SCHEMA
        cls.state = mock_level_api.MockLevelState(
            mock_level_api.DEFAULT_RW_KEY,
            mock_level_api.DEFAULT_RO_KEY,
            mock_level_api.DEFAULT_WEBHOOK_SECRET,
        )
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), mock_level_api._make_handler(cls.state)
        )
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        self._post("/_mock/reset")

    def _get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
        req = urllib.request.Request(f"{self.base}{path}", headers=headers or {}, method="GET")
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _post(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
        req = urllib.request.Request(f"{self.base}{path}", headers=headers or {}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)

    def test_alerts_match_openapi_and_filter(self) -> None:
        rw_hdr = {"Authorization": mock_level_api.DEFAULT_RW_KEY}
        alert_schema = self.spec["components"]["schemas"]["alert"]

        status, body = self._get("/v2/alerts", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["data"]), 2)
        for item in body["data"]:
            validate_against_schema(self.spec, item, alert_schema, "$.alert")

        status, active = self._get("/v2/alerts?status=active", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual([a["id"] for a in active["data"]], ["alt_001"])
        self.assertFalse(active["data"][0]["is_resolved"])

        status, resolved = self._get("/v2/alerts?status=resolved", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual([a["id"] for a in resolved["data"]], ["alt_002"])
        self.assertTrue(resolved["data"][0]["is_resolved"])

        status, after_resolve = self._post("/v2/alerts/alt_001/resolve", headers=rw_hdr)
        self.assertEqual(status, 200)
        validate_against_schema(self.spec, after_resolve, alert_schema, "$.resolved_alert")
        self.assertTrue(after_resolve["is_resolved"])
        self.assertIsNotNone(after_resolve["resolved_at"])

    def test_updates_match_openapi_and_filter(self) -> None:
        rw_hdr = {"Authorization": mock_level_api.DEFAULT_RW_KEY}
        update_schema = self.spec["components"]["schemas"]["update"]

        status, body = self._get("/v2/updates", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["data"]), 2)
        for item in body["data"]:
            validate_against_schema(self.spec, item, update_schema, "$.update")

        status, avail = self._get("/v2/updates?status=available", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual([u["id"] for u in avail["data"]], ["upd_001"])
        self.assertTrue(avail["data"][0]["is_available"])

        status, inst = self._get("/v2/updates?status=installed", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual([u["id"] for u in inst["data"]], ["upd_002"])
        self.assertFalse(inst["data"][0]["is_available"])

    def test_webhooks_match_openapi(self) -> None:
        rw_hdr = {"Authorization": mock_level_api.DEFAULT_RW_KEY}
        wh_schema = self.spec["components"]["schemas"]["automation_webhook"]

        status, body = self._get("/v2/automations/webhooks", headers=rw_hdr)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["data"]), 2)
        for item in body["data"]:
            validate_against_schema(self.spec, item, wh_schema, "$.automation_webhook")
            self.assertNotIn("token", item)
            self.assertNotIn("_token", item)
            self.assertTrue(item["url"].startswith(f"http://127.0.0.1:{self.port}/v2/automations/webhooks/"))

    def test_tags_match_openapi_with_device_count(self) -> None:
        rw_hdr = {"Authorization": mock_level_api.DEFAULT_RW_KEY}
        tag_schema = self.spec["components"]["schemas"]["tag"]

        status, body = self._get("/v2/tags", headers=rw_hdr)
        self.assertEqual(status, 200)
        counts = {t["id"]: t["device_count"] for t in body["data"]}
        for item in body["data"]:
            validate_against_schema(self.spec, item, tag_schema, "$.tag")
        self.assertEqual(counts, {"tag_001": 2, "tag_002": 1})

    def test_sample_webhook_event_matches_openapi_and_hmac(self) -> None:
        event_schema = self.spec["components"]["schemas"]["alert_webhook_event"]
        status, sample = self._get("/_mock/sample-webhook")
        self.assertEqual(status, 200)

        raw_payload = sample["payload"].encode("utf-8")
        expected_sig = "sha256=" + hmac.new(
            mock_level_api.DEFAULT_WEBHOOK_SECRET.encode("utf-8"),
            raw_payload,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(sample["signature_header"], expected_sig)

        parsed_event = json.loads(sample["payload"])
        validate_against_schema(self.spec, parsed_event, event_schema, "$.alert_webhook_event")

    def test_mock_self_test_passes(self) -> None:
        self.assertEqual(mock_level_api.run_self_test(), 0)


if __name__ == "__main__":
    unittest.main()
