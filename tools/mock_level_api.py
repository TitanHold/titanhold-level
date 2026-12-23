#!/usr/bin/env python3
"""Offline loopback mock server implementing Level.io Public REST API v2 (stdlib only).

Implements all 21 OpenAPI v2 paths / 36 operations from api/schema/level-v2-rest-api.json
plus /_mock/* control routes for deterministic offline testing. Strictly binds to 127.0.0.1.
Never stores or exposes raw Authorization header values in request telemetry.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_RW_KEY = "your_mock_rw_key"
DEFAULT_RO_KEY = "your_mock_ro_key"
DEFAULT_WEBHOOK_SECRET = "test-mock-webhook-secret"
SYNTHETIC_RECOVERY_KEY = "000000-000000-000000-000000-000000-000000-000000-000000"


def _iso_utc(delta_days: int = 0, delta_hours: int = 0) -> str:
    ts = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=delta_days, hours=delta_hours)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _parse_iso(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _http_date_offset(offset_sec: int) -> str:
    target = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=offset_sec)
    return target.strftime("%a, %d %b %Y %H:%M:%S GMT")


def _build_seed_state() -> dict[str, Any]:
    now_iso = _iso_utc()
    stale_iso = _iso_utc(delta_days=-60)
    boot_iso = _iso_utc(delta_days=-3)
    return {
        "next_id": 100,
        "groups": [
            {"id": "grp_001", "parent_id": None, "name": "Root Office"},
            {"id": "grp_002", "parent_id": "grp_001", "name": "Workstations"},
        ],
        "tags": [
            {"id": "tag_001", "name": "managed-windows"},
            {"id": "tag_002", "name": "script-allow"},
        ],
        "devices": [
            {
                "id": "dev_001",
                "hostname": "mock-ws-01",
                "nickname": "Front Desk PC",
                "notes": "Seeded online workstation",
                "role": "workstation",
                "group_id": "grp_002",
                "tags": ["managed-windows", "script-allow"],
                "flag": None,
                "maintenance_mode": False,
                "online": True,
                "serial_number": "MOCK-SN-0001",
                "last_seen_at": now_iso,
                "last_boot_at": boot_iso,
                "first_seen_at": _iso_utc(delta_days=-120),
                "_includes": {
                    "operating_system": {"name": "Windows 11 Pro", "version": "24H2", "architecture": "64-bit"},
                    "cpus": [{"model": "Mock CPU x64", "cores": 8}],
                    "memory": {"total_bytes": 17179869184},
                    "disks": [{"device": "C:", "size_bytes": 512000000000}],
                    "recovery_keys": [{"volume": "C:", "recovery_key": SYNTHETIC_RECOVERY_KEY}],
                    "network_interfaces": [{"name": "Ethernet", "ip_address": "192.0.2.10"}],
                    "motherboard": {"manufacturer": "MockCorp", "model": "Board-1"},
                    "security": {"bitlocker_enabled": True, "firewall_enabled": True},
                },
            },
            {
                "id": "dev_002",
                "hostname": "mock-ws-stale",
                "nickname": "Spare Laptop",
                "notes": "Seeded stale offline workstation",
                "role": "workstation",
                "group_id": "grp_002",
                "tags": ["managed-windows"],
                "flag": None,
                "maintenance_mode": False,
                "online": False,
                "serial_number": "MOCK-SN-0002",
                "last_seen_at": stale_iso,
                "last_boot_at": stale_iso,
                "first_seen_at": _iso_utc(delta_days=-200),
                "_includes": {
                    "operating_system": {"name": "Windows 11 Pro", "version": "23H2", "architecture": "64-bit"},
                    "cpus": [{"model": "Mock CPU x64", "cores": 4}],
                    "memory": {"total_bytes": 8589934592},
                    "disks": [{"device": "C:", "size_bytes": 256000000000}],
                    "recovery_keys": [{"volume": "C:", "recovery_key": SYNTHETIC_RECOVERY_KEY}],
                    "network_interfaces": [{"name": "Wi-Fi", "ip_address": "192.0.2.11"}],
                    "motherboard": {"manufacturer": "MockCorp", "model": "Board-2"},
                    "security": {"bitlocker_enabled": True, "firewall_enabled": True},
                },
            },
            {
                "id": "dev_003",
                "hostname": "mock-srv-01",
                "nickname": "Lab Server",
                "notes": "Seeded ungrouped online server",
                "role": "server",
                "group_id": None,
                "tags": [],
                "flag": None,
                "maintenance_mode": False,
                "online": True,
                "serial_number": "MOCK-SN-0003",
                "last_seen_at": now_iso,
                "last_boot_at": boot_iso,
                "first_seen_at": _iso_utc(delta_days=-90),
                "_includes": {
                    "operating_system": {"name": "Windows Server 2025", "version": "24H2", "architecture": "64-bit"},
                    "cpus": [{"model": "Mock Xeon", "cores": 16}],
                    "memory": {"total_bytes": 68719476736},
                    "disks": [{"device": "C:", "size_bytes": 1000000000000}],
                    "recovery_keys": [],
                    "network_interfaces": [{"name": "Ethernet", "ip_address": "192.0.2.20"}],
                    "motherboard": {"manufacturer": "MockCorp", "model": "ServerBoard-1"},
                    "security": {"bitlocker_enabled": False, "firewall_enabled": True},
                },
            },
        ],
        "alerts": [
            {
                "id": "alt_001",
                "device_id": "dev_001",
                "device_hostname": "mock-ws-01",
                "name": "High Disk Utilization",
                "description": "Disk free < 10.0%",
                "payload": "8.42% (43.1 GB) remaining",
                "severity": "warning",
                "is_resolved": False,
                "started_at": _iso_utc(delta_hours=-2),
                "resolved_at": None,
            },
            {
                "id": "alt_002",
                "device_id": "dev_003",
                "device_hostname": "mock-srv-01",
                "name": "Service Stopped",
                "description": "Critical Windows service is stopped",
                "payload": "Service: Spooler",
                "severity": "critical",
                "is_resolved": True,
                "started_at": _iso_utc(delta_days=-2),
                "resolved_at": _iso_utc(delta_days=-1),
            },
        ],
        "activities": [
            {
                "id": "act_001",
                "event_type": "device.updated",
                "category": "device",
                "created_at": _iso_utc(delta_hours=-1),
                "source": {"type": "user", "id": "usr_001", "name": "Mock Admin"},
                "context": {"type": "device", "id": "dev_001", "name": "mock-ws-01"},
                "target": {"type": "device", "id": "dev_001", "name": "mock-ws-01"},
                "related": None,
                "details": {"changes": [{"field": "nickname", "from": "PC-1", "to": "Front Desk PC"}]},
            },
            {
                "id": "act_002",
                "event_type": "tag.applied",
                "category": "tag",
                "created_at": _iso_utc(delta_days=-1),
                "source": {"type": "api_key", "id": "key_001", "name": "Mock Key"},
                "context": {"type": "tag", "id": "tag_001", "name": "managed-windows"},
                "target": {"type": "device", "id": "dev_001", "name": "mock-ws-01"},
                "related": {"type": "tag", "id": "tag_001", "name": "managed-windows"},
                "details": None,
            },
            {
                "id": "act_003",
                "event_type": "automation.completed",
                "category": "automation_run",
                "created_at": _iso_utc(delta_days=-3),
                "source": {"type": "automation", "id": "aut_001", "name": "Mock Onboarding"},
                "context": {"type": "automation", "id": "aut_001", "name": "Mock Onboarding"},
                "target": {"type": "device", "id": "dev_002", "name": "mock-ws-stale"},
                "related": None,
                "details": {"status": "completed"},
            },
        ],
        "updates": [
            {
                "id": "upd_001",
                "device_id": "dev_001",
                "device_hostname": "mock-ws-01",
                "name": "KB5000001 Cumulative Security Update (Mock)",
                "description": "Mock cumulative security update for offline testing.",
                "category": "security",
                "version": "1.0.0",
                "size": 12345678,
                "kb_ids": ["KB5000001"],
                "is_available": True,
                "error": None,
                "published_on": _iso_utc(delta_days=-1),
                "installed_on": None,
            },
            {
                "id": "upd_002",
                "device_id": "dev_003",
                "device_hostname": "mock-srv-01",
                "name": "Mock NIC Driver Update 1.2.3",
                "description": "Mock network adapter driver update.",
                "category": "driver",
                "version": "1.2.3",
                "size": 2345678,
                "kb_ids": [],
                "is_available": False,
                "error": None,
                "published_on": _iso_utc(delta_days=-14),
                "installed_on": _iso_utc(delta_days=-7),
            },
        ],
        "automations": [
            {"id": "aut_001", "name": "Mock Onboarding Pipeline", "enabled": True},
            {"id": "aut_002", "name": "Mock Wake-on-LAN Relay", "enabled": True},
        ],
        "automation_runs": {
            "run_001": {
                "id": "run_001",
                "automation_id": "aut_001",
                "device_id": "dev_001",
                "status": "completed",
                "created_at": _iso_utc(delta_hours=-4),
                "steps": [
                    {"name": "Inventory Device", "status": "completed", "output": "{\"ok\":true}"},
                ],
            }
        },
        "webhooks": [
            {
                "id": "wh_open",
                "name": "Open Wake-on-LAN Webhook",
                "_token": "mock-open-hook",
                "automation_id": "aut_002",
                "automation_name": "Mock Wake-on-LAN Relay",
                "automation_description": "Sends Wake-on-LAN magic packet.",
                "group_id": None,
                "group_name": None,
                "requires_authorization_header": False,
                "parameters": ["MacAddress", "TargetCidr"],
            },
            {
                "id": "wh_auth",
                "name": "Authenticated Onboarding Webhook",
                "_token": "mock-auth-hook",
                "automation_id": "aut_001",
                "automation_name": "Mock Onboarding Pipeline",
                "automation_description": "Runs endpoint onboarding tasks.",
                "group_id": "grp_001",
                "group_name": "Root Office",
                "requires_authorization_header": True,
                "parameters": ["Reason"],
            },
        ],
        "custom_fields": [
            {"id": "cf_001", "name": "Maintenance Mode", "reference": "cf_maintenance_mode", "admin_only": False},
            {"id": "cf_002", "name": "Deployment Token", "reference": "cf_deployment_token", "admin_only": True},
        ],
        "custom_field_values": [
            {
                "custom_field_id": "cf_001",
                "custom_field_name": "Maintenance Mode",
                "assigned_to_id": None,
                "value": "false",
            },
            {
                "custom_field_id": "cf_001",
                "custom_field_name": "Maintenance Mode",
                "assigned_to_id": "dev_001",
                "value": "true",
            },
        ],
    }


class MockLevelState:
    def __init__(
        self,
        rw_key: str,
        ro_key: str,
        webhook_secret: str,
        ro_blocks_recovery_keys: bool = False,
    ) -> None:
        self.rw_key = rw_key
        self.ro_key = ro_key
        self.webhook_secret = webhook_secret
        self.ro_blocks_recovery_keys = ro_blocks_recovery_keys
        self.lock = threading.Lock()
        self.data = _build_seed_state()
        self.faults: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []

    def reset(self) -> None:
        with self.lock:
            self.data = _build_seed_state()
            self.faults.clear()
            self.requests.clear()

    def alloc_id(self, prefix: str) -> str:
        self.data["next_id"] += 1
        return f"{prefix}_{self.data['next_id']}"

    def pop_fault(self) -> dict[str, Any] | None:
        if self.faults:
            return self.faults.pop(0)
        return None

    def record_request(self, entry: dict[str, Any]) -> None:
        self.requests.append(entry)
        if len(self.requests) > 500:
            del self.requests[:-500]

    def classify_auth(self, header_value: str | None) -> tuple[str, str]:
        if header_value is None or header_value.strip() == "":
            return ("none", "none")
        trimmed = header_value.strip()
        if trimmed.lower().startswith("bearer "):
            return ("bearer", "invalid")
        trimmed_bytes = trimmed.encode("utf-8", errors="surrogatepass")
        if hmac.compare_digest(trimmed_bytes, self.rw_key.encode("utf-8")):
            return ("raw", "rw")
        if hmac.compare_digest(trimmed_bytes, self.ro_key.encode("utf-8")):
            return ("raw", "ro")
        return ("raw", "invalid")

    def group_descendants(self, root_id: str) -> set[str]:
        found = {root_id}
        changed = True
        while changed:
            changed = False
            for grp in self.data["groups"]:
                if grp["parent_id"] in found and grp["id"] not in found:
                    found.add(grp["id"])
                    changed = True
        return found

    def serialize_group(self, grp: dict[str, Any]) -> dict[str, Any]:
        gid = grp["id"]
        child_ids = [g["id"] for g in self.data["groups"] if g["parent_id"] == gid]
        direct_count = sum(1 for d in self.data["devices"] if d["group_id"] == gid)
        desc_ids = self.group_descendants(gid)
        desc_count = sum(1 for d in self.data["devices"] if d["group_id"] in desc_ids)
        return {
            "id": gid,
            "parent_id": grp["parent_id"],
            "child_ids": child_ids,
            "name": grp["name"],
            "device_count": direct_count,
            "descendent_device_count": desc_count,
        }

    def serialize_device(self, dev: dict[str, Any], query: dict[str, list[str]], auth_role: str) -> dict[str, Any]:
        out = {k: copy.deepcopy(v) for k, v in dev.items() if k != "_includes"}
        inc = dev.get("_includes", {})
        for field in (
            "operating_system",
            "cpus",
            "memory",
            "disks",
            "recovery_keys",
            "network_interfaces",
            "motherboard",
            "security",
        ):
            qval = (query.get(f"include_{field}", [""])[0]).lower()
            if qval == "true":
                if field == "recovery_keys" and self.ro_blocks_recovery_keys and auth_role == "ro":
                    continue
                out[field] = copy.deepcopy(inc.get(field, []))
        return out

    def serialize_tag(self, tag: dict[str, Any]) -> dict[str, Any]:
        count = sum(1 for d in self.data["devices"] if tag["name"] in d["tags"])
        return {
            "id": tag["id"],
            "name": tag["name"],
            "device_count": count,
        }

    def serialize_webhook(self, wh: dict[str, Any], port: int) -> dict[str, Any]:
        return {
            "id": wh["id"],
            "name": wh["name"],
            "automation_id": wh["automation_id"],
            "automation_name": wh["automation_name"],
            "automation_description": wh.get("automation_description"),
            "group_id": wh.get("group_id"),
            "group_name": wh.get("group_name"),
            "url": f"http://127.0.0.1:{port}/v2/automations/webhooks/{wh['_token']}",
            "requires_authorization_header": bool(wh["requires_authorization_header"]),
            "parameters": copy.deepcopy(wh["parameters"]),
        }

    def paginate(self, items: list[dict[str, Any]], query: dict[str, list[str]]) -> dict[str, Any]:
        raw_limit = query.get("limit", ["20"])[0]
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = 20
        limit = max(1, min(limit, 100))

        starting_after = query.get("starting_after", [None])[0]
        ending_before = query.get("ending_before", [None])[0]

        if starting_after:
            idx = next((i for i, item in enumerate(items) if item["id"] == starting_after), -1)
            sliced = items[idx + 1 :] if idx >= 0 else []
            page = sliced[:limit]
            has_more = len(sliced) > limit
        elif ending_before:
            idx = next((i for i, item in enumerate(items) if item["id"] == ending_before), -1)
            sliced = items[:idx] if idx >= 0 else []
            page = sliced[-limit:] if limit > 0 else []
            has_more = len(sliced) > limit
        else:
            page = items[:limit]
            has_more = len(items) > limit

        return {"data": page, "has_more": has_more}


MAX_BODY_BYTES = 1 * 1024 * 1024


def _sanitize_telemetry_path(path: str) -> str:
    return re.sub(r"(/v2/automations/webhooks/)[^/]+", r"\1{token}", path)


def _is_loopback_host_header(host_header: str | None) -> bool:
    if not host_header:
        return True
    raw = host_header.strip().lower()
    if raw.startswith("["):
        host = raw.split("]", 1)[0] + "]"
        return host == "[::1]"
    host = raw.split(":", 1)[0]
    return host in ("127.0.0.1", "localhost")


def _make_handler(state: MockLevelState) -> type[BaseHTTPRequestHandler]:
    class MockLevelHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "MockLevelAPI/1.0"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def handle_expect_100(self) -> bool:
            self._expect_header = self.headers.get("Expect", "")
            return super().handle_expect_100()

        def _send_json(self, status: int, payload: Any | None, extra_headers: dict[str, str] | None = None) -> None:
            if status == 204 or payload is None:
                body = b""
            else:
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            if status != 204 and payload is not None:
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body and status != 204:
                self.wfile.write(body)
            self.close_connection = True

        def _read_body(self) -> tuple[int | None, bytes, Any | None]:
            transfer_encoding = self.headers.get("Transfer-Encoding", "")
            if transfer_encoding.strip().lower() == "chunked":
                return (501, b"", None)
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return (None, b"", None)
            try:
                length = int(raw_len)
            except ValueError:
                return (400, b"", None)
            if length < 0:
                return (400, b"", None)
            if length > MAX_BODY_BYTES:
                return (413, b"", None)
            if length == 0:
                return (None, b"", None)
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            return (None, raw, parsed)

        def _dispatch(self, method: str) -> None:
            parsed_url = urllib.parse.urlsplit(self.path)
            path = parsed_url.path
            query = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
            expect_hdr = getattr(self, "_expect_header", None) or self.headers.get("Expect", "")
            self._expect_header = ""

            if not _is_loopback_host_header(self.headers.get("Host")):
                self._send_json(403, {"error": "Forbidden: non-loopback Host header"})
                return

            body_err, raw_body, body_json = self._read_body()
            if body_err is not None:
                self._send_json(body_err, {"error": f"Request body rejected (HTTP {body_err})"})
                return

            auth_scheme, auth_role = state.classify_auth(self.headers.get("Authorization"))

            # Mock control routes
            if path.startswith("/_mock/"):
                status, resp, extra = self._handle_control(method, path, body_json, len(raw_body))
                self._send_json(status, resp, extra)
                return

            status = 404
            resp: Any | None = {"error": "Record not found"}
            extra_headers: dict[str, str] = {}

            with state.lock:
                # One-shot fault injection for /v2/* routes
                fault = state.pop_fault() if path.startswith("/v2/") else None
                if fault is not None:
                    status = int(fault.get("status", 503))
                    resp = {"error": fault.get("message", "Injected mock fault")}
                    if "retry_after" in fault:
                        extra_headers["Retry-After"] = str(fault["retry_after"])
                    elif "retry_after_http_date_offset_sec" in fault:
                        extra_headers["Retry-After"] = _http_date_offset(int(fault["retry_after_http_date_offset_sec"]))
                else:
                    status, resp = self._handle_v2(method, path, query, body_json, auth_scheme, auth_role)

                safe_path = _sanitize_telemetry_path(path)
                is_webhook_post = path.startswith("/v2/automations/webhooks/") and method == "POST"
                state.record_request(
                    {
                        "method": method,
                        "path": safe_path,
                        "query": {k: v[0] if len(v) == 1 else v for k, v in query.items()},
                        "auth_scheme": auth_scheme,
                        "auth_role": auth_role,
                        "expect_header": expect_hdr,
                        "body_len": len(raw_body),
                        "body_json": None if is_webhook_post else body_json,
                        "status_code": status,
                    }
                )

            self._send_json(status, resp, extra_headers)

        def _handle_control(
            self, method: str, path: str, body_json: Any | None, raw_len: int
        ) -> tuple[int, Any | None, dict[str, str]]:
            if method == "POST":
                ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if raw_len > 0 and ctype != "application/json":
                    return (415, {"errors": ["Content-Type must be application/json"]}, {})
            if method == "GET" and path == "/_mock/health":
                return (200, {"status": "ok"}, {})
            if method == "GET" and path == "/_mock/requests":
                with state.lock:
                    return (200, {"requests": copy.deepcopy(state.requests)}, {})
            if method == "POST" and path == "/_mock/reset":
                state.reset()
                return (200, {"status": "reset"}, {})
            if method == "POST" and path == "/_mock/fault":
                if not isinstance(body_json, dict):
                    return (400, {"errors": ["Expected JSON object"]}, {})
                try:
                    fault_entry: dict[str, Any] = {
                        "status": int(body_json.get("status", 503)),
                        "message": str(body_json.get("message", "Injected mock fault")),
                    }
                    if "retry_after" in body_json:
                        fault_entry["retry_after"] = int(body_json["retry_after"])
                    if "retry_after_http_date_offset_sec" in body_json:
                        fault_entry["retry_after_http_date_offset_sec"] = int(
                            body_json["retry_after_http_date_offset_sec"]
                        )
                except (TypeError, ValueError):
                    return (400, {"errors": ["Invalid numeric fault field"]}, {})
                with state.lock:
                    state.faults.append(fault_entry)
                    fault_count = len(state.faults)
                return (200, {"status": "queued", "fault_count": fault_count}, {})
            if method == "GET" and path == "/_mock/sample-webhook":
                with state.lock:
                    sample_alert = copy.deepcopy(state.data["alerts"][0])
                sample_obj = {
                    "event_type": "alert_active",
                    "event_id": "00000000-0000-4000-8000-000000000001",
                    "occurred_at": _iso_utc(),
                    "data": sample_alert,
                }
                raw_payload = json.dumps(sample_obj, separators=(",", ":")).encode("utf-8")
                sig = "sha256=" + hmac.new(
                    state.webhook_secret.encode("utf-8"), raw_payload, hashlib.sha256
                ).hexdigest()
                return (
                    200,
                    {"payload": raw_payload.decode("utf-8"), "signature_header": sig},
                    {},
                )
            if method == "POST" and path == "/_mock/shutdown":
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return (200, {"status": "shutting_down"}, {})
            return (404, {"error": "Unknown mock control route"}, {})

        def _require_auth(self, auth_scheme: str, auth_role: str, write: bool = False) -> tuple[int, Any] | None:
            if auth_scheme == "bearer":
                return (401, {"error": "Access denied: Level.io API v2 requires raw API key with no Bearer prefix"})
            if auth_role not in ("rw", "ro"):
                return (401, {"error": "Access denied"})
            if write and auth_role != "rw":
                return (403, {"error": "Forbidden: read-only API key cannot perform write operations"})
            return None

        def _handle_v2(
            self,
            method: str,
            path: str,
            query: dict[str, list[str]],
            body: Any | None,
            auth_scheme: str,
            auth_role: str,
        ) -> tuple[int, Any | None]:
            # Webhook trigger allows unauthenticated or authenticated depending on webhook config
            m_wh = re.fullmatch(r"/v2/automations/webhooks/([^/]+)", path)
            if m_wh and method == "POST":
                token = urllib.parse.unquote(m_wh.group(1))
                wh = next((w for w in state.data["webhooks"] if w["_token"] == token), None)
                if wh is None:
                    return (404, {"error": "Record not found"})
                if wh["requires_authorization_header"]:
                    err = self._require_auth(auth_scheme, auth_role, write=True)
                    if err:
                        return err
                payload = body if isinstance(body, dict) else {}
                device_ids = payload.get("device_ids") or []
                mapped = {k: str(v) for k, v in payload.items() if k != "device_ids"}
                run_id = state.alloc_id("run")
                run_obj = {
                    "id": run_id,
                    "automation_id": wh["automation_id"],
                    "status": "queued",
                    "device_ids": device_ids,
                    "parameters": mapped,
                    "created_at": _iso_utc(),
                    "steps": [{"name": "Webhook Trigger", "status": "queued", "output": ""}],
                }
                state.data["automation_runs"][run_id] = run_obj
                return (200, {"runs": [{"id": run_id, "automation_id": wh["automation_id"], "status": "queued"}]})

            # All other /v2 routes require authentication
            is_write = method in ("POST", "PUT", "PATCH", "DELETE")
            err = self._require_auth(auth_scheme, auth_role, write=is_write)
            if err:
                return err

            # --- Devices ---
            if path == "/v2/devices" and method == "GET":
                items = list(state.data["devices"])
                gid = query.get("group_id", [None])[0]
                if gid == "null":
                    items = [d for d in items if d["group_id"] is None]
                elif gid:
                    items = [d for d in items if d["group_id"] == gid]
                agid = query.get("ancestor_group_id", [None])[0]
                if agid:
                    allowed_groups = state.group_descendants(agid)
                    items = [d for d in items if d["group_id"] in allowed_groups]
                tid = query.get("tag_id", [None])[0]
                if tid:
                    tag_obj = next((t for t in state.data["tags"] if t["id"] == tid), None)
                    if tag_obj:
                        items = [d for d in items if tag_obj["name"] in d["tags"]]
                    else:
                        items = []
                hn = query.get("hostname", [None])[0]
                if hn:
                    items = [d for d in items if d["hostname"].lower() == hn.lower()]
                sn = query.get("serial_number", [None])[0]
                if sn:
                    items = [d for d in items if d["serial_number"].lower() == sn.lower()]
                serialized = [state.serialize_device(d, query, auth_role) for d in items]
                return (200, state.paginate(serialized, query))

            m = re.fullmatch(r"/v2/devices/([^/]+)", path)
            if m:
                did = urllib.parse.unquote(m.group(1))
                dev = next((d for d in state.data["devices"] if d["id"] == did), None)
                if dev is None:
                    return (404, {"error": "Record not found"})
                if method == "GET":
                    return (200, state.serialize_device(dev, query, auth_role))
                if method == "PATCH":
                    if isinstance(body, dict):
                        if "name" in body and body["name"] is not None:
                            dev["nickname"] = str(body["name"])
                        if "notes" in body:
                            dev["notes"] = body["notes"]
                        if "group_id" in body:
                            dev["group_id"] = body["group_id"]
                    return (200, state.serialize_device(dev, query, auth_role))
                if method == "DELETE":
                    state.data["devices"] = [d for d in state.data["devices"] if d["id"] != did]
                    return (204, None)

            # --- Groups ---
            if path == "/v2/groups":
                if method == "GET":
                    groups = list(state.data["groups"])
                    pid = query.get("parent_id", [None])[0]
                    if pid == "null":
                        groups = [g for g in groups if g["parent_id"] is None]
                    elif pid:
                        groups = [g for g in groups if g["parent_id"] == pid]
                    return (200, state.paginate([state.serialize_group(g) for g in groups], query))
                if method == "POST":
                    if not isinstance(body, dict) or not body.get("name"):
                        return (422, {"errors": ["name is required"]})
                    grp = {"id": state.alloc_id("grp"), "name": str(body["name"]), "parent_id": body.get("parent_id")}
                    state.data["groups"].append(grp)
                    return (201, state.serialize_group(grp))

            m = re.fullmatch(r"/v2/groups/([^/]+)/devices", path)
            if m:
                gid = urllib.parse.unquote(m.group(1))
                grp = next((g for g in state.data["groups"] if g["id"] == gid), None)
                if grp is None:
                    return (404, {"error": "Record not found"})
                device_ids = body.get("device_ids") if isinstance(body, dict) else None
                if not isinstance(device_ids, list):
                    return (422, {"errors": ["device_ids array is required"]})
                if method == "POST":
                    for d in state.data["devices"]:
                        if d["id"] in device_ids:
                            d["group_id"] = gid
                    return (200, {"group": state.serialize_group(grp)})
                if method == "DELETE":
                    for d in state.data["devices"]:
                        if d["id"] in device_ids and d["group_id"] == gid:
                            d["group_id"] = None
                    return (204, None)

            m = re.fullmatch(r"/v2/groups/([^/]+)", path)
            if m:
                gid = urllib.parse.unquote(m.group(1))
                grp = next((g for g in state.data["groups"] if g["id"] == gid), None)
                if grp is None:
                    return (404, {"error": "Record not found"})
                if method == "GET":
                    return (200, state.serialize_group(grp))
                if method == "PATCH":
                    if isinstance(body, dict):
                        if "name" in body and body["name"] is not None:
                            grp["name"] = str(body["name"])
                        if "parent_id" in body:
                            grp["parent_id"] = body["parent_id"]
                    return (200, state.serialize_group(grp))
                if method == "DELETE":
                    state.data["groups"] = [g for g in state.data["groups"] if g["id"] != gid]
                    return (204, None)

            # --- Tags ---
            if path == "/v2/tags":
                if method == "GET":
                    tags = list(state.data["tags"])
                    did = query.get("device_id", [None])[0]
                    if did:
                        dev = next((d for d in state.data["devices"] if d["id"] == did), None)
                        tags = [t for t in tags if dev and t["name"] in dev["tags"]]
                    return (200, state.paginate([state.serialize_tag(t) for t in tags], query))
                if method == "POST":
                    if not isinstance(body, dict) or not body.get("name"):
                        return (422, {"errors": ["name is required"]})
                    tag = {"id": state.alloc_id("tag"), "name": str(body["name"])}
                    state.data["tags"].append(tag)
                    return (201, state.serialize_tag(tag))

            m = re.fullmatch(r"/v2/tags/([^/]+)/devices", path)
            if m:
                tid = urllib.parse.unquote(m.group(1))
                tag = next((t for t in state.data["tags"] if t["id"] == tid), None)
                if tag is None:
                    return (404, {"error": "Record not found"})
                device_ids = body.get("device_ids") if isinstance(body, dict) else None
                if not isinstance(device_ids, list):
                    return (422, {"errors": ["device_ids array is required"]})
                if method == "POST":
                    for d in state.data["devices"]:
                        if d["id"] in device_ids and tag["name"] not in d["tags"]:
                            d["tags"].append(tag["name"])
                    return (200, state.serialize_tag(tag))
                if method == "DELETE":
                    for d in state.data["devices"]:
                        if d["id"] in device_ids and tag["name"] in d["tags"]:
                            d["tags"].remove(tag["name"])
                    return (204, None)

            m = re.fullmatch(r"/v2/tags/([^/]+)", path)
            if m:
                tid = urllib.parse.unquote(m.group(1))
                tag = next((t for t in state.data["tags"] if t["id"] == tid), None)
                if tag is None:
                    return (404, {"error": "Record not found"})
                if method == "GET":
                    return (200, state.serialize_tag(tag))
                if method == "PATCH":
                    if isinstance(body, dict) and body.get("name") is not None:
                        old_name = tag["name"]
                        new_name = str(body["name"])
                        tag["name"] = new_name
                        for d in state.data["devices"]:
                            d["tags"] = [new_name if tn == old_name else tn for tn in d["tags"]]
                    return (200, state.serialize_tag(tag))
                if method == "DELETE":
                    state.data["tags"] = [t for t in state.data["tags"] if t["id"] != tid]
                    return (204, None)

            # --- Alerts ---
            if path == "/v2/alerts" and method == "GET":
                alerts = list(state.data["alerts"])
                did = query.get("device_id", [None])[0]
                if did:
                    alerts = [a for a in alerts if a["device_id"] == did]
                st = query.get("status", [None])[0]
                if st == "active":
                    alerts = [a for a in alerts if not a["is_resolved"]]
                elif st == "resolved":
                    alerts = [a for a in alerts if a["is_resolved"]]
                return (200, state.paginate(copy.deepcopy(alerts), query))

            m = re.fullmatch(r"/v2/alerts/([^/]+)/resolve", path)
            if m and method == "POST":
                aid = urllib.parse.unquote(m.group(1))
                alt = next((a for a in state.data["alerts"] if a["id"] == aid), None)
                if alt is None:
                    return (404, {"error": "Record not found"})
                if not alt["is_resolved"]:
                    alt["is_resolved"] = True
                    alt["resolved_at"] = _iso_utc()
                return (200, copy.deepcopy(alt))

            m = re.fullmatch(r"/v2/alerts/([^/]+)", path)
            if m and method == "GET":
                aid = urllib.parse.unquote(m.group(1))
                alt = next((a for a in state.data["alerts"] if a["id"] == aid), None)
                if alt is None:
                    return (404, {"error": "Record not found"})
                return (200, copy.deepcopy(alt))

            # --- Activities ---
            if path == "/v2/activities" and method == "GET":
                acts = list(state.data["activities"])
                cat = query.get("category", [None])[0]
                if cat:
                    acts = [a for a in acts if a["category"] == cat]
                st = query.get("source_type", [None])[0]
                if st:
                    acts = [a for a in acts if (a.get("source") or {}).get("type") == st]
                inv = query.get("involving_id", [None])[0]
                if inv:
                    acts = [
                        a
                        for a in acts
                        if any((a.get(k) or {}).get("id") == inv for k in ("source", "context", "target", "related"))
                    ]
                df = _parse_iso(query.get("date_from", [None])[0])
                if df:
                    acts = [a for a in acts if (_parse_iso(a["created_at"]) or df) >= df]
                dto = _parse_iso(query.get("date_to", [None])[0])
                if dto:
                    acts = [a for a in acts if (_parse_iso(a["created_at"]) or dto) <= dto]
                return (200, state.paginate(copy.deepcopy(acts), query))

            # --- Updates ---
            if path == "/v2/updates" and method == "GET":
                upds = list(state.data["updates"])
                did = query.get("device_id", [None])[0]
                if did:
                    upds = [u for u in upds if u["device_id"] == did]
                st = query.get("status", [None])[0]
                if st == "available":
                    upds = [u for u in upds if u["is_available"]]
                elif st == "installed":
                    upds = [u for u in upds if not u["is_available"] and u.get("installed_on") is not None]
                cat = query.get("category", [None])[0]
                if cat:
                    upds = [u for u in upds if u["category"] == cat]
                return (200, state.paginate(copy.deepcopy(upds), query))

            m = re.fullmatch(r"/v2/updates/([^/]+)", path)
            if m and method == "GET":
                uid = urllib.parse.unquote(m.group(1))
                upd = next((u for u in state.data["updates"] if u["id"] == uid), None)
                if upd is None:
                    return (404, {"error": "Record not found"})
                return (200, copy.deepcopy(upd))

            # --- Automations & Runs ---
            if path == "/v2/automations" and method == "GET":
                return (200, state.paginate(copy.deepcopy(state.data["automations"]), query))

            if path == "/v2/automations/webhooks" and method == "GET":
                server_port = int(self.server.server_address[1])
                hooks = [state.serialize_webhook(w, server_port) for w in state.data["webhooks"]]
                return (200, state.paginate(hooks, query))

            m = re.fullmatch(r"/v2/automation-runs/([^/]+)", path)
            if m and method == "GET":
                rid = urllib.parse.unquote(m.group(1))
                run = state.data["automation_runs"].get(rid)
                if run is None:
                    return (404, {"error": "Record not found"})
                out = copy.deepcopy(run)
                if (query.get("include_steps", [""])[0]).lower() != "true":
                    out.pop("steps", None)
                return (200, out)

            # --- Custom Fields ---
            if path == "/v2/custom-fields":
                if method == "GET":
                    return (200, state.paginate(copy.deepcopy(state.data["custom_fields"]), query))
                if method == "POST":
                    if not isinstance(body, dict) or not body.get("name"):
                        return (422, {"errors": ["name is required"]})
                    name = str(body["name"])
                    ref = "cf_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
                    cf = {
                        "id": state.alloc_id("cf"),
                        "name": name,
                        "reference": ref,
                        "admin_only": bool(body.get("admin_only", False)),
                    }
                    state.data["custom_fields"].append(cf)
                    return (201, copy.deepcopy(cf))

            m = re.fullmatch(r"/v2/custom-fields/([^/]+)", path)
            if m:
                cfid = urllib.parse.unquote(m.group(1))
                cf = next((c for c in state.data["custom_fields"] if c["id"] == cfid), None)
                if cf is None:
                    return (404, {"error": "Record not found"})
                if method == "GET":
                    return (200, copy.deepcopy(cf))
                if method == "PATCH":
                    if isinstance(body, dict):
                        if "name" in body and body["name"] is not None:
                            cf["name"] = str(body["name"])
                        if "admin_only" in body and body["admin_only"] is not None:
                            cf["admin_only"] = bool(body["admin_only"])
                    return (200, copy.deepcopy(cf))
                if method == "DELETE":
                    state.data["custom_fields"] = [c for c in state.data["custom_fields"] if c["id"] != cfid]
                    state.data["custom_field_values"] = [
                        v for v in state.data["custom_field_values"] if v["custom_field_id"] != cfid
                    ]
                    return (204, None)

            # --- Custom Field Values ---
            if path == "/v2/custom-field-values":
                if method == "GET":
                    vals = list(state.data["custom_field_values"])
                    assigned = query.get("assigned_to_id", [None])[0]
                    if assigned is None or assigned == "":
                        vals = [v for v in vals if v["assigned_to_id"] is None]
                    else:
                        vals = [v for v in vals if v["assigned_to_id"] == assigned]
                    cfid = query.get("custom_field_id", [None])[0]
                    if cfid:
                        vals = [v for v in vals if v["custom_field_id"] == cfid]
                    return (200, state.paginate(copy.deepcopy(vals), query))
                if method == "PATCH":
                    if not isinstance(body, dict) or not body.get("custom_field_id") or "value" not in body:
                        return (422, {"errors": ["custom_field_id and value are required"]})
                    cfid = str(body["custom_field_id"])
                    assigned = body.get("assigned_to_id")
                    val_str = str(body["value"])
                    existing = next(
                        (
                            v
                            for v in state.data["custom_field_values"]
                            if v["custom_field_id"] == cfid and v["assigned_to_id"] == assigned
                        ),
                        None,
                    )
                    if existing:
                        existing["value"] = val_str
                        return (200, copy.deepcopy(existing))
                    entry = {
                        "custom_field_id": cfid,
                        "custom_field_name": next(
                            (c["name"] for c in state.data["custom_fields"] if c["id"] == cfid),
                            cfid,
                        ),
                        "assigned_to_id": assigned,
                        "value": val_str,
                    }
                    state.data["custom_field_values"].append(entry)
                    return (200, copy.deepcopy(entry))
                if method == "DELETE":
                    if not isinstance(body, dict) or not body.get("custom_field_id"):
                        return (422, {"errors": ["custom_field_id is required"]})
                    cfid = str(body["custom_field_id"])
                    assigned = body.get("assigned_to_id")
                    state.data["custom_field_values"] = [
                        v
                        for v in state.data["custom_field_values"]
                        if not (v["custom_field_id"] == cfid and v["assigned_to_id"] == assigned)
                    ]
                    return (204, None)

            return (404, {"error": "Record not found"})

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PATCH(self) -> None:  # noqa: N802
            self._dispatch("PATCH")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

    return MockLevelHandler


def _write_ready_file(ready_path: Path, payload: dict[str, Any]) -> None:
    ready_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ready_path.with_suffix(ready_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
    os.replace(tmp_path, ready_path)


def _req(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: Any | None = None) -> tuple[int, Any]:
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as resp:
            raw = resp.read()
            return (resp.status, json.loads(raw.decode("utf-8")) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return (exc.code, json.loads(raw.decode("utf-8")) if raw else None)


def run_self_test() -> int:
    state = MockLevelState(DEFAULT_RW_KEY, DEFAULT_RO_KEY, DEFAULT_WEBHOOK_SECRET)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        rw_hdr = {"Authorization": DEFAULT_RW_KEY}
        ro_hdr = {"Authorization": DEFAULT_RO_KEY}

        assert _req(f"{base}/_mock/health")[0] == 200
        assert _req(f"{base}/v2/devices")[0] == 401
        assert _req(f"{base}/v2/devices", headers={"Authorization": f"Bearer {DEFAULT_RW_KEY}"})[0] == 401
        assert _req(f"{base}/v2/groups", method="POST", headers=ro_hdr, body={"name": "Nope"})[0] == 403

        st, page1 = _req(f"{base}/v2/devices?limit=1", headers=rw_hdr)
        assert st == 200 and len(page1["data"]) == 1 and page1["has_more"] is True
        st, page2 = _req(f"{base}/v2/devices?limit=1&starting_after={page1['data'][0]['id']}", headers=rw_hdr)
        assert st == 200 and page2["data"][0]["id"] == "dev_002"

        st, dev_rk = _req(f"{base}/v2/devices/dev_001?include_recovery_keys=true", headers=ro_hdr)
        assert st == 200 and dev_rk["recovery_keys"][0]["recovery_key"] == SYNTHETIC_RECOVERY_KEY

        st, _ = _req(f"{base}/v2/devices/dev_001", method="PATCH", headers=rw_hdr, body={"group_id": None})
        assert st == 200
        st, dev_after = _req(f"{base}/v2/devices/dev_001", headers=rw_hdr)
        assert st == 200 and dev_after["group_id"] is None

        st, _ = _req(
            f"{base}/v2/tags/tag_001/devices", method="DELETE", headers=rw_hdr, body={"device_ids": ["dev_001"]}
        )
        assert st == 204

        st, wh_open = _req(
            f"{base}/v2/automations/webhooks/mock-open-hook",
            method="POST",
            body={"MacAddress": "AA:BB:CC:DD:EE:FF", "TargetCidr": "192.168.1.0/24"},
        )
        assert st == 200 and len(wh_open["runs"]) == 1
        assert _req(f"{base}/v2/automations/webhooks/mock-auth-hook", method="POST", body={})[0] == 401

        st, _ = _req(f"{base}/_mock/fault", method="POST", body={"status": 429, "retry_after": "1"})
        assert st == 200
        assert _req(f"{base}/v2/alerts", headers=rw_hdr)[0] == 429
        assert _req(f"{base}/v2/alerts", headers=rw_hdr)[0] == 200

        assert _req(f"{base}/_mock/fault", method="POST", body={"status": "not-an-int"})[0] == 400
        assert _req(f"{base}/v2/devices", headers={"Host": "evil.example"})[0] == 403
        assert _req(f"{base}/v2/devices", headers={"Authorization": "k\xe9y"})[0] == 401

        st, log_data = _req(f"{base}/_mock/requests")
        assert st == 200
        raw_log = json.dumps(log_data)
        assert DEFAULT_RW_KEY not in raw_log and DEFAULT_RO_KEY not in raw_log
        assert "mock-open-hook" not in raw_log and "mock-auth-hook" not in raw_log

        st, sample = _req(f"{base}/_mock/sample-webhook")
        assert st == 200 and sample["signature_header"].startswith("sha256=")

        st, _ = _req(f"{base}/_mock/reset", method="POST")
        assert st == 200
        print(f"OK: mock_level_api.py self-test passed on 127.0.0.1:{port}.")
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline loopback mock server for Level.io REST API v2.")
    parser.add_argument("--port", type=int, default=8787, help="Port on 127.0.0.1 (0 for ephemeral).")
    parser.add_argument("--ready-file", type=Path, help="Atomically write JSON server info once bound.")
    parser.add_argument("--rw-key", default=DEFAULT_RW_KEY, help="Mock read-write API key.")
    parser.add_argument("--ro-key", default=DEFAULT_RO_KEY, help="Mock read-only API key.")
    parser.add_argument("--webhook-secret", default=DEFAULT_WEBHOOK_SECRET, help="Mock webhook signing secret.")
    parser.add_argument(
        "--ro-blocks-recovery-keys",
        action="store_true",
        help="Simulate tenant RBAC hiding recovery_keys from read-only keys.",
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in loopback self-test and exit.")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    state = MockLevelState(
        rw_key=args.rw_key,
        ro_key=args.ro_key,
        webhook_secret=args.webhook_secret,
        ro_blocks_recovery_keys=args.ro_blocks_recovery_keys,
    )
    server = ThreadingHTTPServer(("127.0.0.1", args.port), _make_handler(state))
    bound_port = server.server_address[1]
    info = {
        "host": "127.0.0.1",
        "port": bound_port,
        "base_url": f"http://127.0.0.1:{bound_port}/v2",
        "root_url": f"http://127.0.0.1:{bound_port}",
        "pid": os.getpid(),
    }
    if args.ready_file:
        _write_ready_file(args.ready_file, info)

    print(f"Mock Level.io API v2 listening on {info['base_url']} (Ctrl+C to stop).", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
