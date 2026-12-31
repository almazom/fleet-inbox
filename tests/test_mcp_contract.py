"""Contract tests for the zero-dependency stdio MCP bridge."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MCP_SERVER = ROOT / "mcp" / "fleet-inbox-mcp.mjs"
CLI_BIN = ROOT / "bin" / "fleet-inbox"
NODE = shutil.which("node")


class McpContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="fleet-inbox-mcp-test-"))
        self.db_path = self.tmp_dir / "inbox.db"
        self.env = dict(os.environ)
        self.env.update(
            {
                "FLEET_INBOX_CLI": str(CLI_BIN),
                "FLEET_INBOX_DB": str(self.db_path),
                "FLEET_INBOX_TRANSPORT": "sqlite",
                "FLEET_INBOX_OBS_DISABLE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )

    def _run(self, messages: list[dict[str, Any] | str], *, env_extra: dict[str, str] | None = None) -> list[dict[str, Any]]:
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        lines = [message if isinstance(message, str) else json.dumps(message, separators=(",", ":")) for message in messages]
        proc = subprocess.run(
            [NODE or "node", str(MCP_SERVER)],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    def _request(self, request_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        return message

    def _tools(self) -> list[dict[str, Any]]:
        responses = self._run([self._request(1, "tools/list", {})])
        return responses[0]["result"]["tools"]

    def _call(self, name: str, arguments: dict[str, Any], *, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
        responses = self._run(
            [self._request(1, "tools/call", {"name": name, "arguments": arguments})],
            env_extra=env_extra,
        )
        return responses[0]["result"]

    def test_initialize_contract(self) -> None:
        response = self._run([self._request(1, "initialize", {})])[0]
        self.assertEqual(response["jsonrpc"], "2.0")
        self.assertEqual(response["id"], 1)
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")

    def test_server_info_version_matches_package(self) -> None:
        response = self._run([self._request(1, "initialize", {})])[0]
        metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(response["result"]["serverInfo"]["name"], "fleet-inbox")
        self.assertEqual(response["result"]["serverInfo"]["version"], metadata["project"]["version"])

    def test_capabilities_advertise_tools(self) -> None:
        response = self._run([self._request(1, "initialize", {})])[0]
        self.assertEqual(response["result"]["capabilities"], {"tools": {}})

    def test_ping_returns_empty_result(self) -> None:
        response = self._run([self._request(1, "ping")])[0]
        self.assertEqual(response["result"], {})

    def test_initialized_notification_is_silent(self) -> None:
        responses = self._run([{"jsonrpc": "2.0", "method": "notifications/initialized"}])
        self.assertEqual(responses, [])

    def test_tools_list_count(self) -> None:
        self.assertEqual(len(self._tools()), 7)

    def test_tools_list_names(self) -> None:
        self.assertEqual(
            [tool["name"] for tool in self._tools()],
            [
                "inbox_send",
                "inbox_poll",
                "inbox_claim",
                "inbox_ack",
                "inbox_done",
                "inbox_nack",
                "inbox_status",
            ],
        )

    def test_tool_descriptions_are_clear_sentences(self) -> None:
        for tool in self._tools():
            with self.subTest(tool=tool["name"]):
                self.assertGreaterEqual(len(tool["description"]), 20)
                self.assertTrue(tool["description"].endswith("."))

    def test_tool_schemas_are_objects(self) -> None:
        for tool in self._tools():
            with self.subTest(tool=tool["name"]):
                self.assertEqual(tool["inputSchema"]["type"], "object")
                self.assertIsInstance(tool["inputSchema"]["properties"], dict)

    def test_send_required_fields(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_send")
        self.assertEqual(tool["inputSchema"]["required"], ["to", "summary"])

    def test_poll_required_fields(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_poll")
        self.assertEqual(tool["inputSchema"]["required"], ["to"])

    def test_claim_required_fields(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_claim")
        self.assertEqual(tool["inputSchema"]["required"], ["to", "actor"])

    def test_ack_requires_fence(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_ack")
        self.assertEqual(tool["inputSchema"]["required"], ["id", "fence"])

    def test_done_requires_fence(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_done")
        self.assertEqual(tool["inputSchema"]["required"], ["id", "fence"])

    def test_nack_requires_fence(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_nack")
        self.assertEqual(tool["inputSchema"]["required"], ["id", "fence"])

    def test_status_has_no_required_fields(self) -> None:
        tool = next(tool for tool in self._tools() if tool["name"] == "inbox_status")
        self.assertEqual(tool["inputSchema"].get("required", []), [])

    def test_schema_budget_stays_compact(self) -> None:
        serialized = json.dumps(self._tools(), separators=(",", ":"))
        self.assertLess(len(serialized), 1800)

    def test_unknown_method_returns_method_not_found(self) -> None:
        response = self._run([self._request(1, "not/a/method")])[0]
        self.assertEqual(response["error"]["code"], -32601)

    def test_unknown_tool_returns_invalid_params(self) -> None:
        response = self._run([self._request(1, "tools/call", {"name": "missing", "arguments": {}})])[0]
        self.assertEqual(response["error"]["code"], -32602)

    def test_full_lifecycle_over_mcp(self) -> None:
        sent = self._call(
            "inbox_send",
            {
                "from": "meta:local",
                "to": "worker:local",
                "kind": "task_dispatch",
                "priority": 1,
                "thread_id": "mcp-demo",
                "summary": "Review the patch",
            },
        )
        self.assertFalse(sent["isError"])
        polled = self._call("inbox_poll", {"to": "worker:local"})
        self.assertEqual(json.loads(polled["content"][0]["text"])["count"], 1)
        claimed = self._call("inbox_claim", {"to": "worker:local", "actor": "worker:local"})
        claim_payload = json.loads(claimed["content"][0]["text"])
        self.assertEqual(claim_payload["lease_fence"], 1)
        acked = self._call("inbox_ack", {"id": claim_payload["id"], "fence": claim_payload["lease_fence"]})
        self.assertFalse(acked["isError"])
        done = self._call(
            "inbox_done",
            {"id": claim_payload["id"], "fence": claim_payload["lease_fence"], "summary": "Reviewed"},
        )
        self.assertFalse(done["isError"])

    def test_p0_steer_orders_ahead_of_routine_work(self) -> None:
        self._call("inbox_send", {"from": "meta:local", "to": "worker:local", "kind": "progress", "priority": 2, "summary": "Routine"})
        self._call("inbox_send", {"from": "meta:local", "to": "worker:local", "kind": "steer", "priority": 0, "summary": "Urgent"})
        polled = self._call("inbox_poll", {"to": "worker:local"})
        messages = json.loads(polled["content"][0]["text"])["messages"]
        self.assertEqual(messages[0]["priority"], 0)

    def test_transport_pinning_prevents_spool_split_brain(self) -> None:
        result = self._call(
            "inbox_send",
            {"from": "meta:local", "to": "worker:local", "kind": "question", "summary": "Pinned"},
            env_extra={
                "FLEET_INBOX_SOCK": str(self.tmp_dir / "stale.sock"),
                "FLEET_INBOX_SPOOL_DIR": str(self.tmp_dir / "spool"),
            },
        )
        self.assertFalse(result["isError"])
        polled = self._call("inbox_poll", {"to": "worker:local"})
        self.assertEqual(json.loads(polled["content"][0]["text"])["count"], 1)

    def test_invalid_priority_returns_tool_error(self) -> None:
        result = self._call("inbox_send", {"from": "meta:local", "to": "worker:local", "priority": 9, "summary": "Bad"})
        self.assertTrue(result["isError"])
        self.assertFalse(json.loads(result["content"][0]["text"])["ok"])

    def test_missing_required_argument_returns_tool_error(self) -> None:
        result = self._call("inbox_send", {"from": "meta:local", "to": "worker:local"})
        self.assertTrue(result["isError"])

    def test_malformed_json_line_is_ignored(self) -> None:
        responses = self._run(["{not-json", self._request(1, "ping")])
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["id"], 1)

    def test_multiple_requests_preserve_order(self) -> None:
        responses = self._run(
            [
                self._request(1, "initialize", {}),
                self._request(2, "ping"),
                self._request(3, "tools/list", {}),
            ]
        )
        self.assertEqual([response["id"] for response in responses], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
