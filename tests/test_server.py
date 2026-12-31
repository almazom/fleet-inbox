"""UDS/HTTP/SSE server + CLI transport + MCP JSON-RPC smoke tests (server and MCP API):
- Live temp UDS socket (0600, stale socket recovery, LOCAL_PEERPID ACL, zero-polling wait)
- Loopback HTTP /v1/inbox/* with x-inbox-token 401/403/200 enforcement
- Condition-woken SSE /v1/stream + BoundedSemaphore max-waiters 429 enforcement
- CLI round-trip via `--transport uds` and `--transport http`
- Universal Node ESM MCP server (`mcp/fleet-inbox-mcp.mjs`): initialize + tools/list (<1800 chars) + tools/call
"""

from __future__ import annotations

import http.client
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_BIN = REPO_ROOT / "bin" / "fleet-inbox"
MCP_BIN = REPO_ROOT / "mcp" / "fleet-inbox-mcp.mjs"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleet_inbox.client import http_call, uds_call  # noqa: E402
from fleet_inbox.queue import InboxQueue  # noqa: E402
from fleet_inbox.secrets import KnownSecretsScrubber  # noqa: E402
from fleet_inbox.security import ensure_hmac_key, mint_token  # noqa: E402
from fleet_inbox.server import InboxServer  # noqa: E402


class TestUDSHTTPSSEServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-inbox-srv-")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "inbox.db"
        self.sock_path = self.tmp_dir / "inbox.sock"
        self.key_path = self.tmp_dir / "hmac.key"
        self.hmac_key = ensure_hmac_key(self.key_path, create=True)
        self.q = InboxQueue(db_path=self.db_path, scrubber=KnownSecretsScrubber(load_env=False))
        self.server = InboxServer(
            self.q,
            sock_path=self.sock_path,
            enable_uds=True,
            http_host="127.0.0.1",
            http_port=0,
            hmac_key=self.hmac_key,
            max_sse_waiters=2,
        ).start()
        self.base_url = self.server.http.base_url  # type: ignore[union-attr]
        self.mm_token = mint_token(self.hmac_key, tier="meta_manager", from_prefix="meta:local", ttl_s=3600)
        self.del_token = mint_token(self.hmac_key, tier="delegate", from_prefix="dsh:local:", ttl_s=3600)

    def tearDown(self) -> None:
        self.server.stop()
        self.q.close()
        self._tmp.cleanup()

    def _run_cli(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.pop("FLEET_INBOX_DB", None)
        env["FLEET_INBOX_SOCK"] = str(self.sock_path)
        env["FLEET_INBOX_HTTP_URL"] = self.base_url
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(CLI_BIN), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )

    def test_uds_permissions_peer_pid_acl_and_token_upgrade(self) -> None:
        self.assertTrue(self.sock_path.exists())
        self.assertEqual(stat.S_IMODE(os.stat(self.sock_path).st_mode), 0o600)

        # Untokened UDS caller attempting `steer` gets ERR_ACL_FORBIDDEN (forced delegate tier!)
        resp_denied = uds_call(
            "send",
            {
                "from": "role:operator",
                "to": "dsh:local:w1",
                "kind": "steer",
                "priority": 1,
                "summary": "Unauthorized UDS steer",
            },
            sock_path=self.sock_path,
        )
        self.assertFalse(resp_denied["ok"])
        self.assertEqual(resp_denied["code"], "ERR_ACL_FORBIDDEN")

        # Untokened UDS caller sending `question` succeeds with forced `local:local:pid-<pid>` identity
        resp_ok = uds_call(
            "send",
            {
                "from": "role:operator",  # ignored!
                "to": "role:meta-manager",
                "kind": "question",
                "priority": 1,
                "summary": "UDS local worker question",
            },
            sock_path=self.sock_path,
        )
        self.assertTrue(resp_ok["ok"], resp_ok)
        self.assertEqual(resp_ok["envelope"]["verified_tier"], "delegate")
        self.assertEqual(resp_ok["envelope"]["from"], f"local:local:pid-{os.getpid()}")

        # Tokened meta_manager UDS caller CAN send `steer`
        resp_mm = uds_call(
            "send",
            {
                "from": "meta:local",
                "to": "dsh:local:w1",
                "kind": "steer",
                "priority": 1,
                "summary": "Authorized UDS steer",
            },
            sock_path=self.sock_path,
            auth_token=self.mm_token,
        )
        self.assertTrue(resp_mm["ok"], resp_mm)
        self.assertEqual(resp_mm["envelope"]["verified_tier"], "meta_manager")

    def test_http_auth_401_403_200_and_lifecycle(self) -> None:
        # 1. Missing token -> 401
        st, body = http_call("status", {}, base_url=self.base_url)
        self.assertEqual(st, 401)
        self.assertEqual(body["code"], "ERR_AUTH_REQUIRED")

        # 2. Invalid token -> 401
        st, body = http_call("status", {}, base_url=self.base_url, auth_token="v1.bad.token.x.0.deadbeef")
        self.assertEqual(st, 401)
        self.assertFalse(body["ok"])

        # 3. Delegate token attempting steer -> 403
        st, body = http_call(
            "send",
            {
                "from": "dsh:local:w1",
                "to": "dsh:local:w2",
                "kind": "steer",
                "priority": 1,
                "summary": "Forbidden delegate steer",
            },
            base_url=self.base_url,
            auth_token=self.del_token,
        )
        self.assertEqual(st, 403)
        self.assertEqual(body["code"], "ERR_ACL_FORBIDDEN")

        # 4. Valid meta_manager token -> 200 full send/poll/claim/ack/done
        st, sent = http_call(
            "send",
            {
                "from": "meta:local",
                "to": "dsh:local:w2",
                "kind": "task_dispatch",
                "priority": 1,
                "summary": "HTTP task dispatch",
            },
            base_url=self.base_url,
            auth_token=self.mm_token,
        )
        self.assertEqual(st, 200)
        self.assertTrue(sent["ok"])
        msg_id = sent["id"]

        st, polled = http_call("poll", {"to": "dsh:local:w2"}, base_url=self.base_url, auth_token=self.del_token)
        self.assertEqual(st, 200)
        self.assertEqual(polled["count"], 1)

        st, claimed = http_call(
            "claim", {"to": "dsh:local:w2", "actor": "dsh:local:w2"}, base_url=self.base_url, auth_token=self.del_token
        )
        self.assertEqual(st, 200)
        fence = claimed["lease_fence"]

        st, acked = http_call(
            "ack", {"id": msg_id, "fence": fence, "note": "on it"}, base_url=self.base_url, auth_token=self.del_token
        )
        self.assertEqual(st, 200)
        self.assertEqual(acked["state"], "acked")

        st, done = http_call(
            "done",
            {"id": msg_id, "fence": fence, "verdict": "DONE", "result_summary": "HTTP done"},
            base_url=self.base_url,
            auth_token=self.del_token,
        )
        self.assertEqual(st, 200)
        self.assertEqual(done["state"], "done")

    def test_sse_condition_wakeup_and_bounded_semaphore_429(self) -> None:
        port = self.server.http.port  # type: ignore[union-attr]

        # Unauthenticated SSE -> 401
        c_unauth = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c_unauth.request("GET", "/v1/stream?to=role:sse")
        r_unauth = c_unauth.getresponse()
        self.assertEqual(r_unauth.status, 401)
        r_unauth.read()
        c_unauth.close()

        # Instant Condition-woken SSE delivery (<500ms)
        received: list[dict] = []
        connected_ev = threading.Event()

        def _sse_reader() -> None:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(
                "GET",
                "/v1/stream?to=role:sse&timeout=5&once=1",
                headers={"x-inbox-token": self.mm_token},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            while True:
                line = resp.readline().decode("utf-8")
                if not line:
                    break
                if line.startswith(": connected"):
                    connected_ev.set()
                elif line.startswith("data:"):
                    received.append(json.loads(line[5:].strip()))
                    break
            conn.close()

        t = threading.Thread(target=_sse_reader)
        t.start()
        self.assertTrue(connected_ev.wait(timeout=2.0))

        t0 = time.monotonic()
        st, _ = http_call(
            "send",
            {
                "from": "meta:local",
                "to": "role:sse",
                "kind": "task_dispatch",
                "priority": 1,
                "summary": "Wake SSE now",
            },
            base_url=self.base_url,
            auth_token=self.mm_token,
        )
        self.assertEqual(st, 200)
        t.join(timeout=3.0)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["type"], "inbox.enqueued")
        self.assertEqual(received[0]["data"]["summary"], "Wake SSE now")
        self.assertLess(elapsed_ms, 500.0)

        # BoundedSemaphore cap (max_sse_waiters=2): hold 2 open streams -> 3rd gets 429!
        holders: list[http.client.HTTPConnection] = []
        try:
            for _ in range(2):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(
                    "GET",
                    "/v1/stream?to=role:cap&timeout=10",
                    headers={"x-inbox-token": self.mm_token},
                )
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                line = r.readline()
                self.assertIn(b": connected", line)
                holders.append(c)

            c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c3.request(
                "GET",
                "/v1/stream?to=role:cap&timeout=10",
                headers={"x-inbox-token": self.mm_token},
            )
            r3 = c3.getresponse()
            self.assertEqual(r3.status, 429)
            body3 = json.loads(r3.read().decode("utf-8"))
            self.assertEqual(body3["code"], "ERR_TOO_MANY_SSE_WAITERS")
            c3.close()
        finally:
            for c in holders:
                c.close()

    def test_cli_transport_uds_and_http_with_zero_poll_wait(self) -> None:
        # 1. CLI over UDS: zero-polling wait wakes on send
        def _send_uds_later() -> None:
            time.sleep(0.15)
            self._run_cli(
                "--transport",
                "uds",
                "--token",
                self.mm_token,
                "send",
                "--from",
                "meta:local",
                "--to",
                "dsh:local:uds-w",
                "--kind",
                "task_dispatch",
                "--summary",
                "UDS wake payload",
                "--json",
            )

        t = threading.Thread(target=_send_uds_later)
        t.start()
        p_wait = self._run_cli(
            "--transport",
            "uds",
            "wait",
            "--to",
            "dsh:local:uds-w",
            "--claim",
            "--actor",
            "dsh:local:uds-w",
            "--timeout",
            "3.0",
            "--json",
        )
        t.join(timeout=5)
        self.assertEqual(p_wait.returncode, 0, p_wait.stdout + p_wait.stderr)
        d_wait = json.loads(p_wait.stdout)
        self.assertTrue(d_wait["ok"])
        self.assertTrue(d_wait["claimed"])
        self.assertEqual(d_wait["message"]["payload"]["summary"], "UDS wake payload")

        # 2. CLI over HTTP: send -> poll -> claim -> done
        p_http_send = self._run_cli(
            "--transport",
            "http",
            "--token",
            self.mm_token,
            "send",
            "--from",
            "meta:local",
            "--to",
            "dsh:local:http-w",
            "--kind",
            "task_dispatch",
            "--summary",
            "HTTP CLI message",
            "--json",
        )
        self.assertEqual(p_http_send.returncode, 0, p_http_send.stdout + p_http_send.stderr)
        msg_id = json.loads(p_http_send.stdout)["id"]

        p_http_claim = self._run_cli(
            "--transport",
            "http",
            "--token",
            self.del_token,
            "claim",
            "--to",
            "dsh:local:http-w",
            "--actor",
            "dsh:local:http-w",
            "--json",
        )
        self.assertEqual(p_http_claim.returncode, 0, p_http_claim.stdout + p_http_claim.stderr)
        fence = json.loads(p_http_claim.stdout)["lease_fence"]

        p_http_done = self._run_cli(
            "--transport",
            "http",
            "--token",
            self.del_token,
            "done",
            "--id",
            msg_id,
            "--fence",
            str(fence),
            "--summary",
            "HTTP CLI finished",
            "--json",
        )
        self.assertEqual(p_http_done.returncode, 0, p_http_done.stdout + p_http_done.stderr)
        self.assertEqual(json.loads(p_http_done.stdout)["state"], "done")

        # 3. CLI `--transport auto` automatically picks live UDS socket when available
        p_auto = self._run_cli("--transport", "auto", "status", "--json")
        self.assertEqual(p_auto.returncode, 0, p_auto.stdout + p_auto.stderr)
        self.assertTrue(json.loads(p_auto.stdout)["ok"])

    def test_stale_uds_socket_recovery_and_mountable_router(self) -> None:
        # Simulate stale leftover socket file on disk
        stale_sock = self.tmp_dir / "stale.sock"
        import socket as _sock

        s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_STREAM)
        s.bind(str(stale_sock))
        s.close()
        self.assertTrue(stale_sock.exists())

        srv2 = InboxServer(
            self.q,
            sock_path=stale_sock,
            enable_uds=True,
            http_host=None,
            hmac_key=self.hmac_key,
            operator_key="OperatorKey_TestOnly",
        ).start()
        try:
            health = uds_call("health", {}, sock_path=stale_sock)
            self.assertTrue(health["ok"])
            self.assertEqual(health["status"], "healthy")

            # Verify direct framework-agnostic InboxRouter.handle_http_json mount point for embedding server :4100
            st, _hdrs, raw = srv2.router.handle_http_json(
                "POST",
                "/v1/inbox/send",
                {"x-fleet-inbox-operator-key": "OperatorKey_TestOnly"},
                json.dumps(
                    {
                        "from": "role:operator",
                        "to": "dsh:local:w9",
                        "kind": "steer",
                        "priority": 1,
                        "summary": "Mounted embedding server steer",
                    }
                ).encode("utf-8"),
            )
            self.assertEqual(st, 200)
            parsed = json.loads(raw.decode("utf-8"))
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["envelope"]["verified_tier"], "operator")
        finally:
            srv2.stop()


class TestMCPSmoke(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-inbox-mcp-")
        self.db_path = Path(self._tmp.name) / "mcp_inbox.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_mcp_session(self, requests: list[dict]) -> list[dict]:
        env = dict(os.environ)
        env["FLEET_INBOX_DB"] = str(self.db_path)
        env["FLEET_INBOX_CLI"] = str(CLI_BIN)
        env.pop("FLEET_INBOX_SOCK", None)
        env.pop("FLEET_INBOX_HTTP_URL", None)

        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            ["node", str(MCP_BIN)],
            input=stdin_payload,
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, f"MCP stderr: {proc.stderr}")
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        return [json.loads(ln) for ln in lines]

    def test_mcp_initialize_tools_list_under_1800_chars_and_full_call_cycle(self) -> None:
        # 1. initialize + tools/list + inbox_send + inbox_poll + inbox_claim
        resp1 = self._run_mcp_session(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_send",
                        "arguments": {
                            "from": "meta:local",
                            "to": "dsh:local:mcp-w",
                            "kind": "task_dispatch",
                            "priority": 1,
                            "summary": "MCP smoke task",
                            "body": "Run tests",
                        },
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "inbox_poll", "arguments": {"to": "dsh:local:mcp-w"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_claim",
                        "arguments": {"to": "dsh:local:mcp-w", "actor": "dsh:local:mcp-w"},
                    },
                },
            ]
        )
        by_id = {r["id"]: r for r in resp1}

        # Verify initialize
        init_res = by_id[1]["result"]
        self.assertEqual(init_res["protocolVersion"], "2024-11-05")
        self.assertEqual(init_res["serverInfo"]["name"], "fleet-inbox")

        # Verify exact 7 tools & compact schema <1800 chars!
        tools = by_id[2]["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(
            names,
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
        tools_json_len = len(json.dumps(by_id[2]["result"], separators=(",", ":")))
        self.assertLess(tools_json_len, 1800, f"MCP tools/list schema too large: {tools_json_len} chars")

        send_out = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertTrue(send_out["ok"])
        msg_id = send_out["id"]

        poll_out = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertEqual(poll_out["count"], 1)

        claim_out = json.loads(by_id[5]["result"]["content"][0]["text"])
        self.assertTrue(claim_out["ok"])
        fence = claim_out["lease_fence"]

        # 2. inbox_ack + inbox_done + second message inbox_nack + inbox_status
        resp2 = self._run_mcp_session(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "inbox_ack", "arguments": {"id": msg_id, "fence": fence, "note": "ack"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_done",
                        "arguments": {"id": msg_id, "fence": fence, "verdict": "DONE", "summary": "MCP green"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_send",
                        "arguments": {"to": "dsh:local:mcp-w", "summary": "Will nack"},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_claim",
                        "arguments": {"to": "dsh:local:mcp-w", "actor": "dsh:local:mcp-w"},
                    },
                },
            ]
        )
        b2 = {r["id"]: r for r in resp2}
        self.assertEqual(json.loads(b2[6]["result"]["content"][0]["text"])["state"], "acked")
        self.assertEqual(json.loads(b2[7]["result"]["content"][0]["text"])["state"], "done")
        c2 = json.loads(b2[9]["result"]["content"][0]["text"])
        msg2_id = c2["id"]
        fence2 = c2["lease_fence"]

        resp3 = self._run_mcp_session(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "inbox_nack",
                        "arguments": {"id": msg2_id, "fence": fence2, "reason": "retry", "dead_letter": True},
                    },
                },
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "inbox_status", "arguments": {"to": "dsh:local:mcp-w", "dlq": True}},
                },
            ]
        )
        b3 = {r["id"]: r for r in resp3}
        nack_out = json.loads(b3[10]["result"]["content"][0]["text"])
        self.assertTrue(nack_out["dead_lettered"])
        status_out = json.loads(b3[11]["result"]["content"][0]["text"])
        self.assertEqual(status_out["by_state"]["done"], 1)
        self.assertEqual(status_out["dlq_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
