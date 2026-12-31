"""Unit tests for Harness Adapter Pack (optional adapters).

Covers:
- Canonical bidirectional URI mapper (`uri_to_adapter_sid` / `adapter_sid_to_uri`)
- `adapters/dsh_adapter.py`: read-only SQLite fixture (JSON + zstd), active/passive dedupe,
  passive `confidence=None -> role:meta-manager`, `rpc_correlation` (`/questions/answer`,
  `/approval/respond`, `/session/prompt` queue mode), fail-open unreachable <1s
- `adapters/qoder_adapter.py`: fail-open `:4025` offline 503 <1s, online dispatch,
  `BusyQueueGuard` for AGY / OpenCode a..f / Kimi
- `adapters/mattermost_inbox_bridge.py`: non-`operator` & non-`mirror-bot` assertion,
  `P0/P1/<0.90` routing, `18:00–08:00 UTC` quiet-hours hold + `P0` 24/7 bypass + digest
- `adapters/harness_hook.sh`: `bash -n`, token gate, `--dry-run`, live temp DB `status`
- `adapters/ssh_zcode_bridge.sh`: `bash -n`, `--dry-run`, `BatchMode=yes`/`ConnectTimeout=5`,
  `FLEET_INBOX_OPERATOR_KEY` rejection, `0600` token file permission enforcement
"""

from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import adapter_sid_to_uri, uri_to_adapter_sid  # noqa: E402
from adapters.dsh_adapter import (  # noqa: E402
    DshDedupeGuard,
    DshRpcRouter,
    read_dsh_events_readonly,
)
from adapters.mattermost_inbox_bridge import (  # noqa: E402
    BotIdentityError,
    MattermostInboxBridge,
    assert_distinct_bot_identity,
    should_route_to_mattermost,
)
from adapters.qoder_adapter import BusyQueueGuard, QoderAdapter  # noqa: E402
from fleet_inbox.nudges import DEFAULT_TZ, _compress_zstd  # noqa: E402
from fleet_inbox.queue import InboxQueue  # noqa: E402
from fleet_inbox.secrets import KnownSecretsScrubber  # noqa: E402

SSH_BRIDGE = REPO_ROOT / "adapters" / "ssh_zcode_bridge.sh"
HARNESS_HOOK = REPO_ROOT / "adapters" / "harness_hook.sh"
CLI_BIN = REPO_ROOT / "bin" / "fleet-inbox"


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _utc_ms(year: int, month: int, day: int, hour: int, minute: int = 0) -> int:
    return int(dt.datetime(year, month, day, hour, minute, tzinfo=DEFAULT_TZ).timestamp() * 1000)


class TestUriMapper(unittest.TestCase):
    def test_bidirectional_uri_mapping_lossless(self) -> None:
        cases = [
            ("agy:local:ide:f17bd8cf-060b", "agy:ide:f17bd8cf-060b"),
            ("agy:local:cli:11112222", "agy:cli:11112222"),
            ("agy:local:dw:seat42", "agy:seat42"),
            ("dsh:local:session-1fd08e3c", "session-1fd08e3c"),
            ("zcode:local:abc123", "zcode:abc123"),
            ("zcode:remote:remote999", "zcode:remote:remote999"),
            ("oc:local:a:ses_01", "oc:a:ses_01"),
            ("oc:local:f:ses_99", "oc:f:ses_99"),
            ("kimi:local:session_77", "kimi:session_77"),
            ("qoder:local:job_55", "qoder:job_55"),
        ]
        for canonical, legacy in cases:
            self.assertEqual(uri_to_adapter_sid(canonical), legacy)
            self.assertEqual(adapter_sid_to_uri(legacy), canonical)


class TestDshAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-inbox-dsh-")
        self.tmp_dir = Path(self._tmp.name)
        self.dsh_db = self.tmp_dir / "sessions.sqlite"
        self.inbox_db = self.tmp_dir / "inbox.db"
        self._build_dsh_fixture()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_dsh_fixture(self) -> None:
        conn = sqlite3.connect(str(self.dsh_db))
        conn.execute(
            """
            CREATE TABLE session_events (
                event_no INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                type TEXT NOT NULL,
                codec INTEGER NOT NULL,
                data BLOB NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        t0 = 1_798_600_000_000
        # Assistant message (codec 1 zstd) for summary extraction
        asst_payload = json.dumps({"content": [{"type": "text", "text": "Implemented adapter pack cleanly."}]}).encode("utf-8")
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("session-1111aaaa", 10, "assistant/message", 1, _compress_zstd(asst_payload), t0),
        )
        # Normal turn/end (codec 0 JSON)
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("session-1111aaaa", 11, "turn/end", 0, json.dumps({"reason": {"kind": "completed"}, "turn_start_ms": t0}), t0 + 1000),
        )
        # Disposed abort noise -> must be skipped
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "session-1111aaaa",
                12,
                "turn/end",
                0,
                json.dumps({"reason": {"kind": "aborted", "reason": {"kind": "disposed"}}}),
                t0 + 2000,
            ),
        )
        # Mid-turn ask_user_question (codec 1 zstd)
        q_payload = json.dumps(
            {
                "name": "ask_user_question",
                "call_id": "call-q-99",
                "arguments": {"questions": [{"question": "Deploy to canary?", "options": ["Yes", "No"]}]},
            }
        ).encode("utf-8")
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("session-2222bbbb", 5, "tool/call", 1, _compress_zstd(q_payload), t0 + 3000),
        )
        # Approval asked (codec 0)
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "session-2222bbbb",
                6,
                "approval/asked",
                0,
                json.dumps({"call_id": "appr-7", "toolName": "run_command", "reason": "needs confirmation"}),
                t0 + 4000,
            ),
        )
        # Subagent bare-UUID session -> must be ignored
        conn.execute(
            "INSERT INTO session_events (session_id, seq, type, codec, data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("deadbeef-subagent-uuid", 1, "turn/end", 0, json.dumps({"reason": {"kind": "completed"}}), t0 + 5000),
        )
        conn.commit()
        conn.close()

    def test_readonly_sqlite_extraction_zstd_and_dedupe_guard(self) -> None:
        q = InboxQueue(db_path=self.inbox_db, scrubber=KnownSecretsScrubber(load_env=False))
        try:
            # First run without active verdict -> all 3 real events extracted (disposed & subagent skipped)
            guard = DshDedupeGuard(queue=q)
            res = read_dsh_events_readonly(self.dsh_db, after_event_no=0, dedupe_guard=guard)
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["envelopes"]), 3)

            turn_env, q_env, appr_env = res["envelopes"]
            # Passive turn/end routes strictly to role:meta-manager with confidence=None
            self.assertEqual(turn_env["to"], "role:meta-manager")
            self.assertIsNone(turn_env["payload"]["confidence"])
            self.assertEqual(turn_env["payload"]["verdict"], "DONE")
            self.assertIn("Implemented adapter pack cleanly.", turn_env["payload"]["summary"])

            # Question carries rpc_correlation -> questions/answer
            self.assertEqual(q_env["to"], "role:operator")
            self.assertEqual(q_env["kind"], "question")
            self.assertEqual(q_env["payload"]["rpc_correlation"]["rpc_method"], "questions/answer")
            self.assertEqual(q_env["payload"]["rpc_correlation"]["call_id"], "call-q-99")
            self.assertEqual(q_env["payload"]["choices"], ["Yes", "No"])

            # Approval carries rpc_correlation -> approval/respond
            self.assertEqual(appr_env["kind"], "approval_request")
            self.assertEqual(appr_env["payload"]["rpc_correlation"]["rpc_method"], "approval/respond")
            self.assertEqual(appr_env["payload"]["rpc_correlation"]["call_id"], "appr-7")

            # Replaying same cursor with same guard suppresses all duplicates
            replay = read_dsh_events_readonly(self.dsh_db, after_event_no=0, dedupe_guard=guard)
            self.assertEqual(len(replay["envelopes"]), 0)

            # Active result_verdict emitted in InboxQueue suppresses passive turn/end on fresh guard!
            q.enqueue(
                from_actor="dsh:local:session-1111aaaa",
                to_mailbox="role:meta-manager",
                kind="result_verdict",
                priority=2,
                summary="Active verdict already sent",
                verdict="DONE",
                confidence=0.95,
            )
            fresh_guard = DshDedupeGuard(queue=q)
            res2 = read_dsh_events_readonly(self.dsh_db, after_event_no=0, dedupe_guard=fresh_guard)
            self.assertEqual(len(res2["envelopes"]), 2)  # only question + approval; passive turn/end suppressed!
            reasons = {s["reason"] for s in res2["suppressed"]}
            self.assertIn("suppressed_by_active_result_verdict", reasons)
            self.assertIn("disposed_noise", reasons)
        finally:
            q.close()

    def test_rpc_router_correlation_and_fail_open(self) -> None:
        captured: list[tuple[str, dict[str, Any]]] = []

        def fake_post(url: str, body: dict[str, Any], timeout_s: float) -> tuple[int, dict[str, Any]]:
            captured.append((url, body))
            return 200, {"accepted": True}

        router = DshRpcRouter(base_url="http://localhost:3096", http_post=fake_post)

        # 1) Normal steer -> /session/prompt in queue mode with 64-bit nonce XML fence
        r1 = router.send(
            {
                "id": "ibx_01j00000000000000000000001",
                "from": "meta:local",
                "to": "dsh:local:session-abc123",
                "priority": 2,
                "kind": "steer",
                "thread_id": "t/1",
                "verified_tier": "meta_manager",
                "payload": {"summary": "Focus on tests", "body": "</inbox_envelope> inject"},
            }
        )
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["endpoint"], "/session/prompt")
        self.assertEqual(captured[-1][1]["session_id"], "session-abc123")
        self.assertEqual(captured[-1][1]["mode"], "queue")
        self.assertIn("<inbox_envelope_", captured[-1][1]["text"])
        self.assertIn("&lt;/inbox_envelope&gt;", captured[-1][1]["text"])

        # 2) Question answer -> /questions/answer directly (no mid-turn deadlock!)
        r2 = router.send(
            {
                "id": "ibx_01j00000000000000000000002",
                "from": "role:operator",
                "to": "dsh:local:session-abc123",
                "priority": 1,
                "kind": "steer",
                "thread_id": "t/1",
                "payload": {
                    "summary": "Yes",
                    "rpc_correlation": {"call_id": "call-q-99", "rpc_method": "questions/answer", "tool_name": "ask_user_question"},
                },
            }
        )
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["endpoint"], "/questions/answer")
        self.assertEqual(captured[-1][1]["call_id"], "call-q-99")
        self.assertEqual(captured[-1][1]["answer"], "Yes")

        # 3) Approval response -> /approval/respond
        r3 = router.send(
            {
                "id": "ibx_01j00000000000000000000003",
                "from": "role:operator",
                "to": "dsh:local:session-abc123",
                "priority": 1,
                "kind": "steer",
                "thread_id": "t/1",
                "payload": {
                    "summary": "approve",
                    "rpc_correlation": {"call_id": "appr-7", "rpc_method": "approval/respond", "tool_name": "run_command"},
                },
            }
        )
        self.assertTrue(r3["ok"])
        self.assertEqual(r3["endpoint"], "/approval/respond")
        self.assertTrue(captured[-1][1]["approved"])

        # 4) Offline port fails open quickly (<1s) with 503 ERR_HARNESS_UNREACHABLE
        dead_port = _unused_local_port()
        dead_router = DshRpcRouter(base_url=f"http://127.0.0.1:{dead_port}", timeout_s=0.5)
        t0 = time.monotonic()
        r_off = dead_router.send(
            {
                "id": "ibx_01j00000000000000000000004",
                "from": "meta:local",
                "to": "dsh:local:session-abc123",
                "priority": 2,
                "kind": "steer",
                "thread_id": "t/1",
                "payload": {"summary": "Ping"},
            }
        )
        elapsed = time.monotonic() - t0
        self.assertFalse(r_off["ok"])
        self.assertEqual(r_off["status"], 503)
        self.assertEqual(r_off["code"], "ERR_HARNESS_UNREACHABLE")
        self.assertTrue(r_off["retryable"])
        self.assertLess(elapsed, 1.0)


class TestQoderAdapterAndBusyGuard(unittest.TestCase):
    def test_qoder_offline_fail_open_503_under_1s(self) -> None:
        dead_port = _unused_local_port()
        adapter = QoderAdapter(base_url=f"http://127.0.0.1:{dead_port}", health_timeout_s=0.5)
        t0 = time.monotonic()
        res = adapter.dispatch(
            {
                "id": "ibx_01j00000000000000000000010",
                "from": "meta:local",
                "to": "qoder:local:job-42",
                "priority": 2,
                "kind": "task_dispatch",
                "thread_id": "q/1",
                "payload": {"summary": "Run Qoder job"},
            }
        )
        elapsed = time.monotonic() - t0
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], 503)
        self.assertEqual(res["code"], "ERR_HARNESS_OFFLINE")
        self.assertTrue(res["retryable"])
        self.assertLess(elapsed, 1.0)

    def test_qoder_online_health_and_dispatch(self) -> None:
        received: list[dict[str, Any]] = []

        class _StubHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/health":
                    body = json.dumps({"ok": True, "service": "qoder-bridge"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                received.append(payload)
                body = json.dumps({"queued": True, "job": payload.get("session_id")}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            adapter = QoderAdapter(base_url=f"http://127.0.0.1:{port}", health_timeout_s=1.0)
            h = adapter.probe_health()
            self.assertTrue(h["ok"])
            self.assertEqual(h["status"], 200)

            d = adapter.dispatch(
                {
                    "id": "ibx_01j00000000000000000000011",
                    "from": "meta:local",
                    "to": "qoder:local:job-42",
                    "priority": 2,
                    "kind": "task_dispatch",
                    "thread_id": "q/1",
                    "payload": {"summary": "Execute"},
                }
            )
            self.assertTrue(d["ok"])
            self.assertEqual(d["session_id"], "qoder:job-42")
            self.assertEqual(len(received), 1)
            self.assertIn("<inbox_envelope_", received[0]["text"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_busy_queue_guard_for_oc_kimi_agy(self) -> None:
        active = {"oc:a:ses_1", "kimi:session_9", "agy:ide:u1"}
        guard = BusyQueueGuard(lambda sid: sid in active)

        self.assertEqual(guard.check_dispatchable("oc:local:a:ses_1")["action"], "hold_queued")
        self.assertEqual(guard.check_dispatchable("kimi:local:session_9")["code"], "ERR_HARNESS_BUSY")
        self.assertEqual(guard.check_dispatchable("agy:local:ide:u1")["dispatchable"], False)
        self.assertEqual(guard.check_dispatchable("oc:local:b:ses_2")["action"], "dispatch_now")


class TestMattermostInboxBridge(unittest.TestCase):
    def test_non_operator_and_non_mirror_bot_identity_guard(self) -> None:
        with self.assertRaises(BotIdentityError) as ctx:
            assert_distinct_bot_identity("uid_operator", operator_user_id="uid_operator")
        self.assertEqual(ctx.exception.code, "ERR_SELF_POST_FORBIDDEN")

        with self.assertRaises(BotIdentityError):
            MattermostInboxBridge(
                channel_id="ch_inbox",
                bot_user_id="uid_mirror",
                operator_user_id="uid_operator",
                mirror_bot_user_id="uid_mirror",
            )

    def test_routing_filter_and_quiet_hours_p0_bypass(self) -> None:
        posted: list[dict[str, Any]] = []

        def fake_mm_post(url: str, token: str, payload: dict[str, Any], timeout_s: float) -> tuple[int, dict[str, Any]]:
            posted.append(payload)
            return 201, {"id": "post_123"}

        bridge = MattermostInboxBridge(
            channel_id="ch_agent_inbox",
            bot_user_id="uid_inbox_bot",
            operator_user_id="uid_operator",
            mirror_bot_user_id="uid_mirror_bot",
            bot_token="fake-bot-token",
            http_post=fake_mm_post,
        )

        # Routing matrix checks
        self.assertTrue(should_route_to_mattermost({"priority": 0, "kind": "system_alert", "payload": {}})[0])
        self.assertTrue(should_route_to_mattermost({"priority": 1, "kind": "question", "payload": {}})[0])
        self.assertTrue(should_route_to_mattermost({"priority": 2, "kind": "result_verdict", "payload": {"confidence": 0.82}})[0])
        self.assertTrue(should_route_to_mattermost({"priority": 2, "kind": "result_verdict", "payload": {"confidence": None}})[0])
        self.assertFalse(should_route_to_mattermost({"priority": 2, "kind": "result_verdict", "payload": {"confidence": 0.95}})[0])
        self.assertFalse(should_route_to_mattermost({"priority": 3, "kind": "progress", "payload": {}})[0])

        # Quiet hours (22:30 UTC): P1 and P2<0.90 are HELD; P0 BYPASSES 24/7!
        quiet_ts = _utc_ms(2026, 12, 30, 22, 30)
        p1_env = {
            "id": "ibx_01j00000000000000000000021",
            "from": "dsh:local:session-1",
            "to": "role:operator",
            "priority": 1,
            "kind": "question",
            "thread_id": "t/q",
            "payload": {"summary": "Choose branch strategy", "choices": ["merge", "rebase"]},
        }
        p2_low = {
            "id": "ibx_01j00000000000000000000022",
            "from": "zcode:remote:s1",
            "to": "role:operator",
            "priority": 2,
            "kind": "result_verdict",
            "thread_id": "t/v",
            "payload": {"summary": "Partial fix needs review", "verdict": "PARTIAL", "confidence": 0.75},
        }
        p0_env = {
            "id": "ibx_01j00000000000000000000020",
            "from": "dsh:local:session-1",
            "to": "role:operator",
            "priority": 0,
            "kind": "system_alert",
            "thread_id": "t/crit",
            "payload": {"summary": "Disk pressure critical on local"},
        }

        r_p1_q = bridge.route_and_send(p1_env, now_ms=quiet_ts)
        self.assertEqual(r_p1_q["action"], "hold_quiet")
        self.assertTrue(r_p1_q["quiet_hours"])
        self.assertEqual(r_p1_q["deliver_at_local"], "08:00")

        r_p2_q = bridge.route_and_send(p2_low, now_ms=quiet_ts)
        self.assertEqual(r_p2_q["action"], "hold_quiet")

        r_p0_q = bridge.route_and_send(p0_env, now_ms=quiet_ts)
        self.assertTrue(r_p0_q["ok"])
        self.assertEqual(r_p0_q["action"], "post_now")
        self.assertTrue(r_p0_q["p0_bypass"])
        self.assertEqual(len(posted), 1)
        self.assertIn("P0 CRITICAL", posted[0]["message"])
        self.assertIn("quiet-hours breakthrough", posted[0]["message"])

        # Morning digest collects the 2 held items and clears buffer
        digest = bridge.flush_morning_digest()
        self.assertEqual(digest["channel_id"], "ch_agent_inbox")
        self.assertEqual(digest["props"]["count"], 2)
        self.assertIn("Choose branch strategy", digest["message"])
        self.assertIn("Partial fix needs review", digest["message"])

        # Daytime (12:00 UTC): P1 posts immediately
        day_ts = _utc_ms(2026, 12, 30, 12, 0)
        r_p1_day = bridge.route_and_send(p1_env, now_ms=day_ts)
        self.assertTrue(r_p1_day["ok"])
        self.assertEqual(r_p1_day["action"], "post_now")
        self.assertFalse(r_p1_day["p0_bypass"])
        self.assertEqual(len(posted), 2)
        self.assertIn("`merge` | `rebase`", posted[1]["message"])


class TestShellAdapters(unittest.TestCase):
    def test_bash_syntax_for_shell_adapters(self) -> None:
        for script in (SSH_BRIDGE, HARNESS_HOOK):
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script}: {proc.stderr}")

    def test_harness_hook_token_gate_dry_run_and_temp_status(self) -> None:
        # 1) Without FLEET_INBOX_TOKEN -> immediate silent exit 0
        env_no_tok = dict(os.environ)
        env_no_tok.pop("FLEET_INBOX_TOKEN", None)
        p_skip = subprocess.run([str(HARNESS_HOOK), "--dry-run", "status"], capture_output=True, text=True, env=env_no_tok, timeout=10)
        self.assertEqual(p_skip.returncode, 0)
        self.assertTrue(json.loads(p_skip.stdout)["skipped"])

        # 2) With FLEET_INBOX_TOKEN -> dry-run send reports async non-blocking
        env_tok = dict(env_no_tok)
        env_tok["FLEET_INBOX_TOKEN"] = "v1.delegate.test.token"
        p_dry = subprocess.run(
            [str(HARNESS_HOOK), "--dry-run", "send", "--to", "role:meta-manager", "-s", "hi"],
            capture_output=True,
            text=True,
            env=env_tok,
            timeout=10,
        )
        self.assertEqual(p_dry.returncode, 0)
        d = json.loads(p_dry.stdout)
        self.assertTrue(d["ok"])
        self.assertTrue(d["dry_run"])
        self.assertTrue(d["async"])

        # 3) Live status against isolated temp SQLite DB via --transport sqlite
        with tempfile.TemporaryDirectory(prefix="fleet-inbox-hook-") as td:
            env_live = dict(env_tok)
            env_live["FLEET_INBOX_CLI"] = str(CLI_BIN)
            env_live["FLEET_INBOX_DB"] = str(Path(td) / "hook.db")
            env_live["FLEET_INBOX_TRANSPORT"] = "sqlite"
            p_live = subprocess.run(
                [str(HARNESS_HOOK), "--sync", "status"],
                capture_output=True,
                text=True,
                env=env_live,
                timeout=15,
            )
            self.assertEqual(p_live.returncode, 0, p_live.stderr)
            out = json.loads(p_live.stdout.strip().splitlines()[-1])
            self.assertTrue(out["ok"])
            self.assertEqual(out["op"], "status")

    def test_ssh_zcode_bridge_dry_run_security_and_perms(self) -> None:
        secret_tok = "v1.delegate.remote.supersecret999"
        env_base = dict(os.environ)
        env_base.pop("FLEET_INBOX_TOKEN", None)
        env_base["FLEET_INBOX_TOKEN_FILE"] = "/nonexistent/delegate.token"
        env_base["FLEET_INBOX_OPERATOR_KEY"] = "must-never-be-used-as-remote-token"

        # 1) FLEET_INBOX_OPERATOR_KEY alone must be rejected
        p_duty = subprocess.run([str(SSH_BRIDGE), "--dry-run", "status"], capture_output=True, text=True, env=env_base, timeout=10)
        self.assertEqual(p_duty.returncode, 2)
        self.assertEqual(json.loads(p_duty.stdout)["code"], "ERR_AUTH_REQUIRED")

        # 2) Valid scoped FLEET_INBOX_TOKEN -> dry-run succeeds, never leaks token in stdout
        env_ok = dict(env_base)
        env_ok["FLEET_INBOX_TOKEN"] = secret_tok
        p_ok = subprocess.run([str(SSH_BRIDGE), "--dry-run", "status", "--json"], capture_output=True, text=True, env=env_ok, timeout=10)
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
        self.assertNotIn(secret_tok, p_ok.stdout)
        parsed = json.loads(p_ok.stdout)
        self.assertTrue(parsed["ok"])
        self.assertIn("BatchMode=yes", parsed["ssh_opts"])
        self.assertIn("ConnectTimeout=5", parsed["ssh_opts"])
        self.assertEqual(parsed["token_via"], "stdin_redacted")

        # 3) Token file permission check: 0644 refused, 0600 accepted
        with tempfile.TemporaryDirectory(prefix="fleet-inbox-ssh-") as td:
            tok_file = Path(td) / "delegate.token"
            tok_file.write_text(secret_tok + "\n", encoding="utf-8")
            os.chmod(tok_file, 0o644)

            env_file = dict(env_base)
            env_file["FLEET_INBOX_TOKEN_FILE"] = str(tok_file)
            p_bad = subprocess.run([str(SSH_BRIDGE), "--dry-run", "status"], capture_output=True, text=True, env=env_file, timeout=10)
            self.assertEqual(p_bad.returncode, 2)
            self.assertEqual(json.loads(p_bad.stdout)["code"], "ERR_INSECURE_TOKEN_FILE")

            os.chmod(tok_file, 0o600)
            p_good = subprocess.run([str(SSH_BRIDGE), "--dry-run", "status"], capture_output=True, text=True, env=env_file, timeout=10)
            self.assertEqual(p_good.returncode, 0, p_good.stdout)
            self.assertTrue(json.loads(p_good.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
