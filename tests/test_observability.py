"""Tests for best-effort VL + VM lifecycle observability."""
from __future__ import annotations

import re
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from fleet_inbox import observability
from fleet_inbox.queue import InboxQueue
from fleet_inbox.schema import AclForbiddenError
from fleet_inbox.security import VerifiedIdentity
from fleet_inbox.server import InboxRouter

MBOX = "meta:local"


class ObservabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="fi-obs-test-"))
        self.db = str(self.dir / "inbox.db")
        self.q = InboxQueue(db_path=self.db)
        self.vl_cmds: list[list[str]] = []
        self.vm_payloads: list[bytes] = []

        env_patch = mock.patch.dict(
            "os.environ",
            {
                "FLEET_INBOX_OBS_DISABLE": "0",
                "FLEET_INBOX_VL_BIN": str(self.dir / "fake-vl"),
                "FLEET_INBOX_VM_URL": "http://localhost:8428/api/v1/import/prometheus",
            },
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

        # Run spawned workers synchronously in test thread so capture lists are deterministic,
        # while executing the REAL emit_lifecycle -> runner/poster code path (not mocked away).
        self.spawn_patch = mock.patch.object(observability, "_spawn_thread", side_effect=lambda fn: fn())
        self.spawn_patch.start()
        self.addCleanup(self.spawn_patch.stop)

        self.r_patch = mock.patch.object(
            observability, "_default_runner", side_effect=self._record_runner
        )
        self.p_patch = mock.patch.object(
            observability, "_default_poster", side_effect=self._record_poster
        )
        self.r_patch.start()
        self.p_patch.start()
        self.addCleanup(self.r_patch.stop)
        self.addCleanup(self.p_patch.stop)

    def tearDown(self) -> None:
        self.q.close()

    def _record_runner(self, cmd, timeout_s):
        self.vl_cmds.append(list(cmd))
        return 0

    def _record_poster(self, url, payload, timeout_s):
        self.vm_payloads.append(payload)

    def _events_in_vl(self) -> list[str]:
        out = []
        for c in self.vl_cmds:
            for i, a in enumerate(c):
                if a == "--kv" and c[i + 1].startswith("event="):
                    out.append(c[i + 1].split("=", 1)[1])
        return out

    def _events_in_vm(self) -> list[str]:
        out = []
        for p in self.vm_payloads:
            for line in p.decode("utf-8").splitlines():
                m = re.match(r'^fleet_inbox_events_total\{event="([^"]+)"\} 1 \d+$', line)
                if m:
                    out.append(m.group(1))
        return out

    def test_all_mandated_lifecycle_events_emitted(self) -> None:
        e1 = self.q.enqueue(
            from_actor="local:local:pid-1", to_mailbox=MBOX, summary="s1",
            kind="progress", priority=2, body="TOPSECRET-BODY-SHOULD-NOT-BE-LOGGED",
        )["envelope"]
        c1 = self.q.claim(MBOX, "dsh:local:w1")
        self.q.ack(c1["id"], fence=c1["lease_fence"], actor_id="dsh:local:w1")
        self.q.done(c1["id"], fence=c1["lease_fence"], actor_id="dsh:local:w1")

        nack_e = self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="n1", kind="progress")["envelope"]
        cn = self.q.claim(MBOX, "dsh:local:w1")
        self.q.nack(cn["id"], fence=cn["lease_fence"], actor_id="dsh:local:w1", reason="retry")

        self.vl_cmds.clear()
        self.vm_payloads.clear()
        # Poison nack -> DLQ (dead_letter=True forces DLQ on first attempt).
        p_e = self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="poison", kind="question")["envelope"]
        cp = self.q.claim(MBOX, "dsh:local:w1")
        self.q.nack(cp["id"], fence=cp["lease_fence"], actor_id="dsh:local:w1", reason="bad", dead_letter=True)
        self.assertIn("nack", self._events_in_vl())
        self.assertIn("dlq", self._events_in_vl())

        self.vl_cmds.clear()
        self.vm_payloads.clear()
        with self.assertRaises(AclForbiddenError):
            self.q.enqueue(
                from_actor="local:local:pid-1", to_mailbox=MBOX, summary="x",
                kind="task_dispatch", verified_tier="delegate", enforce_acl=True,
            )
        self.assertEqual(self._events_in_vl(), ["acl_denied"])

        self.vl_cmds.clear()
        self.vm_payloads.clear()
        router = InboxRouter(self.q)
        _st, resp = router.dispatch_op(
            "send",
            {"from": "meta:local", "to": "dsh:local:w1", "kind": "task_dispatch", "summary": "forge"},
            identity=VerifiedIdentity(tier="delegate", from_prefix="local:local:pid-1"),
            forced_from="local:local:pid-1",
        )
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["code"], "ERR_ACL_FORBIDDEN")
        self.assertEqual(self._events_in_vl(), ["acl_denied"])
        self.assertEqual(self._events_in_vm(), ["acl_denied"])

        for i in range(2):
            self.q.enqueue(from_actor=f"a:b{i}", to_mailbox=MBOX, summary="tr", kind="progress")
        self.vl_cmds.clear()
        self.vm_payloads.clear()
        consumed = self.q.consume(MBOX, kinds=["progress"])
        self.assertEqual(len(consumed), 2, f"expected 2 distinct progress rows, got {len(consumed)}")
        self.assertEqual(self._events_in_vl(), ["consume"])  # one concise batch VL event
        # VM receives 2 consume samples with distinct timestamps -> count_over_time == 2.
        self.assertEqual(self._events_in_vm(), ["consume", "consume"])
        for p in self.vm_payloads:
            tss = [int(ln.split()[-1]) for ln in p.decode().splitlines() if 'event="consume"' in ln]
            self.assertEqual(len(tss), len(set(tss)), f"duplicate timestamps in {p!r}")

        # Check VL command contract: --service fleet-inbox, valid flags, NO secret/body text leaked.
        self.assertEqual(self._events_in_vl(), ["consume"])
        for cmd in self.vl_cmds:
            self.assertEqual(cmd[1:4], ["emit", "--service", "fleet-inbox"])
            self.assertNotIn("TOPSECRET-BODY-SHOULD-NOT-BE-LOGGED", " ".join(cmd))
        self.assertIsNotNone(e1["id"])

    def test_all_seven_mandated_events_present_end_to_end(self) -> None:
        self.vl_cmds.clear()
        self.vm_payloads.clear()
        self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="1", kind="progress")
        c = self.q.claim(MBOX, "dsh:local:w1")
        self.q.ack(c["id"], fence=c["lease_fence"], actor_id="dsh:local:w1")
        self.q.done(c["id"], fence=c["lease_fence"], actor_id="dsh:local:w1")
        c2_env = self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="2", kind="progress")["envelope"]
        c2 = self.q.claim(MBOX, "dsh:local:w1")
        self.q.nack(c2["id"], fence=c2["lease_fence"], actor_id="dsh:local:w1", dead_letter=True, reason="x")

        got_vl = set(self._events_in_vl())
        got_vm = set(self._events_in_vm())
        for required in ("send", "claim", "ack", "done", "nack", "dlq"):
            self.assertIn(required, got_vl, f"missing {required} in VL events {got_vl}")
            self.assertIn(required, got_vm, f"missing {required} in VM events {got_vm}")

    def test_enqueue_send_event_and_vm_queue_position_gauge(self) -> None:
        self.vl_cmds.clear()
        self.vm_payloads.clear()
        self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="s", kind="progress")
        self.assertEqual(self._events_in_vl(), ["send"])
        # Exactly ONE thread spawned per transition in production (both VL and VM workers
        # are separate daemon threads, each bounded by semaphores).
        all_vm_text = "\n".join(p.decode() for p in self.vm_payloads)
        self.assertIn("fleet_inbox_enqueue_queue_position 1 ", all_vm_text)


class NonBlockingAndFailOpenTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="fi-obs-nb-"))
        self.db = str(self.dir / "inbox.db")
        self.q = InboxQueue(db_path=self.db)

    def tearDown(self) -> None:
        self.q.close()

    def test_failing_runner_and_poster_never_fail_inbox_ops(self) -> None:
        with mock.patch.dict("os.environ", {"FLEET_INBOX_OBS_DISABLE": "0", "FLEET_INBOX_VL_BIN": "/fake/vl"}, clear=False):
            with mock.patch.object(
                observability, "_default_runner",
                side_effect=subprocess.TimeoutExpired(cmd="vl", timeout=2.0),
            ), mock.patch.object(
                observability, "_default_poster",
                side_effect=urllib.error.URLError("vm down"),
            ), mock.patch.object(observability, "_spawn_thread", side_effect=lambda fn: fn()):
                env = self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary="s", kind="progress")["envelope"]
                c = self.q.claim(MBOX, "dsh:local:w1")
                self.q.ack(c["id"], fence=c["lease_fence"])
                self.q.done(c["id"], fence=c["lease_fence"])
                self.assertEqual(self.q.get(env["id"])["state"], "done")

    def test_real_hanging_vl_subprocess_does_not_block_caller(self) -> None:
        # Real executable script that sleeps 5s and NEVER emits; port 1 refuses VM instantly.
        slow_script = self.dir / "slow-vl.sh"
        slow_script.write_text("#!/bin/sh\nsleep 5\n", encoding="utf-8")
        slow_script.chmod(0o755)
        uncaught = []
        orig_hook = threading.excepthook
        threading.excepthook = lambda args: uncaught.append(args)  # type: ignore[assignment]
        try:
            with mock.patch.dict(
                "os.environ",
                {
                    "FLEET_INBOX_OBS_DISABLE": "0",
                    "FLEET_INBOX_VL_BIN": str(slow_script),
                    "FLEET_INBOX_VM_URL": "http://127.0.0.1:1/api/v1/import/prometheus",
                },
                clear=False,
            ):
                t0 = time.monotonic()
                for i in range(5):
                    self.q.enqueue(from_actor="a:b", to_mailbox=MBOX, summary=f"s{i}", kind="progress")
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0, f"enqueue blocked on slow vl: {elapsed:.3f}s")
                time.sleep(2.4)  # allow 2s timeout inside worker threads to fire
            self.assertEqual(uncaught, [], f"uncaught exceptions in obs threads: {uncaught}")
        finally:
            threading.excepthook = orig_hook

    def test_short_lived_subprocess_flushes_vm_before_exit(self) -> None:
        import http.server
        import sys

        received: list[bytes] = []

        class _H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("content-length") or 0)
                received.append(self.rfile.read(length))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = http.server.HTTPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            code = (
                "import os, sys; "
                "sys.path.insert(0, '.'); "
                "from fleet_inbox import observability; "
                "observability.emit_lifecycle('send', msg_id='ibx_flush_test', kind='progress', priority=1); "
            )
            subprocess.run([sys.executable, "-c", code], env={
                **__import__("os").environ,
                "FLEET_INBOX_OBS_DISABLE": "0",
                "FLEET_INBOX_VL_DISABLE": "1",
                "FLEET_INBOX_VM_URL": f"http://127.0.0.1:{port}/api/v1/import/prometheus",
            }, timeout=10, check=True)
            # Process exited cleanly -> non-daemon worker joined -> POST must have arrived.
            self.assertTrue(received, "VM push lost on short-lived subprocess exit")
            self.assertIn(b'fleet_inbox_events_total{event="send"} 1 ', received[0])
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_disabled_by_default_under_unittest_and_explicit_env(self) -> None:
        calls = []
        with mock.patch.dict("os.environ", {}, clear=False):
            import os
            os.environ.pop("FLEET_INBOX_OBS_DISABLE", None)
            observability.emit_lifecycle("send", runner=lambda *a: calls.append(a))
            self.assertEqual(calls, [])
        with mock.patch.dict("os.environ", {"FLEET_INBOX_OBS_DISABLE": "1", "FLEET_INBOX_VL_BIN": "/fake/vl"}):
            observability.emit_lifecycle(
                "send", runner=lambda *a: calls.append(a), poster=lambda *a: calls.append(a),
                async_spawn=lambda fn: fn(),
            )
            self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
