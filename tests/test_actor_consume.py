"""Tests for `send --actor` semantic label and `consume` meta triage."""
from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from fleet_inbox import cli
from fleet_inbox.client import uds_call
from fleet_inbox.queue import InboxQueue
from fleet_inbox.schema import AclForbiddenError, ValidationError
from fleet_inbox.security import mint_token, verify_token
from fleet_inbox.server import InboxRouter, UnixInboxServer

CONSUMER = "meta:local"


class ActorAndConsumeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="fi-ac-test-"))
        self.db = str(self.dir / "inbox.db")
        self.q = InboxQueue(db_path=self.db)

    def tearDown(self) -> None:
        self.q.close()

    def _enq(self, kind: str = "progress", priority: int = 2, sender: str = "local:local:pid-55591", **kw):
        return self.q.enqueue(
            from_actor=sender,
            to_mailbox=CONSUMER,
            summary=kw.pop("summary", f"msg {kind}"),
            kind=kind,
            priority=priority,
            **kw,
        )["envelope"]

    def test_cli_send_actor_and_poll_display(self) -> None:
        with redirect_stdout(io.StringIO()):
            rc = cli.main([
                "--db", self.db, "--transport", "sqlite", "--json",
                "send", "--to", CONSUMER, "--kind", "progress", "--summary", "step done",
                "--from", "local:local:pid-777", "--actor", "dsh:local:dw200-tts",
            ])
        self.assertEqual(rc, 0)
        # Capture JSON outputs via redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc2 = cli.main([
                "--db", self.db, "--transport", "sqlite", "--json",
                "send", "--to", CONSUMER, "--kind", "progress", "--summary", "second",
                "--from", "local:local:pid-777", "--actor", "dsh:local:agkz-widget",
            ])
        self.assertEqual(rc2, 0)
        sent = json.loads(buf.getvalue().strip())
        self.assertEqual(sent["envelope"]["payload"]["actor_label"], "dsh:local:agkz-widget")
        self.assertEqual(sent["envelope"]["actor_label"], "dsh:local:agkz-widget")
        self.assertEqual(sent["envelope"]["from"], "local:local:pid-777")

        buf_txt = io.StringIO()
        with redirect_stdout(buf_txt):
            rc3 = cli.main(["--db", self.db, "--transport", "sqlite", "poll", "--to", CONSUMER])
        self.assertEqual(rc3, 0)
        txt = buf_txt.getvalue()
        self.assertIn("from=local:local:pid-777 actor=dsh:local:agkz-widget", txt)

    def test_uds_forces_from_and_acl_forbids_forged_dispatch_even_with_actor(self) -> None:
        router = InboxRouter(self.q)
        sock_path = str(self.dir / "test.sock")
        srv = UnixInboxServer(router, sock_path=sock_path)
        srv.start()
        try:
            ok_resp = uds_call(
                "send",
                {"from": "dsh:local:spoofed", "to": CONSUMER, "kind": "progress", "summary": "hi",
                 "actor_label": "dsh:local:real-worker"},
                sock_path=sock_path,
            )
            self.assertTrue(ok_resp.get("ok"), ok_resp)
            env = ok_resp["envelope"]
            # UDS LOCAL_PEERPID forces verified from despite requested_from AND actor_label.
            self.assertRegex(env["from"], r"^local:local:pid-\d+$")
            self.assertNotEqual(env["from"], "dsh:local:spoofed")
            self.assertEqual(env["actor_label"], "dsh:local:real-worker")

            forged = uds_call(
                "send",
                {"from": "meta:local", "to": "dsh:local:worker", "kind": "task_dispatch",
                 "summary": "forge dispatch", "actor_label": "dsh:local:innocent"},
                sock_path=sock_path,
            )
            self.assertFalse(forged.get("ok"))
            self.assertEqual(forged.get("code"), "ERR_ACL_FORBIDDEN")
        finally:
            srv.stop()

    def test_hmac_token_from_prefix_preserved_with_actor_label(self) -> None:
        key = b"k" * 32
        router = InboxRouter(self.q, hmac_key=key)
        tok = mint_token(key, tier="meta_manager", from_prefix="dsh:local:child1", ttl_s=300)
        ident = verify_token(key, tok)
        status, res = router.dispatch_op(
            "send",
            {"from": "dsh:local:child1", "to": CONSUMER, "kind": "progress", "summary": "s",
             "actor_label": "child1-alias"},
            identity=ident,
        )
        self.assertEqual(status, 200, res)
        self.assertEqual(res["envelope"]["from"], "dsh:local:child1")
        self.assertEqual(res["envelope"]["actor_label"], "child1-alias")

        _st, bad = router.dispatch_op(
            "send",
            {"from": "dsh:local:other", "to": CONSUMER, "kind": "progress", "summary": "s",
             "actor_label": "child1-alias"},
            identity=ident,
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["code"], "ERR_ACL_FORBIDDEN")
        # Direct queue enforce_acl negative control still raises AclForbiddenError.
        with self.assertRaises(AclForbiddenError):
            self.q.enqueue(
                from_actor="local:local:pid-1", to_mailbox=CONSUMER, summary="x",
                kind="task_dispatch", verified_tier="delegate", enforce_acl=True,
            )

    def test_consume_respects_foreign_leases_and_default_kinds_and_limit(self) -> None:
        # Active foreign lease on progress — must NOT be consumed.
        foreign = self._enq(kind="progress", priority=1, summary="foreign leased")
        claimed = self.q.claim(CONSUMER, "dsh:local:other-worker")
        self.assertEqual(claimed["id"], foreign["id"])
        old_fence = claimed["lease_fence"]

        p0_prog = self._enq(kind="progress", priority=0, summary="p0 progress", idempotency_key="p0p")
        rv = self._enq(kind="result_verdict", priority=2, summary="verdict")
        alert = self._enq(kind="system_alert", priority=0, summary="p0 alert")
        question = self._enq(kind="question", priority=1, summary="question")

        items = self.q.consume(CONSUMER, limit=2)
        ids = [m["id"] for m in items]
        # Only progress + result_verdict by default, ordered by priority ASC: p0_prog first, then rv (limit 2).
        self.assertEqual(ids, [p0_prog["id"], rv["id"]])
        for m in items:
            self.assertEqual(m["state"], "done")
        # Foreign lease untouched and can still be acked/done by owner with original fence.
        still = self.q.get(foreign["id"])
        self.assertEqual(still["state"], "leased")
        self.assertEqual(still["lease_fence"], old_fence)
        acked = self.q.ack(foreign["id"], fence=old_fence, actor_id="dsh:local:other-worker")
        self.assertEqual(acked["state"], "acked")

        # system_alert P0 and question NOT consumed by default.
        self.assertEqual(self.q.get(alert["id"])["state"], "queued")
        self.assertEqual(self.q.get(question["id"])["state"], "queued")

        # Explicit kind list consumes question only.
        q_items = self.q.consume(CONSUMER, kinds=["question"])
        self.assertEqual([m["id"] for m in q_items], [question["id"]])

        # Explicit all kinds consumes remaining system_alert (not foreign lease/acked).
        all_items = self.q.consume(CONSUMER, kinds="all")
        self.assertIn(alert["id"], [m["id"] for m in all_items])
        self.assertEqual(self.q.get(foreign["id"])["state"], "acked")

        # Lease fence bumped on consumed rows.
        self.assertGreater(self.q.get(rv["id"])["lease_fence"], 0)

        for bad_limit in (0, 501, True):
            with self.assertRaises(ValidationError):
                self.q.consume(CONSUMER, limit=bad_limit)
        with self.assertRaises(ValidationError):
            self.q.consume(CONSUMER, kinds=["not_a_kind"])

    def test_cli_consume_sqlite_json_and_validation_exit_codes(self) -> None:
        e1 = self._enq(kind="progress")
        e2 = self._enq(kind="system_alert", priority=0)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main([
                "--db", self.db, "--transport", "sqlite", "--json",
                "consume", "--to", CONSUMER, "--kind", "progress,result_verdict", "--limit", "10",
            ])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue().strip())
        self.assertTrue(out["ok"])
        self.assertEqual(out["consumed_count"], 1)
        self.assertEqual(out["ids"], [e1["id"]])
        self.assertEqual(self.q.get(e2["id"])["state"], "queued")

        for bad_args in (["--kind", "bogus"], ["--limit", "0"]):
            b2 = io.StringIO()
            with redirect_stdout(b2):
                rc_bad = cli.main([
                    "--db", self.db, "--transport", "sqlite", "--json",
                    "consume", "--to", CONSUMER, *bad_args,
                ])
            self.assertEqual(rc_bad, 2, b2.getvalue())

    def test_remote_consume_native_and_fallback_over_pre_upgrade_server(self) -> None:
        # Seed P2 progress, P4 result_verdict (priority 2 vs 4), and P0 alert.
        m1 = self._enq(kind="progress", priority=2, summary="a")
        m2 = self._enq(kind="result_verdict", priority=2, summary="b")
        alert = self._enq(kind="system_alert", priority=0, summary="keep alert")
        router = InboxRouter(self.q)

        def fake_uds_old(op, params, **kw):
            # Simulates pre-upgrade embedding server InboxRouter without `consume` op.
            if op == "consume":
                return {"v": 1, "ok": False, "code": "ERR_VALIDATION",
                        "error": "unknown inbox operation: 'consume'"}
            status, body = router.dispatch_op("claim" if op == "claim" else op, params,
                                             identity=__import__("fleet_inbox.security", fromlist=["VerifiedIdentity"]).VerifiedIdentity(tier="delegate"))
            return body

        ns = Namespace(
            to_mailbox=CONSUMER, kinds="progress,result_verdict", limit=5, actor_id="meta:consume",
            priority_max=None, result_summary="", auth_token=None, sock_path=None, http_url=None,
        )
        buf = io.StringIO()
        with mock.patch.object(cli, "uds_call", side_effect=fake_uds_old), redirect_stdout(buf):
            rc = cli._run_consume_remote("uds", ns, as_json=True)
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue().strip())
        self.assertEqual(out.get("via"), "claim-done-fallback")
        self.assertEqual(out["consumed_count"], 2)
        self.assertEqual({m["id"] for m in out["messages"]}, {m1["id"], m2["id"]})
        self.assertTrue(all(m["state"] == "done" for m in out["messages"]))
        self.assertEqual(self.q.get(alert["id"])["state"], "queued")

        # Native remote consume path (no fallback) when server supports it.
        self._enq(kind="progress", summary="new-progress")
        native_called = []

        def fake_uds_new(op, params, **kw):
            native_called.append(op)
            status, body = router.dispatch_op(op, params, identity=__import__("fleet_inbox.security", fromlist=["VerifiedIdentity"]).VerifiedIdentity(tier="delegate"))
            return body

        buf2 = io.StringIO()
        with mock.patch.object(cli, "uds_call", side_effect=fake_uds_new), redirect_stdout(buf2):
            rc2 = cli._run_consume_remote("uds", ns, as_json=True)
        self.assertEqual(rc2, 0)
        self.assertEqual(native_called, ["consume"])
        self.assertEqual(json.loads(buf2.getvalue().strip())["consumed_count"], 1)


    def test_remote_consume_fallback_rejects_bad_inputs_and_claim_errors(self) -> None:
        calls = []

        def fake_old(op, params, **kw):
            calls.append(op)
            if op == "consume":
                return {"v": 1, "ok": False, "code": "ERR_VALIDATION",
                        "error": "unknown inbox operation: 'consume'"}
            if op == "claim":
                return {"v": 1, "ok": False, "code": "ERR_AUTH_REQUIRED", "error": "token expired"}
            return {"v": 1, "ok": False, "code": "ERR_INTERNAL", "error": "unexpected"}

        for bad_cli in (
            ["--kind", "bogus"],
            ["--kind", ""],
            ["--limit", "0"],
            ["--priority-max", "9"],
        ):
            calls.clear()
            buf = io.StringIO()
            with mock.patch.object(cli, "uds_call", side_effect=fake_old), redirect_stdout(buf):
                rc = cli.main([
                    "--transport", "uds", "--sock", "/tmp/nonexistent-test.sock", "--json",
                    "consume", "--to", CONSUMER, *bad_cli,
                ])
            self.assertEqual(rc, 2, f"args {bad_cli} must exit 2, got {rc}: {buf.getvalue()}")
            self.assertEqual(calls, [], f"no remote calls allowed for invalid local args {bad_cli}: {calls}")
            self.assertFalse(json.loads(buf.getvalue().strip()).get("ok", True) and rc == 0)

        # Bad --to URI rejected locally with rc=2 and zero remote calls.
        calls.clear()
        buf_to = io.StringIO()
        with mock.patch.object(cli, "uds_call", side_effect=fake_old), redirect_stdout(buf_to):
            rc_to = cli.main([
                "--transport", "uds", "--sock", "/tmp/nonexistent-test.sock", "--json",
                "consume", "--to", "BAD UPPER SPACE",
            ])
        self.assertEqual(rc_to, 2)
        self.assertEqual(calls, [])

        # Valid args but claim fails with AUTH error during fallback -> non-zero exit, ok:false.
        buf_auth = io.StringIO()
        with mock.patch.object(cli, "uds_call", side_effect=fake_old), redirect_stdout(buf_auth):
            rc_auth = cli.main([
                "--transport", "uds", "--sock", "/tmp/nonexistent-test.sock", "--json",
                "consume", "--to", CONSUMER, "--kind", "progress",
            ])
        self.assertEqual(rc_auth, 2, buf_auth.getvalue())
        out_auth = json.loads(buf_auth.getvalue().strip())
        self.assertFalse(out_auth["ok"])
        self.assertEqual(out_auth["code"], "ERR_AUTH_REQUIRED")

    def test_remote_consume_fallback_done_failure_releases_and_reports_nonzero(self) -> None:
        router = InboxRouter(self.q)
        from fleet_inbox.security import VerifiedIdentity
        ident = VerifiedIdentity(tier="delegate", from_prefix="*")
        m1 = self._enq(kind="progress", summary="will fail close")
        m2 = self._enq(kind="progress", summary="also fail close", thread_id="thread:other")

        def fake_uds(op, params, **kw):
            if op == "consume":
                return {"v": 1, "ok": False, "code": "ERR_VALIDATION",
                        "error": "unknown inbox operation: 'consume'"}
            if op == "done":
                return {"v": 1, "ok": False, "code": "ERR_INTERNAL", "error": "forced done failure"}
            status, body = router.dispatch_op(op, params, identity=ident)
            return body

        buf = io.StringIO()
        with mock.patch.object(cli, "uds_call", side_effect=fake_uds), redirect_stdout(buf):
            rc = cli.main([
                "--transport", "uds", "--sock", "/tmp/fake-old.sock", "--json",
                "consume", "--to", CONSUMER, "--kind", "progress", "--limit", "5",
            ])
        self.assertNotEqual(rc, 0)
        out = json.loads(buf.getvalue().strip())
        self.assertFalse(out["ok"])
        self.assertGreaterEqual(len(out["failed_ids"]), 1)
        self.assertGreaterEqual(len(out["released_ids"]), 1)
        # Released envelopes must NOT be stranded as leased to meta:consume for 120s.
        for mid in (m1["id"], m2["id"]):
            row = self.q.get(mid)
            self.assertNotEqual(row["state"], "leased", f"{mid} stranded leased: {row}")
            self.assertIsNone(row["lease_expires_at_ms"])

    def test_actor_label_single_line_and_coalesce_fresh_carrier(self) -> None:
        e = self.q.enqueue(
            from_actor="local:local:pid-9", to_mailbox=CONSUMER, summary="x",
            kind="progress", actor_label="line1\nINJECTED fake row",
        )["envelope"]
        self.assertNotIn("\n", e["actor_label"])
        self.assertEqual(e["actor_label"], "line1 INJECTED fake row")

        # Coalesced progress with explicit worker_codename updates carrier so actor_label not stale.
        self.q.enqueue(
            from_actor="local:local:pid-9", to_mailbox=CONSUMER, summary="x2",
            kind="progress", thread_id=e["thread_id"], actor_label="label-A",
        )
        coalesced = self.q.enqueue(
            from_actor="local:local:pid-9", to_mailbox=CONSUMER, summary="x3",
            kind="progress", thread_id=e["thread_id"], worker_codename="workerB",
        )
        self.assertTrue(coalesced["coalesced"])
        self.assertEqual(coalesced["envelope"]["actor_label"], "workerB")


if __name__ == "__main__":
    unittest.main()
