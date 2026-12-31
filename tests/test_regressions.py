"""Regression tests for durability, redaction, compression, and transport behavior.

Each test pins one fixed finding:
  * secret redaction  — inline env-style `*_KEY=`/`*_SECRET=` redaction + counting semantics
  * zstd compatibility — self-describing frames (known content size) + unknown-size decode tolerance
  * transport selection — transport `auto` ladder: stale explicit sock must not defeat DB isolation
  * MCP transport pinning  — MCP bridge pins --db/--transport (send/poll same store)
  * spool warning — unsigned maildir send carries a warnings field
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
import shutil
import subprocess
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent

import sys  # noqa: E402

sys.path.insert(0, str(REPO))

from fleet_inbox.secrets import KnownSecretsScrubber  # noqa: E402
from fleet_inbox import zstdcodec  # noqa: E402
from fleet_inbox.cli import _resolve_transport  # noqa: E402
from fleet_inbox.maildir import MaildirSpool  # noqa: E402
from fleet_inbox.queue import InboxQueue  # noqa: E402
from fleet_inbox.secrets import KnownSecretsScrubber as Scrubber  # noqa: E402
import argparse  # noqa: E402

CANARY32 = "5c93abdb87a41cd33338ef62c5590dead"


class FSecKvEnvStyle(unittest.TestCase):
    """secret redaction: generic env-style KEY=/SECRET= values must be redacted pre-WAL."""

    def setUp(self) -> None:
        self.s = KnownSecretsScrubber(load_env=False)

    def test_canary_key_redacted(self) -> None:
        out, hits, kinds = self.s.scrub_text(f"TEST_CANARY_KEY={CANARY32}")
        self.assertEqual(hits, 1)
        self.assertNotIn(CANARY32, out)
        self.assertIn("[REDACTED:SECRET_VALUE]", out)
        self.assertIn("kv_secret_env_style", kinds)

    def test_generic_secret_redacted(self) -> None:
        out, hits, _ = self.s.scrub_text(f"MY_DB_SECRET={CANARY32}")
        self.assertEqual(hits, 1)
        self.assertNotIn(CANARY32, out)

    def test_denylisted_session_token_preserved(self) -> None:
        out, hits, _ = self.s.scrub_text(f"session_token={CANARY32}")
        self.assertEqual(hits, 0)
        self.assertIn(CANARY32, out)

    def test_non_secret_path_preserved(self) -> None:
        out, hits, _ = self.s.scrub_text("db_path=/tmp/x/y/z")
        self.assertEqual(hits, 0)
        self.assertEqual(out, "db_path=/tmp/x/y/z")

    def test_placeholder_short_value_preserved(self) -> None:
        out, hits, _ = self.s.scrub_text("password=changeme")
        self.assertEqual(hits, 0)

    def test_preserved_match_does_not_inflate_hits(self) -> None:
        # rev-e3-era counting bug: function rules counted no-op matches
        _, hits, _ = self.s.scrub_text(f"session_token={CANARY32}")
        self.assertEqual(hits, 0)


class FZstdSelfDescribingFrames(unittest.TestCase):
    """zstd compatibility: writer emits frames with KNOWN content size; decoder tolerates unknown too."""

    def test_compressed_frame_declares_content_size(self) -> None:
        payload = json.dumps({"summary": "hello regression", "n": 42}).encode()
        frame = zstdcodec.compress(payload)
        declared = zstdcodec.content_size(frame)
        self.assertGreater(declared, 0, "frame must carry a known content size")
        self.assertEqual(zstdcodec.decompress(frame), payload)

    def test_unknown_content_size_frame_still_decodes(self) -> None:
        payload = b"unknown-size frame tolerance check " * 20
        zstd_bin = shutil.which("zstd")
        if zstd_bin is None:
            self.skipTest("no zstd CLI to build an unknown-size frame")
        # stdin pipe => CLI writes a frame with UNKNOWN content size (the old bug shape)
        proc = subprocess.run([zstd_bin, "-q", "-c", "-"], input=payload,
                              capture_output=True, check=True, timeout=15)
        frame = proc.stdout
        self.assertEqual(zstdcodec.content_size(frame), -1, "expected an unknown-size frame")
        self.assertEqual(zstdcodec.decompress(frame), payload)

    def test_adapter_decode_codec1_roundtrip(self) -> None:
        from adapters.dsh_adapter import decode_dsh_payload

        payload = {"name": "ask_user_question", "arguments": {"q": "ping?"}}
        frame = zstdcodec.compress(json.dumps(payload).encode())
        self.assertEqual(decode_dsh_payload(1, frame), payload)

    def test_nudges_compress_uses_shared_codec(self) -> None:
        from fleet_inbox.nudges import _compress_zstd

        frame = _compress_zstd(b"nudges cold archive line\n" * 10)
        self.assertGreater(zstdcodec.content_size(frame), 0)


def _mkargs(**kw):
    d = dict(transport=None, sock_path=None, http_url=None, db_path=None,
             spool_dir=None, command="send")
    d.update(kw)
    return argparse.Namespace(**d)


class FAutoTransportLadder(unittest.TestCase):
    """transport selection: explicit-DB isolation must outrank a stale explicit sock."""

    def setUp(self) -> None:
        self._old = {k: os.environ.pop(k) for k in ("FLEET_INBOX_SOCK", "FLEET_INBOX_DB",
                                                    "FLEET_INBOX_SPOOL_DIR", "FLEET_INBOX_HTTP_URL",
                                                    "FLEET_INBOX_TRANSPORT") if k in os.environ}
        self.stale_sock = "/tmp/fleet-inbox-regression-stale.sock"

    def tearDown(self) -> None:
        os.environ.update(self._old)

    def test_stale_explicit_sock_with_db_returns_sqlite(self) -> None:
        os.environ["FLEET_INBOX_SOCK"] = self.stale_sock
        args = _mkargs(db_path="var/regression/test-inbox.db")
        self.assertEqual(_resolve_transport(args), "sqlite")

    def test_stale_explicit_sock_send_with_spool_and_no_db_returns_maildir(self) -> None:
        os.environ["FLEET_INBOX_SOCK"] = self.stale_sock
        os.environ["FLEET_INBOX_SPOOL_DIR"] = "/tmp/fleet-inbox-regression-spool"
        self.assertEqual(_resolve_transport(_mkargs()), "maildir")

    def test_explicit_db_without_sock_returns_sqlite_even_if_default_sock_live(self) -> None:
        # hole (a): the default prod socket may be LIVE — DB isolation still wins
        self.assertEqual(_resolve_transport(_mkargs(db_path="x/test-inbox.db")), "sqlite")

    def test_explicit_transport_wins(self) -> None:
        os.environ["FLEET_INBOX_SOCK"] = self.stale_sock
        self.assertEqual(_resolve_transport(_mkargs(transport="sqlite")), "sqlite")


class FSpoolWarnings(unittest.TestCase):
    """spool warning: unsigned spool send must warn about future drain quarantine."""

    def _spool(self) -> MaildirSpool:
        return MaildirSpool(spool_dir=Path(self.tmp.name))

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.q = InboxQueue(db_path=Path(self.tmp.name) / "q.db",
                            scrubber=Scrubber(load_env=False))

    def tearDown(self) -> None:
        self.q.close()
        self.tmp.cleanup()

    def test_unsigned_send_has_warnings(self) -> None:
        res = self._spool().spool_send({
            "from": "dsh:local:regression-meta", "to": "dsh:local:regression-worker-a",
            "kind": "task_dispatch", "priority": 1, "summary": "unsigned", "thread_id": "t",
        })
        self.assertTrue(res["ok"])
        self.assertFalse(res["has_auth_token"])
        self.assertTrue(res.get("warnings"))

    def test_signed_send_has_no_warnings(self) -> None:
        key = os.urandom(32)
        res = self._spool().spool_send({
            "from": "dsh:local:regression-meta", "to": "dsh:local:regression-worker-a",
            "kind": "task_dispatch", "priority": 1, "summary": "signed", "thread_id": "t",
        }, auth_token="tok")
        self.assertTrue(res["has_auth_token"])
        self.assertNotIn("warnings", res)


@unittest.skipUnless(shutil.which("node"), "node not available")
class FMcpBridgePinnedTransport(unittest.TestCase):
    """MCP transport pinning: the MCP bridge must land inbox_send in the SAME store inbox_poll reads."""

    def test_mcp_send_reaches_pinned_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "mcp-pin.db"
            env = {k: v for k, v in os.environ.items() if not k.startswith("FLEET_INBOX_")}
            env["FLEET_INBOX_DB"] = str(db)
            env["FLEET_INBOX_TRANSPORT"] = "sqlite"
            env["FLEET_INBOX_SOCK"] = str(Path(tmp) / "stale.sock")  # must NOT divert to maildir
            env["FLEET_INBOX_SPOOL_DIR"] = str(Path(tmp) / "spool")
            proc = subprocess.Popen(["node", str(REPO / "mcp" / "fleet-inbox-mcp.mjs")],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, text=True, env=env, cwd=str(REPO))

            def call(mid, method, params):
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method,
                                             "params": params}) + "\n")
                proc.stdin.flush()
                import time
                deadline = __import__("time").time() + 15
                while __import__("time").time() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if msg.get("id") == mid:
                        return msg
                return None

            try:
                call(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                       "clientInfo": {"name": "t", "version": "1"}})
                resp = call(2, "tools/call", {"name": "inbox_send", "arguments": {
                    "from": "dsh:local:regression-meta", "to": "dsh:local:regression-worker-a",
                    "kind": "task_dispatch", "priority": 1,
                    "summary": "MCP pin regression", "thread_id": "mcp-pin"}})
                text = (((resp or {}).get("result") or {}).get("content") or [{}])[0].get("text", "")
                payload = json.loads(text)
                self.assertTrue(payload.get("ok"), text)
                self.assertNotEqual(payload.get("transport"), "maildir",
                                    "bridge must never default to the maildir spool")
                conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                try:
                    n = conn.execute(
                        "SELECT count(*) FROM inbox_messages WHERE payload_json LIKE '%MCP pin regression%'"
                    ).fetchone()[0]
                finally:
                    conn.close()
                self.assertEqual(n, 1, "message must land in the pinned DB")
            finally:
                try:
                    proc.stdin.close()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                finally:
                    proc.stdin.close()
                    proc.stdout.close()


if __name__ == "__main__":
    unittest.main()
