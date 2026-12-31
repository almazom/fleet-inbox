"""Maildir spool tests (CLI transport / spool transport):
- Atomic tmp/ -> new/ -> cur/ rename with 0700 dirs and 0600 files
- Signed Maildir preserving meta_manager identity across proxy reloads
- Tampered HMAC & forged verified_tier quarantine
- Unsigned drops forced to unverified_spool + spool:local:<ulid>
- Corrupt JSON KnownSecrets-scrubbed BEFORE dead/ & inbox_dlq persistence
- Bounded 64 files/tick drain cap preserving ULID FIFO order
- CLI `--transport maildir` send + `drain` round-trip
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_BIN = REPO_ROOT / "bin" / "fleet-inbox"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleet_inbox.maildir import MAX_SPOOL_DRAIN_PER_TICK, MaildirSpool  # noqa: E402
from fleet_inbox.queue import InboxQueue  # noqa: E402
from fleet_inbox.secrets import KnownSecretsScrubber  # noqa: E402
from fleet_inbox.security import ensure_hmac_key, mint_token  # noqa: E402


class TestMaildirSpool(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fleet-inbox-maildir-")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "inbox.db"
        self.spool_dir = self.tmp_dir / "spool"
        self.key_path = self.tmp_dir / "hmac.key"
        self.hmac_key = ensure_hmac_key(self.key_path, create=True)
        self.scrubber = KnownSecretsScrubber(
            load_env=False,
            extra_secrets=["SpoolCanarySecret_551199!"],
        )
        self.q = InboxQueue(db_path=self.db_path, scrubber=self.scrubber)
        self.spool = MaildirSpool(self.spool_dir, hmac_key=self.hmac_key, scrubber=self.scrubber)
        self.base_ms = 1_760_000_000_000

    def tearDown(self) -> None:
        self.q.close()
        self._tmp.cleanup()

    def test_atomic_signed_maildir_preserves_meta_manager_identity(self) -> None:
        now_s = self.base_ms // 1000
        mm_token = mint_token(
            self.hmac_key,
            tier="meta_manager",
            from_prefix="agy:local:",
            ttl_s=3600,
            now_s=now_s,
        )
        spooled = self.spool.spool_send(
            {
                "from": "agy:local:ide:f17bd8cf",
                "to": "dsh:local:w1",
                "kind": "steer",
                "priority": 1,
                "summary": "Survive proxy reload with meta_manager tier",
                "verified_tier": "operator",  # client-asserted tier must be stripped
            },
            auth_token=mm_token,
            sign=True,
            now_ms=self.base_ms,
        )
        self.assertTrue(spooled["ok"])
        self.assertTrue(spooled["signed"])
        new_file = Path(spooled["path"])
        self.assertTrue(new_file.exists())
        self.assertEqual(new_file.parent, self.spool.new_dir)
        self.assertEqual(list(self.spool.tmp_dir.iterdir()), [])
        self.assertEqual(stat.S_IMODE(os.stat(new_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.spool.new_dir).st_mode), 0o700)

        # Drain into SQLite WAL (simulating proxy coming back up)
        drained = self.spool.drain_tick(self.q, now_ms=self.base_ms + 500)
        self.assertEqual(drained["drained_count"], 1)
        self.assertEqual(drained["quarantined_count"], 0)
        self.assertEqual(drained["remaining"], 0)
        self.assertFalse(new_file.exists())
        self.assertEqual(list(self.spool.cur_dir.iterdir()), [])

        msgs = self.q.poll("dsh:local:w1", now_ms=self.base_ms + 1000)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["verified_tier"], "meta_manager")
        self.assertEqual(msgs[0]["from"], "agy:local:ide:f17bd8cf")
        self.assertEqual(msgs[0]["kind"], "steer")

    def test_tampered_hmac_and_unsigned_unverified_spool_acl(self) -> None:
        now_s = self.base_ms // 1000
        mm_token = mint_token(self.hmac_key, tier="meta_manager", from_prefix="meta:local", ttl_s=3600, now_s=now_s)

        # 1. Signed file tampered on disk -> quarantined to dead/ + inbox_dlq(acl_forbidden)
        sp = self.spool.spool_send(
            {
                "from": "meta:local",
                "to": "dsh:local:w1",
                "kind": "steer",
                "priority": 1,
                "summary": "Original instruction",
            },
            auth_token=mm_token,
            sign=True,
            now_ms=self.base_ms,
        )
        p_tamper = Path(sp["path"])
        doc = json.loads(p_tamper.read_text(encoding="utf-8"))
        doc["summary"] = "TAMPERED instruction"
        p_tamper.write_text(json.dumps(doc), encoding="utf-8")

        # 2. Unsigned file trying to spoof verified_tier='operator' & send 'steer' -> quarantined!
        self.spool.spool_send(
            {
                "from": "role:operator",
                "to": "dsh:local:w1",
                "kind": "steer",
                "priority": 1,
                "summary": "Forged unsigned steer",
                "verified_tier": "operator",
            },
            auth_token=None,
            sign=False,
            now_ms=self.base_ms + 10,
        )

        # 3. Unsigned question -> admitted strictly as unverified_spool + spool:local:<ulid>
        self.spool.spool_send(
            {
                "from": "role:operator",
                "to": "role:meta-manager",
                "kind": "question",
                "priority": 2,
                "summary": "Benign offline drop",
            },
            auth_token=None,
            sign=False,
            now_ms=self.base_ms + 20,
        )

        res = self.spool.drain_tick(self.q, now_ms=self.base_ms + 100)
        self.assertEqual(res["drained_count"], 1)
        self.assertEqual(res["quarantined_count"], 2)
        self.assertEqual({q["reason_code"] for q in res["quarantined"]}, {"acl_forbidden"})

        polled = self.q.poll("role:meta-manager", now_ms=self.base_ms + 200)
        self.assertEqual(len(polled), 1)
        self.assertEqual(polled[0]["verified_tier"], "unverified_spool")
        self.assertTrue(polled[0]["from"].startswith("spool:local:"))

    def test_corrupt_json_scrubbed_before_dead_and_dlq(self) -> None:
        corrupt_path = self.spool.new_dir / "ibx_01k00000000000000000000009.json"
        canary_sk = "sk-" + "proj-BadSpoolKey1234567890abcdef"
        corrupt_path.write_text(
            '{"broken_json": "leaked SpoolCanarySecret_551199! ' + canary_sk + '"',
            encoding="utf-8",
        )

        res = self.spool.drain_tick(self.q, now_ms=self.base_ms)
        self.assertEqual(res["quarantined_count"], 1)
        self.assertEqual(res["quarantined"][0]["reason_code"], "schema_corrupt")

        dead_file = Path(res["quarantined"][0]["dead_path"])
        dead_text = dead_file.read_text(encoding="utf-8")
        self.assertNotIn("SpoolCanarySecret_551199!", dead_text)
        self.assertNotIn(canary_sk, dead_text)

        self.q._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        raw_db = self.db_path.read_bytes()
        self.assertNotIn(b"SpoolCanarySecret_551199!", raw_db)
        self.assertNotIn(canary_sk.encode("utf-8"), raw_db)

    def test_64_files_per_tick_drain_cap_in_ulid_order(self) -> None:
        total = 80
        for i in range(total):
            self.spool.spool_send(
                {
                    "to": "role:batch",
                    "kind": "question",
                    "priority": 2,
                    "summary": f"Spool msg #{i:03d}",
                },
                auth_token=None,
                sign=False,
                now_ms=self.base_ms + i,
            )

        self.assertEqual(self.spool.pending_count(), total)

        # Tick 1 drains strictly 64 files
        t1 = self.spool.drain_tick(self.q, max_files=MAX_SPOOL_DRAIN_PER_TICK, now_ms=self.base_ms + 5000)
        self.assertEqual(t1["drained_count"], 64)
        self.assertEqual(t1["remaining"], 16)

        # Tick 2 drains the remaining 16 files
        t2 = self.spool.drain_tick(self.q, max_files=MAX_SPOOL_DRAIN_PER_TICK, now_ms=self.base_ms + 6000)
        self.assertEqual(t2["drained_count"], 16)
        self.assertEqual(t2["remaining"], 0)

        polled = self.q.poll("role:batch", limit=100, now_ms=self.base_ms + 7000)
        self.assertEqual(len(polled), total)
        self.assertEqual(polled[0]["payload"]["summary"], "Spool msg #000")
        self.assertEqual(polled[-1]["payload"]["summary"], "Spool msg #079")

    def test_cli_maildir_transport_and_drain(self) -> None:
        mm_token = mint_token(self.hmac_key, tier="meta_manager", from_prefix="meta:local", ttl_s=3600)
        env = dict(os.environ)
        env["FLEET_INBOX_DB"] = str(self.db_path)
        env["FLEET_INBOX_SPOOL_DIR"] = str(self.spool_dir)
        env["FLEET_INBOX_HMAC_KEY_PATH"] = str(self.key_path)
        env["FLEET_INBOX_TOKEN"] = mm_token

        p_send = subprocess.run(
            [
                str(CLI_BIN),
                "--transport",
                "maildir",
                "send",
                "--from",
                "meta:local",
                "--to",
                "dsh:local:w7",
                "--kind",
                "task_dispatch",
                "--priority",
                "1",
                "--summary",
                "CLI Maildir signed dispatch",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(p_send.returncode, 0, p_send.stderr)
        d_send = json.loads(p_send.stdout)
        self.assertTrue(d_send["spooled"])
        self.assertTrue(d_send["signed"])

        p_drain = subprocess.run(
            [str(CLI_BIN), "drain", "--json"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(p_drain.returncode, 0, p_drain.stderr)
        d_drain = json.loads(p_drain.stdout)
        self.assertEqual(d_drain["drained_count"], 1)
        self.assertEqual(d_drain["drained"][0]["verified_tier"], "meta_manager")


if __name__ == "__main__":
    unittest.main(verbosity=2)
