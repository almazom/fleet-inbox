"""SQLite WAL Persistent Priority Queue Engine (durable queue).

Pure Python 3 stdlib implementation with:
- WAL + synchronous=NORMAL + busy_timeout=5000 + foreign_keys=ON
- Atomic BEGIN IMMEDIATE transactions with monotonic lease_fence fencing
- Pre-WAL KnownSecrets scrubbing (raw secrets never reach SQLite)
- Idempotent enqueue on (from_actor, idempotency_key) with queue position & voice receipt
- Priority ordering (priority ASC, created_at_ms ASC, seq_id ASC)
- Exponential-backoff nack -> DLQ after max_attempts
- Crash-safe expired-lease reaper & anti-graveyard TTL expiry / auto-archive
- In-place P3 progress coalescing, 20% P0-P2 headroom backpressure, and hop/cycle loop guard
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Iterable, TypeVar

from . import observability
from .config import db_path as configured_db_path
from .schema import (
    ACTIVE_STATES,
    AUTOMATED_LOOP_GUARD_KINDS,
    BACKPRESSURE_SOFT_CAP,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_TTL_BY_PRIORITY,
    MAX_BODY_BYTES,
    MAX_HOP_COUNT,
    MAX_QUEUED_PER_MAILBOX,
    MAX_SUMMARY_LEN,
    PRIVILEGED_CONTROL_KINDS,
    PRIVILEGED_TIERS,
    SCHEMA_VER,
    STATES,
    AclForbiddenError,
    BackpressureError,
    ConflictError,
    NotFoundError,
    ValidationError,
    build_voice_receipt,
    format_nonce_xml_fence,
    format_xml_fence,
    new_envelope_id,
    now_ms as _now_ms,
    sanitize_text,
    validate_actor_uri,
    validate_envelope_id,
    validate_evidence_sha,
    validate_idempotency_key,
    validate_kind,
    validate_lease_ttl,
    validate_max_attempts,
    validate_origin_chain,
    validate_payload,
    validate_priority,
    validate_state,
    validate_thread_id,
    validate_tier,
    validate_ttl,
    validate_verdict,
)
from .secrets import KnownSecretsScrubber

T = TypeVar("T")

DEFAULT_DB_RELATIVE = "~/.fleet-inbox/inbox.db"
DEFAULT_LEASE_TTL_S = 120
DEFAULT_ACK_TTL_S = 600
DEFAULT_BASE_BACKOFF_MS = 2000
DEFAULT_MAX_BACKOFF_MS = 300_000

_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS inbox_messages (
        id                   TEXT PRIMARY KEY,
        seq_id               INTEGER NOT NULL UNIQUE,
        schema_ver           INTEGER NOT NULL DEFAULT 1,
        from_actor           TEXT NOT NULL,
        to_mailbox           TEXT NOT NULL,
        resolved_to          TEXT NOT NULL,
        worker_codename      TEXT,
        priority             INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 4),
        kind                 TEXT NOT NULL CHECK (kind IN (
                                 'task_dispatch','result_verdict','question','approval_request',
                                 'steer','progress','nudge','ack_receipt','system_alert'
                             )),
        thread_id            TEXT NOT NULL,
        reply_to             TEXT,
        idempotency_key      TEXT NOT NULL,
        ttl_s                INTEGER NOT NULL CHECK (ttl_s BETWEEN 60 AND 604800),
        state                TEXT NOT NULL CHECK (state IN (
                                 'new','triaged','queued','leased','acked',
                                 'done','dead_letter','expired','archived'
                             )),
        created_at_ms        INTEGER NOT NULL,
        triaged_at_ms        INTEGER,
        queued_at_ms         INTEGER,
        updated_at_ms        INTEGER NOT NULL,
        expires_at_ms        INTEGER NOT NULL,
        next_eligible_at_ms  INTEGER NOT NULL DEFAULT 0,
        lease_owner          TEXT,
        lease_fence          INTEGER NOT NULL DEFAULT 0,
        lease_expires_at_ms  INTEGER,
        heartbeat_at_ms      INTEGER,
        ack_at_ms            INTEGER,
        done_at_ms           INTEGER,
        attempt_count        INTEGER NOT NULL DEFAULT 0,
        max_attempts         INTEGER NOT NULL DEFAULT 5,
        hop_count            INTEGER NOT NULL DEFAULT 0 CHECK (hop_count >= 0),
        origin_chain_json    TEXT NOT NULL DEFAULT '[]',
        verified_tier        TEXT NOT NULL DEFAULT 'delegate',
        redaction_hits       INTEGER NOT NULL DEFAULT 0,
        redaction_kinds_json TEXT NOT NULL DEFAULT '[]',
        voice_receipt        TEXT,
        result_summary       TEXT,
        result_verdict       TEXT,
        result_evidence_sha  TEXT,
        last_error           TEXT,
        payload_json         TEXT NOT NULL,
        UNIQUE (from_actor, idempotency_key)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_claim_head
        ON inbox_messages (resolved_to, state, priority ASC, created_at_ms ASC, seq_id ASC)
        WHERE state IN ('queued', 'leased', 'acked')
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_progress_coalesce
        ON inbox_messages (from_actor, resolved_to, thread_id, kind, state)
        WHERE kind = 'progress' AND state = 'queued'
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_operator_wait
        ON inbox_messages (resolved_to, priority ASC, created_at_ms ASC)
        WHERE state IN ('queued', 'leased', 'acked') AND priority <= 2
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_deadlines
        ON inbox_messages (state, lease_expires_at_ms, expires_at_ms)
        WHERE state IN ('new', 'triaged', 'queued', 'leased', 'acked')
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_nudge_due
        ON inbox_messages (queued_at_ms ASC)
        WHERE state IN ('queued', 'leased', 'acked') AND priority <= 1
    """,
    """
    CREATE TABLE IF NOT EXISTS inbox_lease_events (
        event_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        msg_id        TEXT NOT NULL REFERENCES inbox_messages(id) ON DELETE CASCADE,
        actor_id      TEXT NOT NULL,
        op            TEXT NOT NULL CHECK (op IN (
                          'enqueue','coalesce','claim','heartbeat','ack',
                          'done','nack','reap','dlq','expire','archive','replay'
                      )),
        fence         INTEGER NOT NULL,
        detail        TEXT NOT NULL DEFAULT '',
        created_at_ms INTEGER NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_inbox_lease_msg
        ON inbox_lease_events (msg_id, event_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS inbox_dlq (
        msg_id        TEXT PRIMARY KEY,
        from_actor    TEXT NOT NULL,
        to_mailbox    TEXT NOT NULL,
        kind          TEXT NOT NULL,
        reason_code   TEXT NOT NULL CHECK (reason_code IN (
                          'max_attempts_exceeded','hop_limit_loop','origin_cycle',
                          'schema_corrupt','acl_forbidden','explicit_poison'
                      )),
        last_error    TEXT NOT NULL,
        raw_envelope  TEXT NOT NULL,
        failed_at_ms  INTEGER NOT NULL,
        replay_count  INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS inbox_nudges (
        msg_id        TEXT NOT NULL,
        state_epoch   INTEGER NOT NULL,
        channel       TEXT NOT NULL CHECK (channel IN ('sse','mattermost','deltachat')),
        sent_at_ms    INTEGER NOT NULL,
        PRIMARY KEY (msg_id, state_epoch, channel)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS inbox_rate_limits (
        from_actor     TEXT PRIMARY KEY,
        tokens         REAL NOT NULL,
        last_refill_ms INTEGER NOT NULL,
        dropped_total  INTEGER NOT NULL DEFAULT 0
    )
    """,
)


def default_db_path() -> Path:
    """Resolve DB path from FLEET_INBOX_DB or the portable base directory."""
    return configured_db_path()


def _truncate_utf8(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _compute_backoff_ms(attempt_count: int, base_backoff_ms: int, max_backoff_ms: int) -> int:
    if base_backoff_ms <= 0:
        return 0
    exp = max(0, min(attempt_count, 20))
    return min(max_backoff_ms, base_backoff_ms * (1 << exp))


def _row_to_envelope(row: sqlite3.Row) -> dict[str, Any]:
    payload = json.loads(row["payload_json"])
    return {
        "schema_ver": row["schema_ver"],
        "id": row["id"],
        "seq_id": row["seq_id"],
        "from": row["from_actor"],
        "to": row["to_mailbox"],
        "resolved_to": row["resolved_to"],
        "worker_codename": row["worker_codename"],
        "priority": row["priority"],
        "kind": row["kind"],
        "thread_id": row["thread_id"],
        "reply_to": row["reply_to"],
        "idempotency_key": row["idempotency_key"],
        "ttl_s": row["ttl_s"],
        "state": row["state"],
        "created_at_ms": row["created_at_ms"],
        "triaged_at_ms": row["triaged_at_ms"],
        "queued_at_ms": row["queued_at_ms"],
        "updated_at_ms": row["updated_at_ms"],
        "expires_at_ms": row["expires_at_ms"],
        "next_eligible_at_ms": row["next_eligible_at_ms"],
        "lease_owner": row["lease_owner"],
        "lease_fence": row["lease_fence"],
        "lease_until": row["lease_expires_at_ms"],
        "lease_expires_at_ms": row["lease_expires_at_ms"],
        "heartbeat_at_ms": row["heartbeat_at_ms"],
        "ack_at_ms": row["ack_at_ms"],
        "done_at_ms": row["done_at_ms"],
        "attempt": row["attempt_count"],
        "attempt_count": row["attempt_count"],
        "max_attempts": row["max_attempts"],
        "hop_count": row["hop_count"],
        "origin_chain": json.loads(row["origin_chain_json"]),
        "verified_tier": row["verified_tier"],
        "redaction_hits": row["redaction_hits"],
        "redaction_kinds": json.loads(row["redaction_kinds_json"]),
        "voice_receipt": row["voice_receipt"],
        "result_summary": row["result_summary"],
        "result_verdict": row["result_verdict"],
        "result_evidence_sha": row["result_evidence_sha"],
        "last_error": row["last_error"],
        "payload": payload,
        "actor_label": payload.get("actor_label") or row["worker_codename"],
    }


def _sanitize_payload_strings(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    out["summary"] = sanitize_text(out["summary"])
    out["body"] = sanitize_text(out.get("body", ""))
    if "choices" in out and out["choices"] is not None:
        out["choices"] = [sanitize_text(c) for c in out["choices"]]
    if "artifact_refs" in out and out["artifact_refs"] is not None:
        out["artifact_refs"] = [sanitize_text(a) for a in out["artifact_refs"]]
    return out


class InboxQueue:
    """SQLite WAL persistent priority queue engine."""

    def __init__(
        self,
        db_path: str | os.PathLike[str] | None = None,
        *,
        scrubber: KnownSecretsScrubber | None = None,
        busy_timeout_ms: int = 5000,
    ) -> None:
        self.db_path = default_db_path() if db_path is None else Path(db_path).expanduser()
        self.scrubber = KnownSecretsScrubber() if scrubber is None else scrubber
        self.busy_timeout_ms = busy_timeout_ms
        self._lock = threading.RLock()

        is_memory = str(self.db_path) == ":memory:"
        if not is_memory:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.db_path.parent, 0o700)
            except OSError:
                pass

        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=max(5.0, busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_pragmas_and_schema()

        if not is_memory and self.db_path.exists():
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def _init_pragmas_and_schema(self) -> None:
        # Set busy_timeout FIRST so concurrent fresh-DB opens wait cleanly for WAL switch
        self._conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)};")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")

        def _apply_ddl(conn: sqlite3.Connection) -> None:
            for stmt in _DDL_STATEMENTS:
                conn.execute(stmt)

        self._run_write_tx(_apply_ddl)

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    def __enter__(self) -> InboxQueue:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _run_write_tx(self, fn: Callable[[sqlite3.Connection], T], *, max_retries: int = 40) -> T:
        """Execute `fn(conn)` inside an explicit BEGIN IMMEDIATE transaction with busy retry."""
        for attempt in range(max_retries):
            with self._lock:
                in_tx = False
                try:
                    self._conn.execute("BEGIN IMMEDIATE;")
                    in_tx = True
                    result = fn(self._conn)
                    self._conn.execute("COMMIT;")
                    in_tx = False
                    return result
                except sqlite3.OperationalError as exc:
                    if in_tx:
                        try:
                            self._conn.execute("ROLLBACK;")
                        except sqlite3.Error:
                            pass
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < max_retries - 1:
                        sleep_for = min(0.15, 0.005 * (1.25**attempt)) + random.uniform(0.0, 0.005)
                    else:
                        raise
                except Exception:
                    if in_tx:
                        try:
                            self._conn.execute("ROLLBACK;")
                        except sqlite3.Error:
                            pass
                    raise
            time.sleep(sleep_for)
        raise sqlite3.OperationalError("database remained locked after retries")

    def record_dlq_external(
        self,
        *,
        msg_id: str,
        from_actor: str,
        to_mailbox: str,
        kind: str,
        reason_code: str,
        last_error: str,
        raw_envelope: str,
        now_ms: int | None = None,
    ) -> None:
        """Record a pre-scrubbed external DLQ entry (e.g. corrupt/tampered Maildir drop)."""
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        scrubbed_err, _, _ = self.scrubber.scrub_text(sanitize_text(last_error))
        scrubbed_raw, _, _ = self.scrubber.scrub_text(raw_envelope)

        def _tx(conn: sqlite3.Connection) -> None:
            self._insert_dlq(
                conn,
                msg_id=msg_id,
                from_actor=from_actor,
                to_mailbox=to_mailbox,
                kind=kind,
                reason_code=reason_code,
                last_error=_truncate_utf8(scrubbed_err, 2048),
                raw_envelope=_truncate_utf8(scrubbed_raw, 65536),
                failed_at_ms=ts_ms,
            )

        self._run_write_tx(_tx)

    def _log_event(
        self,
        conn: sqlite3.Connection,
        msg_id: str,
        actor_id: str,
        op: str,
        fence: int,
        detail: str,
        ts_ms: int,
    ) -> None:
        conn.execute(
            """
            INSERT INTO inbox_lease_events (msg_id, actor_id, op, fence, detail, created_at_ms)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (msg_id, actor_id, op, fence, detail, ts_ms),
        )

    def _queue_position(
        self,
        conn: sqlite3.Connection,
        resolved_to: str,
        priority: int,
        created_at_ms: int,
        seq_id: int,
        ts_ms: int,
    ) -> int:
        row = conn.execute(
            """
            SELECT COUNT(*) AS ahead
              FROM inbox_messages
             WHERE resolved_to = ?
               AND state = 'queued'
               AND expires_at_ms > ?
               AND (
                   priority < ?
                   OR (priority = ? AND created_at_ms < ?)
                   OR (priority = ? AND created_at_ms = ? AND seq_id < ?)
               )
            """,
            (resolved_to, ts_ms, priority, priority, created_at_ms, priority, created_at_ms, seq_id),
        ).fetchone()
        return int(row["ahead"]) + 1

    def _insert_dlq(
        self,
        conn: sqlite3.Connection,
        *,
        msg_id: str,
        from_actor: str,
        to_mailbox: str,
        kind: str,
        reason_code: str,
        last_error: str,
        raw_envelope: str,
        failed_at_ms: int,
    ) -> None:
        conn.execute(
            """
            INSERT INTO inbox_dlq (
                msg_id, from_actor, to_mailbox, kind, reason_code,
                last_error, raw_envelope, failed_at_ms, replay_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
            ON CONFLICT(msg_id) DO UPDATE SET
                reason_code = excluded.reason_code,
                last_error = excluded.last_error,
                raw_envelope = excluded.raw_envelope,
                failed_at_ms = excluded.failed_at_ms
            """,
            (msg_id, from_actor, to_mailbox, kind, reason_code, last_error, raw_envelope, failed_at_ms),
        )

    def _reap_expired_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        to_mailbox: str | None,
        base_backoff_ms: int,
        max_backoff_ms: int,
        ts_ms: int,
    ) -> tuple[list[str], list[str]]:
        if to_mailbox is not None:
            expired_rows = conn.execute(
                """
                SELECT * FROM inbox_messages
                 WHERE resolved_to = ?
                   AND state IN ('leased', 'acked')
                   AND lease_expires_at_ms IS NOT NULL
                   AND lease_expires_at_ms <= ?
                 ORDER BY seq_id ASC
                """,
                (to_mailbox, ts_ms),
            ).fetchall()
        else:
            expired_rows = conn.execute(
                """
                SELECT * FROM inbox_messages
                 WHERE state IN ('leased', 'acked')
                   AND lease_expires_at_ms IS NOT NULL
                   AND lease_expires_at_ms <= ?
                 ORDER BY seq_id ASC
                """,
                (ts_ms,),
            ).fetchall()

        requeued: list[str] = []
        dead_lettered: list[str] = []

        for row in expired_rows:
            msg_id = row["id"]
            attempt_count = int(row["attempt_count"])
            max_attempts = int(row["max_attempts"])
            fence = int(row["lease_fence"])
            prev_owner = row["lease_owner"] or "reaper"

            if attempt_count >= max_attempts:
                err_msg = f"lease expired after {attempt_count}/{max_attempts} attempts (last owner: {prev_owner})"
                conn.execute(
                    """
                    UPDATE inbox_messages
                       SET state = 'dead_letter',
                           lease_owner = NULL,
                           lease_expires_at_ms = NULL,
                           last_error = ?,
                           updated_at_ms = ?
                     WHERE id = ?
                    """,
                    (err_msg, ts_ms, msg_id),
                )
                updated_row = conn.execute(
                    "SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)
                ).fetchone()
                self._insert_dlq(
                    conn,
                    msg_id=msg_id,
                    from_actor=row["from_actor"],
                    to_mailbox=row["to_mailbox"],
                    kind=row["kind"],
                    reason_code="max_attempts_exceeded",
                    last_error=err_msg,
                    raw_envelope=json.dumps(_row_to_envelope(updated_row), ensure_ascii=False),
                    failed_at_ms=ts_ms,
                )
                self._log_event(conn, msg_id, "reaper", "dlq", fence, err_msg, ts_ms)
                dead_lettered.append(msg_id)
            else:
                delay_ms = _compute_backoff_ms(attempt_count, base_backoff_ms, max_backoff_ms)
                err_msg = f"lease expired (owner={prev_owner}); requeued with backoff={delay_ms}ms"
                conn.execute(
                    """
                    UPDATE inbox_messages
                       SET state = 'queued',
                           lease_owner = NULL,
                           lease_expires_at_ms = NULL,
                           next_eligible_at_ms = ?,
                           last_error = ?,
                           updated_at_ms = ?
                     WHERE id = ?
                    """,
                    (ts_ms + delay_ms, err_msg, ts_ms, msg_id),
                )
                self._log_event(conn, msg_id, "reaper", "reap", fence, err_msg, ts_ms)
                requeued.append(msg_id)

        return requeued, dead_lettered

    def enqueue(
        self,
        *,
        from_actor: str,
        to_mailbox: str,
        summary: str,
        kind: str = "task_dispatch",
        priority: int = 2,
        body: str = "",
        thread_id: str | None = None,
        reply_to: str | None = None,
        idempotency_key: str | None = None,
        ttl_s: int | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        hop_count: int = 0,
        origin_chain: list[str] | None = None,
        verified_tier: str = "delegate",
        worker_codename: str | None = None,
        actor_label: str | None = None,
        verdict: str | None = None,
        confidence: float | None = None,
        evidence_sha: str | None = None,
        choices: list[str] | None = None,
        artifact_refs: list[str] | None = None,
        simple_ru: dict[str, Any] | None = None,
        rpc_correlation: dict[str, Any] | None = None,
        resolved_to: str | None = None,
        enforce_acl: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Validate, pre-WAL scrub, and atomically enqueue an Envelope v1 message."""
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        from_actor = validate_actor_uri(from_actor, "from")
        to_mailbox = validate_actor_uri(to_mailbox, "to")
        target = to_mailbox if resolved_to is None else validate_actor_uri(resolved_to, "resolved_to")
        priority = validate_priority(priority)
        kind = validate_kind(kind)
        if actor_label is not None:
            if not isinstance(actor_label, str) or not (1 <= len(actor_label.strip()) <= 128):
                raise ValidationError("actor_label must be a non-empty string of <= 128 chars")
            actor_label = actor_label.strip()
        verified_tier = validate_tier(verified_tier)
        max_attempts = validate_max_attempts(max_attempts)

        if enforce_acl and kind in PRIVILEGED_CONTROL_KINDS and verified_tier not in PRIVILEGED_TIERS:
            observability.emit_lifecycle(
                "acl_denied",
                kind=kind,
                priority=priority,
                from_actor=from_actor,
                to_mailbox=to_mailbox,
                level="warn",
                details=f"verified_tier={verified_tier}",
            )
            raise AclForbiddenError(
                f"tier {verified_tier!r} is not allowed to send privileged kind {kind!r}"
            )

        if ttl_s is None:
            ttl_s = DEFAULT_TTL_BY_PRIORITY[priority]
        ttl_s = validate_ttl(ttl_s)

        if reply_to is not None:
            reply_to = validate_envelope_id(reply_to, "reply_to")

        if isinstance(hop_count, bool) or not isinstance(hop_count, int) or hop_count < 0:
            raise ValidationError(f"hop_count must be integer >= 0, got {hop_count!r}")
        chain = validate_origin_chain(origin_chain)

        idem_key = uuid.uuid4().hex if idempotency_key is None else idempotency_key
        idem_key = validate_idempotency_key(idem_key)

        raw_payload: dict[str, Any] = {"summary": summary, "body": body}
        if verdict is not None:
            raw_payload["verdict"] = verdict
        if confidence is not None:
            raw_payload["confidence"] = confidence
        if evidence_sha is not None:
            raw_payload["evidence_sha"] = evidence_sha
        if choices is not None:
            raw_payload["choices"] = choices
        if artifact_refs is not None:
            raw_payload["artifact_refs"] = artifact_refs
        if simple_ru is not None:
            raw_payload["simple_ru"] = simple_ru
        if rpc_correlation is not None:
            raw_payload["rpc_correlation"] = rpc_correlation

        # Strict schema validation before scrubbing (catches oversize raw payloads)
        validated_payload = validate_payload(raw_payload)
        sanitized_payload = _sanitize_payload_strings(validated_payload)

        # Pre-WAL KnownSecrets scrubbing — secrets NEVER enter SQLite!
        scrubbed_payload, redaction_hits, redaction_kinds = self.scrubber.scrub_payload(
            sanitized_payload
        )
        # Ensure redaction markers never push fields over schema size limits
        if len(scrubbed_payload["summary"]) > MAX_SUMMARY_LEN:
            scrubbed_payload["summary"] = scrubbed_payload["summary"][:MAX_SUMMARY_LEN]
        scrubbed_payload["body"] = _truncate_utf8(scrubbed_payload.get("body", ""), MAX_BODY_BYTES)

        if actor_label is not None:
            s_al, h_al, k_al = self.scrubber.scrub_text(sanitize_text(actor_label))
            al_clean = " ".join(s_al.split())[:128].strip()  # single-line label: no text spoofing rows
            if al_clean:
                scrubbed_payload["actor_label"] = al_clean
                redaction_hits += h_al
                for rk in k_al:
                    if rk not in redaction_kinds:
                        redaction_kinds.append(rk)
            else:
                actor_label = None

        clean_codename: str | None = None
        codename_src = worker_codename if worker_codename is not None else (actor_label[:64] if actor_label else None)
        if codename_src is not None:
            if not isinstance(codename_src, str) or len(codename_src) > 64:
                raise ValidationError("worker_codename must be string <= 64 chars")
            s_name, h_name, k_name = self.scrubber.scrub_text(sanitize_text(codename_src))
            clean_codename = s_name
            redaction_hits += h_name
            for k in k_name:
                if k not in redaction_kinds:
                    redaction_kinds.append(k)

        eff_thread_id: str | None = None
        if thread_id is not None:
            eff_thread_id = validate_thread_id(thread_id)

        # Check loop guard conditions
        quarantine_reason: str | None = None
        quarantine_error = ""
        if hop_count > MAX_HOP_COUNT:
            quarantine_reason = "hop_limit_loop"
            quarantine_error = f"hop_count {hop_count} exceeds max {MAX_HOP_COUNT}"
        elif kind in AUTOMATED_LOOP_GUARD_KINDS and target in chain:
            quarantine_reason = "origin_cycle"
            quarantine_error = f"resolved_to {target!r} already present in origin_chain"

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            # 1. Idempotency check on (from_actor, idempotency_key)
            existing = conn.execute(
                """
                SELECT * FROM inbox_messages
                 WHERE from_actor = ? AND idempotency_key = ?
                """,
                (from_actor, idem_key),
            ).fetchone()
            if existing is not None:
                env = _row_to_envelope(existing)
                pos = (
                    self._queue_position(
                        conn,
                        existing["resolved_to"],
                        int(existing["priority"]),
                        int(existing["created_at_ms"]),
                        int(existing["seq_id"]),
                        ts_ms,
                    )
                    if existing["state"] == "queued"
                    else None
                )
                return {
                    "envelope": env,
                    "deduped": True,
                    "coalesced": False,
                    "quarantined": existing["state"] == "dead_letter",
                    "queue_position": pos,
                    "voice_receipt": existing["voice_receipt"] or build_voice_receipt(pos, existing["worker_codename"]),
                    "redaction_hits": int(existing["redaction_hits"]),
                    "redaction_kinds": json.loads(existing["redaction_kinds_json"]),
                }

            # Resolve thread_id (inherit from reply_to parent if omitted)
            final_thread = eff_thread_id
            if final_thread is None and reply_to is not None:
                parent = conn.execute(
                    "SELECT thread_id FROM inbox_messages WHERE id = ?", (reply_to,)
                ).fetchone()
                if parent is not None:
                    final_thread = parent["thread_id"]
            if final_thread is None:
                final_thread = "thread:default"

            expires_at_ms = ts_ms + ttl_s * 1000
            payload_json = json.dumps(scrubbed_payload, ensure_ascii=False, separators=(",", ":"))
            redaction_kinds_json = json.dumps(redaction_kinds, ensure_ascii=False)

            # 2. In-place coalescing for queued P3/progress updates
            if kind == "progress" and quarantine_reason is None:
                existing_prog = conn.execute(
                    """
                    SELECT * FROM inbox_messages
                     WHERE from_actor = ?
                       AND resolved_to = ?
                       AND thread_id = ?
                       AND kind = 'progress'
                       AND state = 'queued'
                       AND expires_at_ms > ?
                     ORDER BY seq_id DESC
                     LIMIT 1
                    """,
                    (from_actor, target, final_thread, ts_ms),
                ).fetchone()
                if existing_prog is not None:
                    merged_hits = int(existing_prog["redaction_hits"]) + redaction_hits
                    merged_kinds = list(
                        dict.fromkeys(json.loads(existing_prog["redaction_kinds_json"]) + redaction_kinds)
                    )
                    conn.execute(
                        """
                        UPDATE inbox_messages
                           SET payload_json = ?,
                               worker_codename = COALESCE(?, worker_codename),
                               updated_at_ms = ?,
                               expires_at_ms = ?,
                               redaction_hits = ?,
                               redaction_kinds_json = ?
                         WHERE id = ?
                        """,
                        (
                            payload_json,
                            clean_codename,
                            ts_ms,
                            expires_at_ms,
                            merged_hits,
                            json.dumps(merged_kinds, ensure_ascii=False),
                            existing_prog["id"],
                        ),
                    )
                    self._log_event(
                        conn,
                        existing_prog["id"],
                        from_actor,
                        "coalesce",
                        int(existing_prog["lease_fence"]),
                        "progress updated in-place",
                        ts_ms,
                    )
                    updated = conn.execute(
                        "SELECT * FROM inbox_messages WHERE id = ?", (existing_prog["id"],)
                    ).fetchone()
                    pos = self._queue_position(
                        conn,
                        target,
                        int(updated["priority"]),
                        int(updated["created_at_ms"]),
                        int(updated["seq_id"]),
                        ts_ms,
                    )
                    return {
                        "envelope": _row_to_envelope(updated),
                        "deduped": False,
                        "coalesced": True,
                        "quarantined": False,
                        "queue_position": pos,
                        "voice_receipt": build_voice_receipt(pos, updated["worker_codename"]),
                        "redaction_hits": redaction_hits,
                        "redaction_kinds": redaction_kinds,
                    }

            # 3. Backpressure check (500 cap, 20% headroom reserved for P0..P2)
            if quarantine_reason is None:
                q_depth = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) AS cnt FROM inbox_messages
                         WHERE resolved_to = ?
                           AND state = 'queued'
                           AND expires_at_ms > ?
                        """,
                        (target, ts_ms),
                    ).fetchone()["cnt"]
                )
                if q_depth >= MAX_QUEUED_PER_MAILBOX:
                    raise BackpressureError(
                        f"mailbox {target!r} reached max capacity ({MAX_QUEUED_PER_MAILBOX} queued)"
                    )
                if q_depth >= BACKPRESSURE_SOFT_CAP and priority >= 3:
                    raise BackpressureError(
                        f"mailbox {target!r} at {q_depth}/{MAX_QUEUED_PER_MAILBOX}; "
                        f"shedding P{priority} to preserve 20% P0-P2 headroom"
                    )

            # 4. Monotonic seq_id & single-fsync insert (new -> triaged -> queued | dead_letter)
            next_seq = int(
                conn.execute("SELECT COALESCE(MAX(seq_id), 0) + 1 AS n FROM inbox_messages").fetchone()["n"]
            )
            msg_id = new_envelope_id(ts_ms)
            final_state = "dead_letter" if quarantine_reason is not None else "queued"
            queued_at = None if quarantine_reason is not None else ts_ms

            conn.execute(
                """
                INSERT INTO inbox_messages (
                    id, seq_id, schema_ver, from_actor, to_mailbox, resolved_to,
                    worker_codename, priority, kind, thread_id, reply_to, idempotency_key,
                    ttl_s, state, created_at_ms, triaged_at_ms, queued_at_ms, updated_at_ms,
                    expires_at_ms, next_eligible_at_ms, lease_owner, lease_fence,
                    lease_expires_at_ms, heartbeat_at_ms, ack_at_ms, done_at_ms,
                    attempt_count, max_attempts, hop_count, origin_chain_json,
                    verified_tier, redaction_hits, redaction_kinds_json, voice_receipt,
                    last_error, payload_json
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?,
                    ?, 0, NULL, 0,
                    NULL, NULL, NULL, NULL,
                    0, ?, ?, ?,
                    ?, ?, ?, NULL,
                    ?, ?
                )
                """,
                (
                    msg_id,
                    next_seq,
                    SCHEMA_VER,
                    from_actor,
                    to_mailbox,
                    target,
                    clean_codename,
                    priority,
                    kind,
                    final_thread,
                    reply_to,
                    idem_key,
                    ttl_s,
                    final_state,
                    ts_ms,
                    ts_ms,
                    queued_at,
                    ts_ms,
                    expires_at_ms,
                    max_attempts,
                    hop_count,
                    json.dumps(chain, ensure_ascii=False),
                    verified_tier,
                    redaction_hits,
                    redaction_kinds_json,
                    quarantine_error or None,
                    payload_json,
                ),
            )

            pos: int | None = None
            receipt: str | None = None
            if quarantine_reason is not None:
                row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
                self._insert_dlq(
                    conn,
                    msg_id=msg_id,
                    from_actor=from_actor,
                    to_mailbox=to_mailbox,
                    kind=kind,
                    reason_code=quarantine_reason,
                    last_error=quarantine_error,
                    raw_envelope=json.dumps(_row_to_envelope(row), ensure_ascii=False),
                    failed_at_ms=ts_ms,
                )
                self._log_event(conn, msg_id, from_actor, "dlq", 0, quarantine_error, ts_ms)
            else:
                pos = self._queue_position(conn, target, priority, ts_ms, next_seq, ts_ms)
                receipt = build_voice_receipt(pos, clean_codename)
                conn.execute(
                    "UPDATE inbox_messages SET voice_receipt = ? WHERE id = ?",
                    (receipt, msg_id),
                )
                self._log_event(conn, msg_id, from_actor, "enqueue", 0, f"queued pos={pos}", ts_ms)

            inserted = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            return {
                "envelope": _row_to_envelope(inserted),
                "deduped": False,
                "coalesced": False,
                "quarantined": quarantine_reason is not None,
                "queue_position": pos,
                "voice_receipt": receipt,
                "redaction_hits": redaction_hits,
                "redaction_kinds": redaction_kinds,
            }

        res = self._run_write_tx(_tx)
        env = res["envelope"]
        if res.get("quarantined") and not res.get("deduped"):
            observability.emit_lifecycle(
                "dlq", msg_id=env["id"], kind=env["kind"], priority=env["priority"],
                from_actor=env["from"], to_mailbox=env["to"], level="warn",
                state=env["state"], details="enqueue_quarantine",
            )
        elif not res.get("deduped"):
            observability.emit_lifecycle(
                "send", msg_id=env["id"], kind=env["kind"], priority=env["priority"],
                from_actor=env["from"], to_mailbox=env["resolved_to"],
                state=env["state"], queue_position=res.get("queue_position"),
            )
        return res

    def get(self, msg_id: str) -> dict[str, Any]:
        """Fetch a single envelope by ID."""
        validate_envelope_id(msg_id, "id")
        with self._lock:
            row = self._conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
        if row is None:
            raise NotFoundError(f"message {msg_id!r} not found")
        return _row_to_envelope(row)

    def poll(
        self,
        to_mailbox: str,
        *,
        priority_max: int | None = None,
        kinds: Iterable[str] | None = None,
        states: Iterable[str] = ("queued",),
        limit: int = 20,
        include_future: bool = False,
        now_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Read-only peek ordered by priority ASC, created_at_ms ASC, seq_id ASC."""
        target = validate_actor_uri(to_mailbox, "to")
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 500):
            raise ValidationError(f"limit must be integer in [1, 500], got {limit!r}")

        state_list = [validate_state(s) for s in states]
        if not state_list:
            raise ValidationError("states must not be empty")

        where = ["resolved_to = ?"]
        params: list[Any] = [target]

        placeholders = ",".join("?" for _ in state_list)
        where.append(f"state IN ({placeholders})")
        params.extend(state_list)

        if state_list == ["queued"]:
            where.append("expires_at_ms > ?")
            params.append(ts_ms)
            if not include_future:
                where.append("next_eligible_at_ms <= ?")
                params.append(ts_ms)

        if priority_max is not None:
            where.append("priority <= ?")
            params.append(validate_priority(priority_max))

        if kinds is not None:
            kind_list = [validate_kind(k) for k in kinds]
            if kind_list:
                k_ph = ",".join("?" for _ in kind_list)
                where.append(f"kind IN ({k_ph})")
                params.extend(kind_list)

        params.append(limit)
        sql = f"""
            SELECT * FROM inbox_messages
             WHERE {' AND '.join(where)}
             ORDER BY priority ASC, created_at_ms ASC, seq_id ASC
             LIMIT ?
        """
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [_row_to_envelope(r) for r in rows]

    def claim(
        self,
        to_mailbox: str,
        actor_id: str,
        *,
        lease_ttl_s: int = DEFAULT_LEASE_TTL_S,
        priority_max: int | None = None,
        kinds: Iterable[str] | None = None,
        base_backoff_ms: int = DEFAULT_BASE_BACKOFF_MS,
        max_backoff_ms: int = DEFAULT_MAX_BACKOFF_MS,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        """Atomically reap expired leases for `to_mailbox` and claim top eligible message."""
        target = validate_actor_uri(to_mailbox, "to")
        actor = validate_actor_uri(actor_id, "actor_id")
        lease_ttl_s = validate_lease_ttl(lease_ttl_s)
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        prio_cap = validate_priority(priority_max) if priority_max is not None else None
        kind_list = [validate_kind(k) for k in kinds] if kinds is not None else None

        def _tx(conn: sqlite3.Connection) -> dict[str, Any] | None:
            # 1. Reap expired leases on this mailbox first
            self._reap_expired_in_tx(
                conn,
                to_mailbox=target,
                base_backoff_ms=base_backoff_ms,
                max_backoff_ms=max_backoff_ms,
                ts_ms=ts_ms,
            )

            # 2. Mark expired queued messages on this mailbox
            conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'expired',
                       updated_at_ms = ?
                 WHERE resolved_to = ?
                   AND state IN ('new', 'triaged', 'queued')
                   AND expires_at_ms <= ?
                """,
                (ts_ms, target, ts_ms),
            )

            # 3. Select highest-priority eligible queued message
            where = [
                "resolved_to = ?",
                "state = 'queued'",
                "next_eligible_at_ms <= ?",
                "expires_at_ms > ?",
            ]
            params: list[Any] = [target, ts_ms, ts_ms]
            if prio_cap is not None:
                where.append("priority <= ?")
                params.append(prio_cap)
            if kind_list:
                k_ph = ",".join("?" for _ in kind_list)
                where.append(f"kind IN ({k_ph})")
                params.extend(kind_list)

            candidate = conn.execute(
                f"""
                SELECT id FROM inbox_messages
                 WHERE {' AND '.join(where)}
                 ORDER BY priority ASC, created_at_ms ASC, seq_id ASC
                 LIMIT 1
                """,
                params,
            ).fetchone()
            if candidate is None:
                return None

            lease_until = ts_ms + lease_ttl_s * 1000
            claimed = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'leased',
                       lease_owner = ?,
                       lease_fence = lease_fence + 1,
                       attempt_count = attempt_count + 1,
                       lease_expires_at_ms = ?,
                       heartbeat_at_ms = ?,
                       updated_at_ms = ?
                 WHERE id = ?
                   AND state = 'queued'
                RETURNING *
                """,
                (actor, lease_until, ts_ms, ts_ms, candidate["id"]),
            ).fetchone()
            if claimed is None:
                return None

            self._log_event(
                conn,
                claimed["id"],
                actor,
                "claim",
                int(claimed["lease_fence"]),
                f"attempt={claimed['attempt_count']}/{claimed['max_attempts']} lease_ttl_s={lease_ttl_s}",
                ts_ms,
            )
            env = _row_to_envelope(claimed)
            env["fenced_xml"] = format_nonce_xml_fence(env)
            return env

        msg = self._run_write_tx(_tx)
        if msg is not None:
            observability.emit_lifecycle(
                "claim", msg_id=msg["id"], kind=msg["kind"], priority=msg["priority"],
                from_actor=msg["from"], to_mailbox=msg["resolved_to"], state=msg["state"],
            )
        return msg

    def _assert_active_lease(
        self,
        row: sqlite3.Row | None,
        msg_id: str,
        *,
        allowed_states: tuple[str, ...],
        fence: int | None,
        actor_id: str | None,
        ts_ms: int,
    ) -> sqlite3.Row:
        if row is None:
            raise NotFoundError(f"message {msg_id!r} not found")
        if row["state"] not in allowed_states:
            raise ConflictError(
                f"message {msg_id!r} is in state {row['state']!r}, expected {allowed_states}",
                code="ERR_INVALID_STATE",
            )
        if row["lease_expires_at_ms"] is not None and int(row["lease_expires_at_ms"]) <= ts_ms:
            raise ConflictError(
                f"lease for {msg_id!r} already expired at {row['lease_expires_at_ms']} (now={ts_ms})",
                code="ERR_LEASE_EXPIRED",
            )
        if fence is not None and int(row["lease_fence"]) != int(fence):
            raise ConflictError(
                f"stale lease_fence={fence} for {msg_id!r} (current_fence={row['lease_fence']} state={row['state']})",
                code="ERR_STALE_FENCE",
            )
        if actor_id is not None and row["lease_owner"] != actor_id:
            raise ConflictError(
                f"lease_owner mismatch for {msg_id!r}: caller={actor_id!r}, owner={row['lease_owner']!r}",
                code="ERR_STALE_FENCE",
            )
        return row

    def heartbeat(
        self,
        msg_id: str,
        *,
        fence: int | None = None,
        actor_id: str | None = None,
        lease_ttl_s: int = DEFAULT_LEASE_TTL_S,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Extend an active lease (leased or acked) with fencing verification."""
        validate_envelope_id(msg_id, "id")
        if actor_id is not None:
            actor_id = validate_actor_uri(actor_id, "actor_id")
        lease_ttl_s = validate_lease_ttl(lease_ttl_s)
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            row = self._assert_active_lease(
                row,
                msg_id,
                allowed_states=("leased", "acked"),
                fence=fence,
                actor_id=actor_id,
                ts_ms=ts_ms,
            )
            new_until = ts_ms + lease_ttl_s * 1000
            updated = conn.execute(
                """
                UPDATE inbox_messages
                   SET lease_expires_at_ms = ?,
                       heartbeat_at_ms = ?,
                       updated_at_ms = ?
                 WHERE id = ?
                   AND lease_fence = ?
                RETURNING *
                """,
                (new_until, ts_ms, ts_ms, msg_id, int(row["lease_fence"])),
            ).fetchone()
            self._log_event(
                conn,
                msg_id,
                actor_id or row["lease_owner"] or "worker",
                "heartbeat",
                int(updated["lease_fence"]),
                f"lease_ttl_s={lease_ttl_s}",
                ts_ms,
            )
            return _row_to_envelope(updated)

        return self._run_write_tx(_tx)

    def ack(
        self,
        msg_id: str,
        *,
        fence: int | None = None,
        actor_id: str | None = None,
        lease_ttl_s: int = DEFAULT_ACK_TTL_S,
        note: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Acknowledge receipt of a leased message (leased -> acked) and extend processing deadline."""
        validate_envelope_id(msg_id, "id")
        if actor_id is not None:
            actor_id = validate_actor_uri(actor_id, "actor_id")
        lease_ttl_s = validate_lease_ttl(lease_ttl_s)
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        scrubbed_note, _, _ = self.scrubber.scrub_text(sanitize_text(note))

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            row = self._assert_active_lease(
                row,
                msg_id,
                allowed_states=("leased", "acked"),
                fence=fence,
                actor_id=actor_id,
                ts_ms=ts_ms,
            )
            new_until = ts_ms + lease_ttl_s * 1000
            ack_ts = row["ack_at_ms"] if row["ack_at_ms"] is not None else ts_ms
            updated = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'acked',
                       ack_at_ms = ?,
                       lease_expires_at_ms = ?,
                       heartbeat_at_ms = ?,
                       updated_at_ms = ?
                 WHERE id = ?
                   AND lease_fence = ?
                RETURNING *
                """,
                (ack_ts, new_until, ts_ms, ts_ms, msg_id, int(row["lease_fence"])),
            ).fetchone()
            self._log_event(
                conn,
                msg_id,
                actor_id or row["lease_owner"] or "worker",
                "ack",
                int(updated["lease_fence"]),
                scrubbed_note[:240],
                ts_ms,
            )
            return _row_to_envelope(updated)

        msg = self._run_write_tx(_tx)
        observability.emit_lifecycle(
            "ack", msg_id=msg["id"], kind=msg["kind"], priority=msg["priority"],
            from_actor=msg["from"], to_mailbox=msg["resolved_to"], state=msg["state"],
        )
        return msg

    def done(
        self,
        msg_id: str,
        *,
        fence: int | None = None,
        actor_id: str | None = None,
        result_summary: str = "",
        verdict: str | None = None,
        evidence_sha: str | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Mark a leased or acked message as done and record scrubbed result summary."""
        validate_envelope_id(msg_id, "id")
        if actor_id is not None:
            actor_id = validate_actor_uri(actor_id, "actor_id")
        verdict = validate_verdict(verdict)
        evidence_sha = validate_evidence_sha(evidence_sha)
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        scrubbed_summary, hits, kinds = self.scrubber.scrub_text(sanitize_text(result_summary))
        scrubbed_summary = _truncate_utf8(scrubbed_summary, 4096)

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            row = self._assert_active_lease(
                row,
                msg_id,
                allowed_states=("leased", "acked"),
                fence=fence,
                actor_id=actor_id,
                ts_ms=ts_ms,
            )
            merged_hits = int(row["redaction_hits"]) + hits
            merged_kinds = list(dict.fromkeys(json.loads(row["redaction_kinds_json"]) + kinds))

            updated = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'done',
                       done_at_ms = ?,
                       updated_at_ms = ?,
                       lease_expires_at_ms = NULL,
                       result_summary = ?,
                       result_verdict = ?,
                       result_evidence_sha = ?,
                       redaction_hits = ?,
                       redaction_kinds_json = ?
                 WHERE id = ?
                   AND lease_fence = ?
                RETURNING *
                """,
                (
                    ts_ms,
                    ts_ms,
                    scrubbed_summary or None,
                    verdict,
                    evidence_sha,
                    merged_hits,
                    json.dumps(merged_kinds, ensure_ascii=False),
                    msg_id,
                    int(row["lease_fence"]),
                ),
            ).fetchone()
            self._log_event(
                conn,
                msg_id,
                actor_id or row["lease_owner"] or "worker",
                "done",
                int(updated["lease_fence"]),
                scrubbed_summary[:240],
                ts_ms,
            )
            return _row_to_envelope(updated)

        msg = self._run_write_tx(_tx)
        observability.emit_lifecycle(
            "done", msg_id=msg["id"], kind=msg["kind"], priority=msg["priority"],
            from_actor=msg["from"], to_mailbox=msg["resolved_to"], state=msg["state"],
        )
        return msg

    def nack(
        self,
        msg_id: str,
        *,
        fence: int | None = None,
        actor_id: str | None = None,
        reason: str = "",
        dead_letter: bool = False,
        base_backoff_ms: int = DEFAULT_BASE_BACKOFF_MS,
        max_backoff_ms: int = DEFAULT_MAX_BACKOFF_MS,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Negatively acknowledge a leased/acked message: retry with exponential backoff or DLQ."""
        validate_envelope_id(msg_id, "id")
        if actor_id is not None:
            actor_id = validate_actor_uri(actor_id, "actor_id")
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        scrubbed_reason, hits, kinds = self.scrubber.scrub_text(sanitize_text(reason or "nacked"))
        scrubbed_reason = _truncate_utf8(scrubbed_reason, 2048)

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            row = self._assert_active_lease(
                row,
                msg_id,
                allowed_states=("leased", "acked"),
                fence=fence,
                actor_id=actor_id,
                ts_ms=ts_ms,
            )
            attempt_count = int(row["attempt_count"])
            max_attempts = int(row["max_attempts"])
            cur_fence = int(row["lease_fence"])
            merged_hits = int(row["redaction_hits"]) + hits
            merged_kinds = list(dict.fromkeys(json.loads(row["redaction_kinds_json"]) + kinds))
            caller = actor_id or row["lease_owner"] or "worker"

            to_dlq = dead_letter or (attempt_count >= max_attempts)
            if to_dlq:
                reason_code = "explicit_poison" if dead_letter else "max_attempts_exceeded"
                updated = conn.execute(
                    """
                    UPDATE inbox_messages
                       SET state = 'dead_letter',
                           lease_owner = NULL,
                           lease_expires_at_ms = NULL,
                           last_error = ?,
                           redaction_hits = ?,
                           redaction_kinds_json = ?,
                           updated_at_ms = ?
                     WHERE id = ?
                       AND lease_fence = ?
                    RETURNING *
                    """,
                    (
                        scrubbed_reason,
                        merged_hits,
                        json.dumps(merged_kinds, ensure_ascii=False),
                        ts_ms,
                        msg_id,
                        cur_fence,
                    ),
                ).fetchone()
                env = _row_to_envelope(updated)
                self._insert_dlq(
                    conn,
                    msg_id=msg_id,
                    from_actor=updated["from_actor"],
                    to_mailbox=updated["to_mailbox"],
                    kind=updated["kind"],
                    reason_code=reason_code,
                    last_error=scrubbed_reason,
                    raw_envelope=json.dumps(env, ensure_ascii=False),
                    failed_at_ms=ts_ms,
                )
                self._log_event(conn, msg_id, caller, "dlq", cur_fence, scrubbed_reason[:240], ts_ms)
                return {"envelope": env, "dead_lettered": True, "reason_code": reason_code, "backoff_ms": 0}

            delay_ms = _compute_backoff_ms(attempt_count, base_backoff_ms, max_backoff_ms)
            updated = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'queued',
                       lease_owner = NULL,
                       lease_expires_at_ms = NULL,
                       next_eligible_at_ms = ?,
                       last_error = ?,
                       redaction_hits = ?,
                       redaction_kinds_json = ?,
                       updated_at_ms = ?
                 WHERE id = ?
                   AND lease_fence = ?
                RETURNING *
                """,
                (
                    ts_ms + delay_ms,
                    scrubbed_reason,
                    merged_hits,
                    json.dumps(merged_kinds, ensure_ascii=False),
                    ts_ms,
                    msg_id,
                    cur_fence,
                ),
            ).fetchone()
            self._log_event(
                conn,
                msg_id,
                caller,
                "nack",
                cur_fence,
                f"backoff_ms={delay_ms} reason={scrubbed_reason[:180]}",
                ts_ms,
            )
            return {
                "envelope": _row_to_envelope(updated),
                "dead_lettered": False,
                "reason_code": None,
                "backoff_ms": delay_ms,
            }

        res = self._run_write_tx(_tx)
        env = res["envelope"]
        observability.emit_lifecycle(
            "nack", msg_id=env["id"], kind=env["kind"], priority=env["priority"],
            from_actor=env["from"], to_mailbox=env["resolved_to"], state=env["state"],
            details=f"dead_lettered={res['dead_lettered']}",
        )
        if res["dead_lettered"]:
            observability.emit_lifecycle(
                "dlq", msg_id=env["id"], kind=env["kind"], priority=env["priority"],
                from_actor=env["from"], to_mailbox=env["resolved_to"], level="warn",
                state=env["state"], details=str(res.get("reason_code") or "dead_letter"),
            )
        return res

    def consume(
        self,
        to_mailbox: str,
        *,
        kinds: Iterable[str] | str | None = ("progress", "result_verdict"),
        limit: int = 50,
        actor_id: str = "meta:consume",
        priority_max: int | None = None,
        result_summary: str = "",
        now_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Atomically mark eligible queued envelopes done in one batch (meta triage).

        Respects leases/ACL boundaries:
          - ONLY transitions eligible `queued` rows (never touches `leased`/`acked` rows
            owned by active workers or anyone else's live lease).
          - Bumps `lease_fence` so any stale prior fence is invalidated.
          - Protects non-triage kinds by default (`progress`, `result_verdict`); pass
            `kinds=None` or `"all"` to explicitly include all kinds.
        """
        target = validate_actor_uri(to_mailbox, "to")
        actor = validate_actor_uri(actor_id or "meta:consume", "actor_id")
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 500):
            raise ValidationError(f"limit must be integer in [1, 500], got {limit!r}")
        prio_cap = validate_priority(priority_max) if priority_max is not None else None

        if kinds is None:
            kind_list = None
        elif isinstance(kinds, str):
            ks = kinds.strip()
            kind_list = None if ks == "all" else [p.strip() for p in ks.split(",") if p.strip()]
        else:
            kl = [str(k).strip() for k in kinds if str(k).strip()]
            kind_list = None if "all" in kl else kl
        if kind_list is not None:
            if not kind_list:
                raise ValidationError("kinds must not be empty (pass 'all' for all kinds)")
            kind_list = [validate_kind(k) for k in kind_list]

        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        scrubbed_summary, _, _ = self.scrubber.scrub_text(
            sanitize_text(result_summary or "consumed by meta triage")
        )
        scrubbed_summary = _truncate_utf8(scrubbed_summary.strip() or "consumed by meta triage", 1024)

        def _tx(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            where = [
                "resolved_to = ?",
                "state = 'queued'",
                "expires_at_ms > ?",
                "next_eligible_at_ms <= ?",
            ]
            params: list[Any] = [target, ts_ms, ts_ms]
            if prio_cap is not None:
                where.append("priority <= ?")
                params.append(prio_cap)
            if kind_list is not None:
                k_ph = ",".join("?" for _ in kind_list)
                where.append(f"kind IN ({k_ph})")
                params.extend(kind_list)
            params.append(limit)

            candidates = conn.execute(
                f"""
                SELECT id, lease_fence FROM inbox_messages
                 WHERE {' AND '.join(where)}
                 ORDER BY priority ASC, created_at_ms ASC, seq_id ASC
                 LIMIT ?
                """,
                params,
            ).fetchall()

            consumed: list[dict[str, Any]] = []
            for cand in candidates:
                updated = conn.execute(
                    """
                    UPDATE inbox_messages
                       SET state = 'done',
                           done_at_ms = ?,
                           updated_at_ms = ?,
                           lease_expires_at_ms = NULL,
                           lease_owner = ?,
                           lease_fence = lease_fence + 1,
                           result_summary = ?
                     WHERE id = ? AND state = 'queued' AND lease_fence = ?
                    RETURNING *
                    """,
                    (ts_ms, ts_ms, actor, scrubbed_summary, cand["id"], int(cand["lease_fence"])),
                ).fetchone()
                if updated is None:
                    continue
                self._log_event(
                    conn,
                    updated["id"],
                    actor,
                    "done",
                    int(updated["lease_fence"]),
                    f"consume: {scrubbed_summary[:200]}",
                    ts_ms,
                )
                consumed.append(_row_to_envelope(updated))
            return consumed

        items = self._run_write_tx(_tx)
        if items:
            observability.emit_lifecycle(
                "consume",
                to_mailbox=target,
                state="done",
                count=len(items),
                extra_kv={"ids": ",".join(m["id"] for m in items)[:200]},
                details=f"consumed_count={len(items)}",
            )
        return items

    def reclaim_expired(
        self,
        *,
        to_mailbox: str | None = None,
        base_backoff_ms: int = DEFAULT_BASE_BACKOFF_MS,
        max_backoff_ms: int = DEFAULT_MAX_BACKOFF_MS,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Crash-safe reaper for expired leases (re-queues with backoff or moves to DLQ)."""
        target = None if to_mailbox is None else validate_actor_uri(to_mailbox, "to")
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            requeued, dead_lettered = self._reap_expired_in_tx(
                conn,
                to_mailbox=target,
                base_backoff_ms=base_backoff_ms,
                max_backoff_ms=max_backoff_ms,
                ts_ms=ts_ms,
            )
            return {
                "requeued": requeued,
                "dead_lettered": dead_lettered,
                "total": len(requeued) + len(dead_lettered),
            }

        return self._run_write_tx(_tx)

    def expire_ttl(
        self,
        *,
        archive_after_s: int | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Anti-graveyard TTL expiry (protects in-flight leased/acked rows) & optional auto-archive."""
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        if archive_after_s is not None and (
            isinstance(archive_after_s, bool) or not isinstance(archive_after_s, int) or archive_after_s < 0
        ):
            raise ValidationError(f"archive_after_s must be non-negative int, got {archive_after_s!r}")

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            expired_rows = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'expired',
                       updated_at_ms = ?
                 WHERE state IN ('new', 'triaged', 'queued')
                   AND expires_at_ms <= ?
                RETURNING id, lease_fence
                """,
                (ts_ms, ts_ms),
            ).fetchall()
            expired_ids = [r["id"] for r in expired_rows]
            for r in expired_rows:
                self._log_event(conn, r["id"], "janitor", "expire", int(r["lease_fence"]), "ttl_expired", ts_ms)

            archived_ids: list[str] = []
            if archive_after_s is not None:
                done_cutoff = ts_ms - archive_after_s * 1000
                dlq_cutoff = ts_ms - (archive_after_s * 2) * 1000
                arch_rows = conn.execute(
                    """
                    UPDATE inbox_messages
                       SET state = 'archived',
                           updated_at_ms = ?
                     WHERE (state IN ('done', 'expired') AND updated_at_ms <= ?)
                        OR (state = 'dead_letter' AND updated_at_ms <= ?)
                    RETURNING id, lease_fence
                    """,
                    (ts_ms, done_cutoff, dlq_cutoff),
                ).fetchall()
                archived_ids = [r["id"] for r in arch_rows]
                for r in arch_rows:
                    self._log_event(
                        conn, r["id"], "janitor", "archive", int(r["lease_fence"]), "auto_archived", ts_ms
                    )

            return {
                "expired": expired_ids,
                "archived": archived_ids,
                "expired_count": len(expired_ids),
                "archived_count": len(archived_ids),
            }

        return self._run_write_tx(_tx)

    def dlq_list(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM inbox_dlq ORDER BY failed_at_ms DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def dlq_replay(self, msg_id: str, *, now_ms: int | None = None) -> dict[str, Any]:
        """Replay a dead-lettered message back to queued with reset attempt_count."""
        validate_envelope_id(msg_id, "id")
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
            row = conn.execute("SELECT * FROM inbox_messages WHERE id = ?", (msg_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"message {msg_id!r} not found")
            if row["state"] != "dead_letter":
                raise ConflictError(
                    f"message {msg_id!r} is in state {row['state']!r}, not 'dead_letter'",
                    code="ERR_INVALID_STATE",
                )
            new_expires = max(int(row["expires_at_ms"]), ts_ms + int(row["ttl_s"]) * 1000)
            updated = conn.execute(
                """
                UPDATE inbox_messages
                   SET state = 'queued',
                       attempt_count = 0,
                       lease_owner = NULL,
                       lease_expires_at_ms = NULL,
                       next_eligible_at_ms = 0,
                       expires_at_ms = ?,
                       updated_at_ms = ?
                 WHERE id = ?
                RETURNING *
                """,
                (new_expires, ts_ms, msg_id),
            ).fetchone()
            conn.execute(
                "UPDATE inbox_dlq SET replay_count = replay_count + 1 WHERE msg_id = ?",
                (msg_id,),
            )
            self._log_event(conn, msg_id, "operator", "replay", int(updated["lease_fence"]), "dlq_replay", ts_ms)
            return _row_to_envelope(updated)

        return self._run_write_tx(_tx)

    def status(
        self,
        *,
        to_mailbox: str | None = None,
        include_dlq: bool = False,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Return queue counts by state, priority, recipient, and oldest waiting age."""
        target = None if to_mailbox is None else validate_actor_uri(to_mailbox, "to")
        ts_ms = _now_ms() if now_ms is None else int(now_ms)

        where = ""
        params: tuple[Any, ...] = ()
        if target is not None:
            where = "WHERE resolved_to = ?"
            params = (target,)

        with self._lock:
            by_state: dict[str, int] = {s: 0 for s in STATES}
            total = 0
            for r in self._conn.execute(
                f"SELECT state, COUNT(*) AS cnt FROM inbox_messages {where} GROUP BY state", params
            ).fetchall():
                by_state[r["state"]] = int(r["cnt"])
                total += int(r["cnt"])

            by_priority: dict[str, int] = {f"P{p}": 0 for p in range(5)}
            active_ph = ",".join("?" for _ in ACTIVE_STATES)
            prio_where = f"WHERE state IN ({active_ph})" + (" AND resolved_to = ?" if target else "")
            prio_params = tuple(ACTIVE_STATES) + ((target,) if target else ())
            for r in self._conn.execute(
                f"SELECT priority, COUNT(*) AS cnt FROM inbox_messages {prio_where} GROUP BY priority",
                prio_params,
            ).fetchall():
                by_priority[f"P{r['priority']}"] = int(r["cnt"])

            by_recipient: dict[str, dict[str, int]] = {}
            for r in self._conn.execute(
                f"""
                SELECT resolved_to, state, COUNT(*) AS cnt
                  FROM inbox_messages {where}
                 GROUP BY resolved_to, state
                 ORDER BY resolved_to ASC
                """,
                params,
            ).fetchall():
                rec = by_recipient.setdefault(
                    r["resolved_to"],
                    {"queued": 0, "leased": 0, "acked": 0, "done": 0, "dead_letter": 0, "expired": 0, "archived": 0, "total": 0},
                )
                if r["state"] in rec:
                    rec[r["state"]] = int(r["cnt"])
                rec["total"] += int(r["cnt"])

            wait_where = "WHERE state = 'queued' AND expires_at_ms > ?" + (" AND resolved_to = ?" if target else "")
            wait_params: tuple[Any, ...] = (ts_ms, target) if target else (ts_ms,)
            oldest = self._conn.execute(
                f"""
                SELECT id, created_at_ms
                  FROM inbox_messages
                  {wait_where}
                 ORDER BY created_at_ms ASC, seq_id ASC
                 LIMIT 1
                """,
                wait_params,
            ).fetchone()
            oldest_age_s: float | None = None
            oldest_id: str | None = None
            if oldest is not None:
                oldest_id = oldest["id"]
                oldest_age_s = round(max(0.0, (ts_ms - int(oldest["created_at_ms"])) / 1000.0), 3)

            redactions_total = int(
                self._conn.execute(
                    f"SELECT COALESCE(SUM(redaction_hits), 0) AS s FROM inbox_messages {where}", params
                ).fetchone()["s"]
            )

        out: dict[str, Any] = {
            "db_path": str(self.db_path),
            "total": total,
            "by_state": by_state,
            "by_priority": by_priority,
            "by_recipient": by_recipient,
            "oldest_waiting_age_s": oldest_age_s,
            "oldest_waiting_id": oldest_id,
            "dlq_count": by_state["dead_letter"],
            "redactions_total": redactions_total,
        }
        if include_dlq:
            out["dlq_items"] = self.dlq_list()
        return out

    def format_markdown_capsule(self, *, to_mailbox: str | None = None, now_ms: int | None = None) -> str:
        """Render deterministic compaction capsule sections (Open Child Tasks + Questions That Wait)."""
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        target = None if to_mailbox is None else validate_actor_uri(to_mailbox, "to")

        where = "WHERE state IN ('queued', 'leased', 'acked') AND expires_at_ms > ?"
        params: list[Any] = [ts_ms]
        if target:
            where += " AND resolved_to = ?"
            params.append(target)

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT * FROM inbox_messages
                  {where}
                 ORDER BY priority ASC, created_at_ms ASC, seq_id ASC
                 LIMIT 50
                """,
                params,
            ).fetchall()

        waiting_questions: list[str] = []
        open_tasks: list[str] = []
        for r in rows:
            payload = json.loads(r["payload_json"])
            summary = payload.get("summary", "")
            age_m = int(max(0, (ts_ms - int(r["created_at_ms"])) // 60000))
            line = f"- `[P{r['priority']}]` `{r['id']}` ({r['state']}, {age_m}m) `{r['from_actor']}` -> `{r['resolved_to']}`: {summary}"
            if r["priority"] <= 1 or r["kind"] in ("question", "approval_request"):
                waiting_questions.append(line)
            else:
                open_tasks.append(line)

        sections = ["## Questions That Wait (P0/P1 Inbox)"]
        sections.extend(waiting_questions or ["- _(none)_"])
        sections.append("")
        sections.append("## Open Child Tasks")
        sections.extend(open_tasks or ["- _(none)_"])
        return "\n".join(sections)

    def wait(
        self,
        to_mailbox: str,
        *,
        timeout_s: float = 30.0,
        claim: bool = False,
        actor_id: str | None = None,
        lease_ttl_s: int = DEFAULT_LEASE_TTL_S,
        priority_max: int | None = None,
        kinds: Iterable[str] | None = None,
    ) -> dict[str, Any] | None:
        """Wait up to `timeout_s` for an eligible message (polling WAL mtime changes with bounded sleep)."""
        target = validate_actor_uri(to_mailbox, "to")
        if claim and not actor_id:
            raise ValidationError("actor_id is required when claim=True")
        if timeout_s < 0:
            raise ValidationError("timeout_s must be >= 0")

        deadline = time.monotonic() + timeout_s
        wal_path = Path(f"{self.db_path}-wal")
        last_sig: tuple[int, int, int, int] | None = None
        sleep_s = 0.05

        while True:
            if claim:
                assert actor_id is not None
                msg = self.claim(
                    target,
                    actor_id,
                    lease_ttl_s=lease_ttl_s,
                    priority_max=priority_max,
                    kinds=kinds,
                )
                if msg is not None:
                    return msg
            else:
                items = self.poll(
                    target,
                    priority_max=priority_max,
                    kinds=kinds,
                    limit=1,
                )
                if items:
                    return items[0]

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None

            # Watch DB + WAL stat signature for quick wake on cross-process enqueue
            try:
                db_st = os.stat(self.db_path)
                db_sig = (db_st.st_mtime_ns, db_st.st_size)
            except OSError:
                db_sig = (0, 0)
            try:
                wal_st = os.stat(wal_path)
                wal_sig = (wal_st.st_mtime_ns, wal_st.st_size)
            except OSError:
                wal_sig = (0, 0)
            sig = db_sig + wal_sig
            if last_sig is not None and sig != last_sig:
                last_sig = sig
                sleep_s = 0.05
                continue
            last_sig = sig

            time.sleep(min(sleep_s, remaining))
            sleep_s = min(0.25, sleep_s * 1.3)
