"""Zero-LLM 5-minute stall/waiting nudge detector, quiet-hours hold, and cold .ndjson.zst archiver.

Design invariants (security and nudges / cold archiver):
- Zero LLM calls: deterministic concise status templates only.
- Persistent dedup in `inbox_nudges(msg_id, state_epoch, channel)` prevents double-nudges across restarts.
- `18:00–08:00` in `FLEET_INBOX_DEFAULT_TZ` (UTC by default) quiet-hours hold suppresses non-P0 external pushes; `P0` bypasses 24/7.
- Cold archiver exports `>7d done/expired` and `>14d dead_letter` to `.ndjson.zst.tmp`,
  verifies zstd decompression + line count, atomically `os.replace`s, and ONLY THEN deletes rows.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from zoneinfo import ZoneInfo
from pathlib import Path
from typing import Any, Callable, Sequence

from .config import timezone_name
from .queue import InboxQueue, _row_to_envelope
from .schema import now_ms as _now_ms

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+ stdlib
except ImportError:  # pragma: no cover
    _stdlib_zstd = None

DEFAULT_TZ = ZoneInfo("UTC")
QUIET_START_HOUR = 18
QUIET_END_HOUR = 8
DEFAULT_NUDGE_THRESHOLD_S = 300  # 5 minutes
DEFAULT_ARCHIVE_DONE_AFTER_S = 7 * 86400
DEFAULT_ARCHIVE_DLQ_AFTER_S = 14 * 86400
DEFAULT_NUDGE_CHANNELS: tuple[str, ...] = ("mattermost",)
VALID_NUDGE_CHANNELS = frozenset({"sse", "mattermost", "deltachat"})


def _resolve_tz() -> _dt.tzinfo:
    """Resolve the configured IANA timezone, defaulting to UTC."""
    try:
        return ZoneInfo(timezone_name())
    except Exception:
        return DEFAULT_TZ


def is_quiet_hours(now_ms: int | None = None) -> bool:
    """Return True inside the configured 18:00–08:00 quiet window."""
    ts_ms = _now_ms() if now_ms is None else int(now_ms)
    local = _dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=_resolve_tz())
    start = int(os.environ.get("FLEET_INBOX_QUIET_START_HOUR", QUIET_START_HOUR))
    end = int(os.environ.get("FLEET_INBOX_QUIET_END_HOUR", QUIET_END_HOUR))
    return local.hour >= start or local.hour < end


def format_nudge_text(envelope: dict[str, Any], wait_minutes: int) -> str:
    """Deterministic zero-LLM nudge message in the public default locale."""
    prio = envelope.get("priority", 1)
    kind = envelope.get("kind", "question")
    sender = envelope.get("from", "unknown")
    state = envelope.get("state", "queued")
    summary = (envelope.get("payload") or {}).get("summary", "")
    tag = "P0 URGENT" if prio == 0 else f"P{prio}"
    verb = "stalled in progress" if state in ("leased", "acked") else "awaiting decision"
    return f"[{tag}] {envelope['id']} ({kind}, from {sender}) {verb} for {wait_minutes}m: {summary}"


def build_morning_rollup(held_nudges: Sequence[dict[str, Any]]) -> str:
    """Format overnight quiet-hours held non-P0 nudges into one morning summary."""
    tz_label = timezone_name()
    if not held_nudges:
        return f"Morning inbox (08:00 {tz_label}): no deferred P1 tasks."
    lines = [f"Morning inbox (08:00 {tz_label}) — awaiting decision ({len(held_nudges)}):"]
    for item in held_nudges:
        lines.append(f"- {item['text']}")
    return "\n".join(lines)


def detect_waiting_nudges(
    queue: InboxQueue,
    *,
    threshold_s: int = DEFAULT_NUDGE_THRESHOLD_S,
    channels: Sequence[str] = DEFAULT_NUDGE_CHANNELS,
    priority_max: int = 1,
    to_mailbox: str | None = None,
    respect_quiet_hours: bool = True,
    quiet_bypass_channels: Sequence[str] = ("sse",),
    now_ms: int | None = None,
    dispatch_fn: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Scan for messages waiting/stalled >= `threshold_s` with zero LLM calls and DB dedup.

    - Dedup key: `(msg_id, state_epoch, channel)` in `inbox_nudges`, where `state_epoch`
      tracks `(lease_fence * 10 + state_ordinal)` so restarts never re-nudge, while a new
      lease/requeue epoch can nudge cleanly.
    - Quiet hours (`18:00–08:00` in the configured timezone): non-P0 items on non-bypass channels are placed in
      `held_quiet` (NOT marked sent in `inbox_nudges`) so the 08:00 local pass delivers them.
      `P0` ALWAYS breaks through 24/7!
    """
    ts_ms = _now_ms() if now_ms is None else int(now_ms)
    cutoff_ms = ts_ms - int(threshold_s) * 1000
    quiet_now = respect_quiet_hours and is_quiet_hours(ts_ms)
    bypass_set = frozenset(quiet_bypass_channels)

    clean_channels: list[str] = []
    for ch in channels:
        if ch not in VALID_NUDGE_CHANNELS:
            raise ValueError(f"unsupported nudge channel {ch!r}; expected {sorted(VALID_NUDGE_CHANNELS)}")
        if ch not in clean_channels:
            clean_channels.append(ch)

    state_ordinals = {"queued": 1, "leased": 2, "acked": 3}

    def _tx(conn: sqlite3.Connection) -> dict[str, Any]:
        where = [
            "state IN ('queued', 'leased', 'acked')",
            "priority <= ?",
            "expires_at_ms > ?",
            "COALESCE(queued_at_ms, created_at_ms) <= ?",
        ]
        params: list[Any] = [int(priority_max), ts_ms, cutoff_ms]
        if to_mailbox is not None:
            where.append("resolved_to = ?")
            params.append(to_mailbox)

        rows = conn.execute(
            f"""
            SELECT * FROM inbox_messages
             WHERE {' AND '.join(where)}
             ORDER BY priority ASC, COALESCE(queued_at_ms, created_at_ms) ASC, seq_id ASC
            """,
            params,
        ).fetchall()

        sent: list[dict[str, Any]] = []
        held_quiet: list[dict[str, Any]] = []
        skipped_dedup = 0

        for row in rows:
            env = _row_to_envelope(row)
            # For leased/acked items, also ensure the current active state has stalled >= threshold
            ref_ts = (
                int(row["heartbeat_at_ms"] or row["updated_at_ms"])
                if row["state"] in ("leased", "acked")
                else int(row["queued_at_ms"] or row["created_at_ms"])
            )
            if ref_ts > cutoff_ms:
                continue

            wait_s = max(0, (ts_ms - ref_ts) // 1000)
            wait_min = max(1, wait_s // 60)
            state_epoch = int(row["lease_fence"]) * 10 + state_ordinals.get(row["state"], 0)
            text = format_nudge_text(env, wait_min)
            is_p0 = int(row["priority"]) == 0

            for ch in clean_channels:
                already = conn.execute(
                    """
                    SELECT 1 FROM inbox_nudges
                     WHERE msg_id = ? AND state_epoch = ? AND channel = ?
                    """,
                    (row["id"], state_epoch, ch),
                ).fetchone()
                if already is not None:
                    skipped_dedup += 1
                    continue

                nudge_item = {
                    "msg_id": row["id"],
                    "to": row["resolved_to"],
                    "from": row["from_actor"],
                    "priority": int(row["priority"]),
                    "kind": row["kind"],
                    "state": row["state"],
                    "state_epoch": state_epoch,
                    "channel": ch,
                    "wait_s": wait_s,
                    "wait_minutes": wait_min,
                    "p0_bypass": bool(quiet_now and is_p0 and ch not in bypass_set),
                    "text": text,
                }

                if quiet_now and not is_p0 and ch not in bypass_set:
                    held_quiet.append(nudge_item)
                    continue

                conn.execute(
                    """
                    INSERT INTO inbox_nudges (msg_id, state_epoch, channel, sent_at_ms)
                    VALUES (?, ?, ?, ?)
                    """,
                    (row["id"], state_epoch, ch, ts_ms),
                )
                sent.append(nudge_item)

        return {
            "quiet_hours": quiet_now,
            "checked": len(rows),
            "sent": sent,
            "held_quiet": held_quiet,
            "skipped_dedup": skipped_dedup,
            "rollup_text": build_morning_rollup(held_quiet) if held_quiet else "",
        }

    result = queue._run_write_tx(_tx)
    if dispatch_fn is not None:
        for item in result["sent"]:
            dispatch_fn(item)
    return result


def _compress_zstd(data: bytes) -> bytes:
    # zstd compatibility fix (2026-12-31): the old CLI-over-stdin fallback produced frames with
    # UNKNOWN content size, which our own reader (and any strict decoder) rejects.
    # compress() guarantees a self-describing frame (stdlib or single-shot libzstd).
    from .zstdcodec import compress

    return compress(data)


def _decompress_zstd(data: bytes) -> bytes:
    if _stdlib_zstd is not None:
        return _stdlib_zstd.decompress(data)
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise RuntimeError("neither Python stdlib compression.zstd nor `zstd` CLI is available")
    proc = subprocess.run(
        [zstd_bin, "-q", "-d", "-c", "-"],
        input=data,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return proc.stdout


def _write_verified_zst(target_dir: Path, filename: str, ndjson_bytes: bytes, expected_lines: int) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    compressed = _compress_zstd(ndjson_bytes)
    tmp_path = target_dir / f"{filename}.tmp"
    final_path = target_dir / filename

    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, compressed)
        os.fsync(fd)
    finally:
        os.close(fd)

    # Read back & verify zstd frame integrity + exact SHA-256 + line count before atomic rename
    written_zst = tmp_path.read_bytes()
    if not written_zst:
        tmp_path.unlink(missing_ok=True)
        raise IOError("empty archive file after write")
    roundtrip = _decompress_zstd(written_zst)
    if hashlib.sha256(roundtrip).digest() != hashlib.sha256(ndjson_bytes).digest():
        tmp_path.unlink(missing_ok=True)
        raise IOError("zstd archive integrity check failed: SHA-256 mismatch")
    actual_lines = len(roundtrip.decode("utf-8").splitlines())
    if actual_lines != expected_lines:
        tmp_path.unlink(missing_ok=True)
        raise IOError(f"zstd archive line count mismatch: {actual_lines} != {expected_lines}")

    os.replace(tmp_path, final_path)
    try:
        os.chmod(final_path, 0o600)
    except OSError:
        pass
    return final_path


def archive_cold_messages(
    queue: InboxQueue,
    *,
    archive_dir: str | os.PathLike[str],
    fallback_dir: str | os.PathLike[str] | None = None,
    done_after_s: int = DEFAULT_ARCHIVE_DONE_AFTER_S,
    dlq_after_s: int = DEFAULT_ARCHIVE_DLQ_AFTER_S,
    delete_after_verify: bool = True,
    run_wal_checkpoint: bool = True,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Export `>7d done/expired` and `>14d dead_letter` rows to atomic `.ndjson.zst` archive.

    If `archive_dir` is unavailable (e.g. unmounted external drive), falls back to `fallback_dir`.
    SQLite rows are NEVER deleted unless the `.ndjson.zst` file decompresses & verifies identically.
    """
    ts_ms = _now_ms() if now_ms is None else int(now_ms)
    done_cutoff_ms = ts_ms - int(done_after_s) * 1000
    dlq_cutoff_ms = ts_ms - int(dlq_after_s) * 1000

    with queue._lock:
        rows = queue._conn.execute(
            """
            SELECT * FROM inbox_messages
             WHERE (state IN ('done', 'expired', 'archived') AND updated_at_ms <= ?)
                OR (state = 'dead_letter' AND updated_at_ms <= ?)
             ORDER BY seq_id ASC
            """,
            (done_cutoff_ms, dlq_cutoff_ms),
        ).fetchall()

    if not rows:
        return {
            "archived_count": 0,
            "archived_ids": [],
            "archive_path": None,
            "used_fallback": False,
            "deleted": False,
        }

    envelopes = [_row_to_envelope(r) for r in rows]
    archived_ids = [e["id"] for e in envelopes]
    ndjson_text = "\n".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in envelopes) + "\n"
    ndjson_bytes = ndjson_text.encode("utf-8")

    dt_utc = _dt.datetime.fromtimestamp(ts_ms / 1000.0, tz=_dt.timezone.utc)
    month_sub = dt_utc.strftime("%Y-%m")
    filename = f"fleet-inbox-{dt_utc.strftime('%Y%m%dT%H%M%SZ')}-{len(envelopes)}.ndjson.zst"

    primary_root = Path(archive_dir).expanduser()
    used_fallback = False
    try:
        archive_path = _write_verified_zst(primary_root / month_sub, filename, ndjson_bytes, len(envelopes))
    except OSError:
        if fallback_dir is None:
            raise
        used_fallback = True
        fb_root = Path(fallback_dir).expanduser()
        archive_path = _write_verified_zst(fb_root / month_sub, filename, ndjson_bytes, len(envelopes))

    # Archive file is verified on disk -> now safely delete or mark archived in SQLite
    def _cleanup_tx(conn: sqlite3.Connection) -> None:
        ph = ",".join("?" for _ in archived_ids)
        if delete_after_verify:
            conn.execute(f"DELETE FROM inbox_dlq WHERE msg_id IN ({ph})", archived_ids)
            conn.execute(f"DELETE FROM inbox_nudges WHERE msg_id IN ({ph})", archived_ids)
            conn.execute(f"DELETE FROM inbox_messages WHERE id IN ({ph})", archived_ids)
        else:
            conn.execute(
                f"UPDATE inbox_messages SET state = 'archived', updated_at_ms = ? WHERE id IN ({ph})",
                [ts_ms, *archived_ids],
            )

    queue._run_write_tx(_cleanup_tx)

    if run_wal_checkpoint:
        with queue._lock:
            queue._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    return {
        "archived_count": len(archived_ids),
        "archived_ids": archived_ids,
        "archive_path": str(archive_path),
        "used_fallback": used_fallback,
        "deleted": delete_after_verify,
        "sha256": hashlib.sha256(ndjson_bytes).hexdigest(),
    }


__all__ = [
    "DEFAULT_ARCHIVE_DLQ_AFTER_S",
    "DEFAULT_ARCHIVE_DONE_AFTER_S",
    "DEFAULT_NUDGE_CHANNELS",
    "DEFAULT_NUDGE_THRESHOLD_S",
    "DEFAULT_TZ",
    "QUIET_END_HOUR",
    "QUIET_START_HOUR",
    "archive_cold_messages",
    "build_morning_rollup",
    "detect_waiting_nudges",
    "format_nudge_text",
    "is_quiet_hours",
]
