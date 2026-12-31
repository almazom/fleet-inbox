#!/usr/bin/env python3
"""DSH Harness Adapter (optional adapters / DSH adapter).

Pure Python 3 stdlib adapter for `dsh` (`:3096`):
1. Read-only DSH SQLite segment reader (`file:...?mode=ro`, codec 0 JSON & codec 1 zstd)
   extracting `turn/end`, `ask_user_question`, and `approval/asked` with `rpc_correlation`.
   NEVER writes, checkpoints, or VACUUMs `sessions.sqlite`.
2. Active-vs-passive dedupe guard (`DshDedupeGuard`) that suppresses passive `turn/end`
   emission when an active `result_verdict` was already emitted during that turn, and
   routes passive `turn/end` (`confidence=None`) strictly to `role:meta-manager`.
3. Non-blocking HTTP RPC router (`DshRpcRouter`) calling DSH `:3096` directly (`<25ms`
   queue mode, NEVER spawning 30s-blocking `dsh-session-send`):
   - `rpc_correlation.rpc_method == "questions/answer"` -> POST `/questions/answer`
   - `rpc_correlation.rpc_method == "approval/respond"` -> POST `/approval/respond`
   - Normal deliveries -> POST `/session/prompt` (`mode="queue"`) with 64-bit nonce XML fence.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import uri_to_adapter_sid  # noqa: E402
from fleet_inbox.config import default_http_url, node_name  # noqa: E402
from fleet_inbox.schema import SCHEMA_VER, format_nonce_xml_fence, now_ms  # noqa: E402

DEFAULT_DSH_URL = os.environ.get("DSH_RPC_URL", default_http_url(3096))
DEFAULT_DSH_DB = Path(os.environ.get("DSH_SESSIONS_DB", "~/.dsh/sessions/.segments/sessions.sqlite")).expanduser()
DEFAULT_RPC_TIMEOUT_S = 2.0
SUMMARY_CAP = 180


def decode_dsh_payload(codec: int, data: bytes | str) -> dict[str, Any]:
    """Decode a DSH `session_events.data` cell (codec 0 = JSON, codec 1 = zstd frame)."""
    if codec == 0:
        raw_str = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else str(data)
        parsed = json.loads(raw_str)
    elif codec == 1:
        raw_bytes = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else str(data).encode("utf-8")
        # zstd compatibility (2026-12-31): route through the shared codec — tolerates frames with
        # UNKNOWN content size (streaming fallback) instead of hard-rejecting them.
        from fleet_inbox.zstdcodec import decompress as _zstd_decompress

        decompressed = _zstd_decompress(raw_bytes)
        parsed = json.loads(decompressed.decode("utf-8"))
    else:
        raise ValueError(f"unsupported DSH event codec: {codec!r}")

    if not isinstance(parsed, dict):
        raise ValueError("decoded DSH event payload must be a JSON object")
    return parsed


def session_short_id(session_id: str) -> str:
    return session_id.replace("session-", "")[:8]


def _extract_block_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [
            str(b.get("text", ""))
            for b in content
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        return " ".join(p for p in parts if p)
    return ""


def _summarize_turn(conn: sqlite3.Connection, session_id: str, seq: int) -> str:
    try:
        row = conn.execute(
            "SELECT codec, data FROM session_events "
            "WHERE session_id = ? AND seq <= ? AND type = 'assistant/message' "
            "ORDER BY seq DESC LIMIT 1",
            (session_id, seq),
        ).fetchone()
        if not row:
            return "no assistant text captured"
        decoded = decode_dsh_payload(int(row[0]), row[1])
        text = _extract_block_text((decoded.get("message") or {}).get("content")) or _extract_block_text(
            decoded.get("content")
        )
        collapsed = " ".join(text.split())
        return collapsed[:SUMMARY_CAP] or "no assistant text captured"
    except Exception:
        return "summary unavailable"


@dataclass(frozen=True)
class DshExtractedEnvelope:
    """Normalized ingress envelope candidate extracted from DSH SQLite."""

    event_no: int
    session_id: str
    seq: int
    event_type: str
    turn_start_ms: int
    envelope: dict[str, Any]


class DshDedupeGuard:
    """Suppresses passive `turn/end` when an active `result_verdict` already fired in the same turn.

    Works either with an in-memory set of emitted keys/turns or backed by a live `InboxQueue`
    SQLite table (read-only lookup) so watcher restarts never double-emit.
    """

    def __init__(self, queue: Any | None = None) -> None:
        self._queue = queue
        self._seen_keys: set[str] = set()
        self._active_verdicts: dict[str, list[int]] = {}  # from_actor -> [created_at_ms, ...]

    def record_active_verdict(self, from_actor: str, *, ts_ms: int | None = None) -> None:
        t = now_ms() if ts_ms is None else int(ts_ms)
        self._active_verdicts.setdefault(from_actor, []).append(t)

    def has_active_verdict_since(self, from_actor: str, turn_start_ms: int) -> bool:
        for ts in self._active_verdicts.get(from_actor, ()):
            if ts >= turn_start_ms:
                return True
        if self._queue is not None:
            with self._queue._lock:
                row = self._queue._conn.execute(
                    """
                    SELECT 1 FROM inbox_messages
                     WHERE from_actor = ?
                       AND kind = 'result_verdict'
                       AND created_at_ms >= ?
                     LIMIT 1
                    """,
                    (from_actor, int(turn_start_ms)),
                ).fetchone()
                if row is not None:
                    return True
        return False

    def should_emit(self, candidate: DshExtractedEnvelope) -> tuple[bool, str]:
        """Return `(allow, reason)` for a candidate DSH watcher envelope."""
        env = candidate.envelope
        idem = str(env.get("idempotency_key", ""))
        from_actor = str(env.get("from", ""))
        if idem in self._seen_keys:
            return False, "duplicate_idempotency_key"
        if candidate.event_type == "turn/end":
            if self.has_active_verdict_since(from_actor, candidate.turn_start_ms):
                return False, "suppressed_by_active_result_verdict"
        self._seen_keys.add(idem)
        return True, "ok"


def read_dsh_events_readonly(
    db_path: str | os.PathLike[str] = DEFAULT_DSH_DB,
    *,
    after_event_no: int = 0,
    registered_sessions: Sequence[str] | None = None,
    limit: int = 500,
    dedupe_guard: DshDedupeGuard | None = None,
) -> dict[str, Any]:
    """Read new DSH session events strictly read-only (`mode=ro`) and map to inbox envelopes.

    - Only top-level `session-*` sessions are processed (subagent UUIDs ignored).
    - If `registered_sessions` is provided, restricts extraction strictly to those session IDs.
    - Passive `turn/end` always routes to `role:meta-manager` with `confidence=None`.
    - `ask_user_question` and `approval/asked` attach `payload.rpc_correlation`.
    """
    path = Path(db_path).expanduser()
    if not path.exists():
        return {
            "v": SCHEMA_VER,
            "ok": False,
            "code": "ERR_DSH_DB_NOT_FOUND",
            "error": f"DSH sessions DB not found: {path}",
            "cursor": after_event_no,
            "envelopes": [],
            "suppressed": [],
        }

    reg_set = set(registered_sessions) if registered_sessions is not None else None
    uri = f"file:{path}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    try:
        rows = conn.execute(
            """
            SELECT event_no, session_id, seq, type, codec, data, created_at
              FROM session_events
             WHERE event_no > ?
               AND type IN ('turn/end', 'tool/call', 'approval/asked')
             ORDER BY event_no ASC
             LIMIT ?
            """,
            (int(after_event_no), int(limit)),
        ).fetchall()

        max_cursor = int(after_event_no)
        emitted: list[dict[str, Any]] = []
        suppressed: list[dict[str, Any]] = []

        for event_no, session_id, seq, etype, codec, data, created_at in rows:
            max_cursor = max(max_cursor, int(event_no))
            if not isinstance(session_id, str) or not session_id.startswith("session-"):
                continue
            if reg_set is not None and session_id not in reg_set:
                continue

            try:
                decoded = decode_dsh_payload(int(codec), data)
            except Exception:
                suppressed.append({"event_no": int(event_no), "reason": "decode_error"})
                continue

            s8 = session_short_id(session_id)
            from_actor = f"dsh:{node_name()}:{session_id}"
            ts_ms = int(created_at) if created_at and int(created_at) > 1_000_000_000_000 else now_ms()
            turn_start_ms = int(decoded.get("turn_start_ms") or ts_ms)
            candidate_env: dict[str, Any] | None = None

            if etype == "turn/end":
                reason = decoded.get("reason") or {}
                rkind = str(reason.get("kind", "completed"))
                if rkind == "aborted":
                    inner_kind = str((reason.get("reason") or {}).get("kind", ""))
                    if inner_kind == "disposed":
                        suppressed.append({"event_no": int(event_no), "reason": "disposed_noise"})
                        continue
                verdict = "DONE" if rkind == "completed" else "FAIL"
                summary_text = _summarize_turn(conn, session_id, int(seq))
                candidate_env = {
                    "from": from_actor,
                    "to": "role:meta-manager",  # passive turn/end NEVER buzzes role:operator directly
                    "priority": 2,
                    "kind": "result_verdict",
                    "thread_id": f"dsh/{s8}",
                    "idempotency_key": f"dsh-turn-{s8}-{seq}",
                    "payload": {
                        "summary": f"DSH {s8} turn/end ({rkind}): {summary_text}"[:280],
                        "verdict": verdict,
                        "confidence": None,
                    },
                }

            elif etype == "tool/call":
                tool_name = str(decoded.get("name") or decoded.get("toolName") or "")
                if tool_name != "ask_user_question":
                    continue
                call_id = str(decoded.get("call_id") or decoded.get("callId") or f"call-{seq}")
                args_obj = decoded.get("arguments") or decoded.get("input") or {}
                q_text = ""
                choices: list[str] = []
                if isinstance(args_obj, dict):
                    questions = args_obj.get("questions") or []
                    if isinstance(questions, list) and questions and isinstance(questions[0], dict):
                        q_text = str(questions[0].get("question") or "")
                        raw_opts = questions[0].get("options") or []
                        choices = [str(o)[:120] for o in raw_opts[:5] if str(o).strip()]
                    elif args_obj.get("question"):
                        q_text = str(args_obj["question"])
                summary = (f"QUESTION ({s8}): {q_text}" if q_text else f"QUESTION ({s8}): awaiting input")[:280]
                payload_obj: dict[str, Any] = {
                    "summary": summary,
                    "rpc_correlation": {
                        "call_id": call_id[:128],
                        "rpc_method": "questions/answer",
                        "tool_name": "ask_user_question",
                    },
                }
                if choices:
                    payload_obj["choices"] = choices
                candidate_env = {
                    "from": from_actor,
                    "to": "role:operator",
                    "priority": 1,
                    "kind": "question",
                    "thread_id": f"dsh/{s8}",
                    "idempotency_key": f"dsh-q-{s8}-{seq}",
                    "payload": payload_obj,
                }

            elif etype == "approval/asked":
                call_id = str(decoded.get("call_id") or decoded.get("approvalId") or f"appr-{seq}")
                tool_name = str(decoded.get("toolName") or decoded.get("tool") or "tool")[:64]
                reason_txt = str(decoded.get("reason") or "approval requested")
                candidate_env = {
                    "from": from_actor,
                    "to": "role:operator",
                    "priority": 1,
                    "kind": "approval_request",
                    "thread_id": f"dsh/{s8}",
                    "idempotency_key": f"dsh-appr-{s8}-{seq}",
                    "payload": {
                        "summary": f"APPROVAL ({s8}) {tool_name}: {reason_txt}"[:280],
                        "choices": ["approve", "deny"],
                        "rpc_correlation": {
                            "call_id": call_id[:128],
                            "rpc_method": "approval/respond",
                            "tool_name": tool_name,
                        },
                    },
                }

            if candidate_env is None:
                continue

            extracted = DshExtractedEnvelope(
                event_no=int(event_no),
                session_id=session_id,
                seq=int(seq),
                event_type=etype,
                turn_start_ms=turn_start_ms,
                envelope=candidate_env,
            )
            if dedupe_guard is not None:
                allowed, reason_str = dedupe_guard.should_emit(extracted)
                if not allowed:
                    suppressed.append({"event_no": int(event_no), "idempotency_key": candidate_env["idempotency_key"], "reason": reason_str})
                    continue
            emitted.append(candidate_env)

        return {
            "v": SCHEMA_VER,
            "ok": True,
            "cursor": max_cursor,
            "envelopes": emitted,
            "suppressed": suppressed,
        }
    finally:
        conn.close()


def _default_http_post(url: str, body: dict[str, Any], timeout_s: float) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            status = int(resp.status)
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except ValueError:
        parsed = {"raw": raw[:300]}
    return status, parsed if isinstance(parsed, dict) else {"result": parsed}


class DshRpcRouter:
    """Non-blocking DSH HTTP RPC router (`:3096`) with `rpc_correlation` support.

    Never spawns `dsh-session-send` (`OBSERVE_S=30`). Always uses short timeout
    queue-mode HTTP RPC and unblocks paused turns via `/questions/answer` or
    `/approval/respond` when `payload.rpc_correlation` is present.
    """

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_DSH_URL,
        timeout_s: float = DEFAULT_RPC_TIMEOUT_S,
        http_post: Callable[[str, dict[str, Any], float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = max(0.2, min(float(timeout_s), 5.0))
        self._http_post = http_post or _default_http_post

    def build_rpc_request(self, envelope: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        """Map an inbox envelope to `(endpoint_path, json_body)` using `rpc_correlation`."""
        target_uri = str(envelope.get("resolved_to") or envelope.get("to") or "")
        session_id = uri_to_adapter_sid(target_uri)
        payload = envelope.get("payload") or {}
        corr = payload.get("rpc_correlation") if isinstance(payload, Mapping) else None

        if isinstance(corr, Mapping) and corr.get("rpc_method") == "questions/answer":
            answer_text = str(payload.get("body") or payload.get("summary") or "")
            return (
                "/questions/answer",
                {
                    "session_id": session_id,
                    "call_id": str(corr.get("call_id", "")),
                    "tool_name": str(corr.get("tool_name") or "ask_user_question"),
                    "answer": answer_text,
                    "envelope_id": envelope.get("id"),
                },
            )

        if isinstance(corr, Mapping) and corr.get("rpc_method") == "approval/respond":
            decision = str(payload.get("body") or payload.get("summary") or "deny").strip().lower()
            approved = decision in ("approve", "approved", "yes", "allow", "true", "1")
            return (
                "/approval/respond",
                {
                    "session_id": session_id,
                    "call_id": str(corr.get("call_id", "")),
                    "tool_name": str(corr.get("tool_name") or ""),
                    "approved": approved,
                    "decision": decision,
                    "envelope_id": envelope.get("id"),
                },
            )

        fenced = format_nonce_xml_fence(dict(envelope))
        return (
            "/session/prompt",
            {
                "session_id": session_id,
                "mode": "queue",
                "text": fenced,
                "envelope_id": envelope.get("id"),
                "priority": envelope.get("priority", 2),
            },
        )

    def send(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        """Deliver an envelope to DSH non-blockingly; fail open on offline upstream."""
        endpoint, body = self.build_rpc_request(envelope)
        url = f"{self.base_url}{endpoint}"
        try:
            status, resp = self._http_post(url, body, self.timeout_s)
        except OSError as exc:
            return {
                "v": SCHEMA_VER,
                "ok": False,
                "status": 503,
                "code": "ERR_HARNESS_UNREACHABLE",
                "harness": "dsh",
                "endpoint": endpoint,
                "retryable": True,
                "error": f"DSH RPC unreachable ({self.base_url}): {exc}",
            }

        ok = 200 <= status < 300
        return {
            "v": SCHEMA_VER,
            "ok": ok,
            "status": status,
            "code": "OK" if ok else "ERR_DSH_RPC",
            "harness": "dsh",
            "endpoint": endpoint,
            "session_id": body.get("session_id"),
            "retryable": status >= 500 or status == 429,
            "response": resp,
        }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DSH read-only SQLite watcher & non-blocking HTTP RPC adapter")
    parser.add_argument("--db", default=str(DEFAULT_DSH_DB), help="Path to DSH sessions.sqlite (opened mode=ro)")
    parser.add_argument("--after", type=int, default=0, help="Read events with event_no > N")
    parser.add_argument("--limit", type=int, default=50, help="Max events to read")
    parser.add_argument("--dry-run-rpc", action="store_true", help="Print sample RPC route plan without sending")
    args = parser.parse_args(argv)

    if args.dry_run_rpc:
        router = DshRpcRouter()
        sample = {
            "id": "ibx_01j00000000000000000000000",
            "from": "role:operator",
            "to": "dsh:local:session-deadbeef",
            "priority": 1,
            "kind": "steer",
            "thread_id": "dsh/deadbeef",
            "verified_tier": "operator",
            "payload": {
                "summary": "Proceed with Option A",
                "rpc_correlation": {"call_id": "call-42", "rpc_method": "questions/answer", "tool_name": "ask_user_question"},
            },
        }
        ep, body = router.build_rpc_request(sample)
        print(json.dumps({"v": SCHEMA_VER, "ok": True, "dry_run": True, "endpoint": ep, "body": body}, ensure_ascii=False))
        return 0

    out = read_dsh_events_readonly(args.db, after_event_no=args.after, limit=args.limit)
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())
