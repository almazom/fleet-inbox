"""Command-line interface for fleet-inbox.

Pure Python 3 stdlib CLI with deterministic exit codes, single-line `--json`
machine envelope, and selectable transport (`--transport auto|uds|http|maildir|sqlite`)
for any harness (Antigravity, DSH, ZCode, OpenCode, Kimi, Claude, Codex, Qoder).

Exit codes:
  0 - ok
  1 - runtime / not-found / system error
  2 - validation / usage / auth / acl error
  3 - empty queue / wait timeout / stale lease fence conflict
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from .capsule import format_capsule_fields
from .config import default_http_url
from .client import (
    TransportError,
    http_call,
    http_wait_sse,
    probe_uds_available,
    response_exit_code,
    uds_call,
)
from .maildir import MAX_SPOOL_DRAIN_PER_TICK, MaildirSpool, default_spool_dir
from .queue import (
    DEFAULT_ACK_TTL_S,
    DEFAULT_LEASE_TTL_S,
    InboxQueue,
)
from .schema import (
    DEFAULT_MAX_ATTEMPTS,
    KINDS,
    PRIORITIES,
    SCHEMA_VER,
    VERDICTS,
    VERIFIED_TIERS,
    InboxError,
    ValidationError,
    validate_actor_uri,
    validate_kind,
    validate_priority,
)
from .secrets import KnownSecretsScrubber
from .security import MINTABLE_TIERS, default_hmac_key_path, ensure_hmac_key, mint_token
from .server import default_socket_path

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VALIDATION = 2
EXIT_EMPTY_OR_CONFLICT = 3

TRANSPORTS = ("auto", "uds", "http", "maildir", "sqlite")


class _AgentArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises ValidationError instead of printing raw stderr + sys.exit."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValidationError(message, code="ERR_USAGE", hint="Run `fleet-inbox --help` for usage")


def _emit(payload: dict[str, Any], *, as_json: bool, text_lines: list[str] | None = None) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        lines = text_lines if text_lines is not None else [json.dumps(payload, ensure_ascii=False)]
        sys.stdout.write("\n".join(lines) + "\n")


def _emit_error(err: InboxError, *, as_json: bool) -> int:
    if as_json:
        sys.stdout.write(json.dumps(err.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        hint_part = f" | hint: {err.hint}" if err.hint else ""
        sys.stderr.write(f"ERROR [{err.code}]: {err.message}{hint_part}\n")
    return err.exit_code


def _build_parser() -> _AgentArgumentParser:
    # Shared flags accepted both before and after subcommand
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "--json",
        dest="json_out",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit single-line machine JSON envelope on stdout",
    )
    shared.add_argument(
        "--db",
        dest="db_path",
        default=argparse.SUPPRESS,
        help="SQLite WAL DB path (overrides FLEET_INBOX_DB env var)",
    )
    shared.add_argument(
        "--transport",
        dest="transport",
        choices=TRANSPORTS,
        default=argparse.SUPPRESS,
        help="Transport: auto|uds|http|maildir|sqlite (default: auto)",
    )
    shared.add_argument(
        "--socket",
        dest="sock_path",
        default=argparse.SUPPRESS,
        help="Unix Domain Socket path (overrides FLEET_INBOX_SOCK)",
    )
    shared.add_argument(
        "--http-url",
        dest="http_url",
        default=argparse.SUPPRESS,
        help="HTTP inbox base URL (overrides FLEET_INBOX_HTTP_URL)",
    )
    shared.add_argument(
        "--token",
        dest="auth_token",
        default=argparse.SUPPRESS,
        help="Scoped HMAC inbox token (overrides FLEET_INBOX_TOKEN)",
    )
    shared.add_argument(
        "--spool-dir",
        dest="spool_dir",
        default=argparse.SUPPRESS,
        help="Maildir spool directory (overrides FLEET_INBOX_SPOOL_DIR)",
    )
    shared.add_argument(
        "--hmac-key",
        dest="hmac_key_path",
        default=argparse.SUPPRESS,
        help="HMAC signing key path (overrides FLEET_INBOX_HMAC_KEY_PATH)",
    )

    parser = _AgentArgumentParser(
        prog="fleet-inbox",
        description="Unified harness-agnostic persistent priority queue CLI (SQLite WAL / UDS / HTTP / Maildir).",
        parents=[shared],
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # send
    p_send = sub.add_parser("send", parents=[shared], help="Enqueue an Envelope v1 message")
    p_send.add_argument("--from", dest="from_actor", default=None, help="Sender URI (lowercase ASCII)")
    p_send.add_argument("--to", dest="to_mailbox", required=True, help="Recipient mailbox URI")
    p_send.add_argument("--kind", default="task_dispatch", choices=KINDS, help="Envelope kind")
    p_send.add_argument(
        "--priority", "-p", type=int, default=2, choices=PRIORITIES, help="Priority 0 (highest) .. 4 (lowest)"
    )
    p_send.add_argument("--summary", "-s", required=True, help="Short summary (<= 280 chars)")
    p_send.add_argument("--body", "-b", default="", help="Message body (<= 32 KiB)")
    p_send.add_argument("--body-file", default=None, help="Read body from file path (or '-' for stdin)")
    p_send.add_argument(
        "--format",
        dest="wire_format",
        choices=("plain", "capsule"),
        default="plain",
        help="Validate/sanitize a three-line capsule (default: plain, unchanged)",
    )
    p_send.add_argument("--thread", dest="thread_id", default=None, help="Thread identifier")
    p_send.add_argument("--reply-to", dest="reply_to", default=None, help="Parent envelope ID")
    p_send.add_argument("--idempotency-key", "-k", default=None, help="Caller idempotency key")
    p_send.add_argument("--ttl", dest="ttl_s", type=int, default=None, help="TTL in seconds (60..604800)")
    p_send.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS, help="Max delivery attempts (1..10)")
    p_send.add_argument("--hop-count", type=int, default=0, help="Automated forward hop count")
    p_send.add_argument("--origin", action="append", default=None, help="Origin chain entry (repeatable)")
    p_send.add_argument("--tier", dest="verified_tier", default="delegate", choices=VERIFIED_TIERS)
    p_send.add_argument("--worker-codename", default=None, help="Optional worker codename")
    p_send.add_argument(
        "--actor",
        dest="sender_actor",
        default=None,
        help="Readable sender alias stored alongside verified from (keeps LOCAL_PEERPID/HMAC from intact)",
    )
    p_send.add_argument("--verdict", default=None, choices=VERDICTS)
    p_send.add_argument("--confidence", type=float, default=None)
    p_send.add_argument("--evidence-sha", default=None, help="Evidence SHA (E:sha:...)")
    p_send.add_argument("--choice", dest="choices", action="append", default=None, help="Choice option (repeatable)")
    p_send.add_argument("--artifact", dest="artifact_refs", action="append", default=None, help="Artifact path/URI (repeatable)")
    p_send.add_argument("--enforce-acl", action="store_true", default=False, help="Enforce tier ACL on control kinds")

    # poll
    p_poll = sub.add_parser("poll", parents=[shared], help="Read-only peek of queued messages")
    p_poll.add_argument("--to", dest="to_mailbox", required=True, help="Recipient mailbox URI")
    p_poll.add_argument("--priority-max", type=int, default=None, choices=PRIORITIES)
    p_poll.add_argument("--kind", dest="kinds", default=None, help="Comma-separated kinds filter")
    p_poll.add_argument("--state", dest="states", default="queued", help="Comma-separated states (default: queued)")
    p_poll.add_argument("--limit", type=int, default=20)
    p_poll.add_argument("--include-future", action="store_true", default=False)

    # claim
    p_claim = sub.add_parser("claim", parents=[shared], help="Atomically claim top priority message")
    p_claim.add_argument("--to", dest="to_mailbox", required=True, help="Recipient mailbox URI")
    p_claim.add_argument("--actor", dest="actor_id", required=True, help="Claiming worker URI")
    p_claim.add_argument("--lease-ttl", dest="lease_ttl_s", type=int, default=DEFAULT_LEASE_TTL_S)
    p_claim.add_argument("--priority-max", type=int, default=None, choices=PRIORITIES)
    p_claim.add_argument("--kind", dest="kinds", default=None, help="Comma-separated kinds filter")

    # heartbeat
    p_hb = sub.add_parser("heartbeat", parents=[shared], help="Extend an active lease")
    p_hb.add_argument("--id", dest="msg_id", required=True, help="Envelope ID")
    p_hb.add_argument("--fence", type=int, default=None, help="Expected lease_fence token")
    p_hb.add_argument("--actor", dest="actor_id", default=None, help="Expected lease_owner URI")
    p_hb.add_argument("--lease-ttl", dest="lease_ttl_s", type=int, default=DEFAULT_LEASE_TTL_S)

    # ack
    p_ack = sub.add_parser("ack", parents=[shared], help="Acknowledge leased message (leased -> acked)")
    p_ack.add_argument("--id", dest="msg_id", required=True, help="Envelope ID")
    p_ack.add_argument("--fence", type=int, default=None, help="Expected lease_fence token")
    p_ack.add_argument("--actor", dest="actor_id", default=None, help="Expected lease_owner URI")
    p_ack.add_argument("--lease-ttl", dest="lease_ttl_s", type=int, default=DEFAULT_ACK_TTL_S)
    p_ack.add_argument("--note", default="", help="Optional ack note")

    # done
    p_done = sub.add_parser("done", parents=[shared], help="Complete message (leased/acked -> done)")
    p_done.add_argument("--id", dest="msg_id", required=True, help="Envelope ID")
    p_done.add_argument("--fence", type=int, default=None, help="Expected lease_fence token")
    p_done.add_argument("--actor", dest="actor_id", default=None, help="Expected lease_owner URI")
    p_done.add_argument("--summary", "--result-summary", dest="result_summary", default="", help="Result summary")
    p_done.add_argument("--verdict", default=None, choices=VERDICTS)
    p_done.add_argument("--evidence-sha", default=None)

    # nack
    p_nack = sub.add_parser("nack", parents=[shared], help="Reject message (backoff retry or DLQ)")
    p_nack.add_argument("--id", dest="msg_id", required=True, help="Envelope ID")
    p_nack.add_argument("--fence", type=int, default=None, help="Expected lease_fence token")
    p_nack.add_argument("--actor", dest="actor_id", default=None, help="Expected lease_owner URI")
    p_nack.add_argument("--reason", default="nacked", help="Failure reason")
    p_nack.add_argument("--dead-letter", action="store_true", default=False, help="Force straight to DLQ")

    # reap
    p_consume = sub.add_parser("consume", parents=[shared], help="One-shot meta triage: mark eligible queued envelopes done")
    p_consume.add_argument("--to", dest="to_mailbox", required=True, help="Recipient mailbox URI")
    p_consume.add_argument(
        "--kind",
        dest="kinds",
        default="progress,result_verdict",
        help="Comma-separated kinds or 'all' (default: progress,result_verdict — spares P0 alerts/questions)",
    )
    p_consume.add_argument("--limit", type=int, default=50)
    p_consume.add_argument("--actor", dest="actor_id", default="meta:consume", help="Consumer actor URI (default meta:consume)")
    p_consume.add_argument("--priority-max", type=int, default=None, choices=PRIORITIES)
    p_consume.add_argument("--summary", dest="result_summary", default="", help="Optional result summary recorded on done")

    p_reap = sub.add_parser("reap", parents=[shared], help="Reclaim expired leases and expire overdue TTLs")
    p_reap.add_argument("--to", dest="to_mailbox", default=None, help="Optional mailbox filter for lease reaper")
    p_reap.add_argument(
        "--archive-after",
        dest="archive_after_s",
        type=int,
        default=None,
        help="Archive done/expired older than N seconds (DLQ older than 2*N)",
    )

    # status
    p_status = sub.add_parser("status", parents=[shared], help="Queue status summary")
    p_status.add_argument("--to", dest="to_mailbox", default=None, help="Optional mailbox filter")
    p_status.add_argument("--dlq", action="store_true", default=False, help="Include DLQ entries")
    p_status.add_argument(
        "--markdown-capsule", action="store_true", default=False, help="Render compaction capsule Markdown"
    )

    # wait
    p_wait = sub.add_parser("wait", parents=[shared], help="Wait for an eligible message (optionally claim)")
    p_wait.add_argument("--to", dest="to_mailbox", required=True, help="Recipient mailbox URI")
    p_wait.add_argument("--timeout", dest="timeout_s", type=float, default=30.0, help="Timeout in seconds")
    p_wait.add_argument("--claim", action="store_true", default=False, help="Atomically claim when message arrives")
    p_wait.add_argument("--actor", dest="actor_id", default=None, help="Claiming worker URI (required with --claim)")
    p_wait.add_argument("--lease-ttl", dest="lease_ttl_s", type=int, default=DEFAULT_LEASE_TTL_S)
    p_wait.add_argument("--priority-max", type=int, default=None, choices=PRIORITIES)
    p_wait.add_argument("--kind", dest="kinds", default=None, help="Comma-separated kinds filter")

    # drain (Maildir spool -> SQLite WAL)
    p_drain = sub.add_parser("drain", parents=[shared], help="Drain Maildir spool into SQLite WAL (max 64/tick)")
    p_drain.add_argument("--max-files", type=int, default=MAX_SPOOL_DRAIN_PER_TICK)

    # mint-token (HMAC capability token)
    p_mint = sub.add_parser("mint-token", parents=[shared], help="Mint a scoped HMAC capability token")
    p_mint.add_argument("--tier", required=True, choices=sorted(MINTABLE_TIERS))
    p_mint.add_argument("--from-prefix", default="*")
    p_mint.add_argument("--parent-uri", default="")
    p_mint.add_argument("--ttl", dest="ttl_s", type=int, default=86400)
    p_mint.add_argument("--init-key", action="store_true", default=False, help="Explicitly create 0600 HMAC key if missing")

    return parser


def _split_csv(val: str | None) -> list[str] | None:
    if not val:
        return None
    parts = [p.strip() for p in val.split(",") if p.strip()]
    return parts or None


def _resolve_transport(args: argparse.Namespace) -> str:
    explicit = getattr(args, "transport", None) or os.environ.get("FLEET_INBOX_TRANSPORT", "").strip() or "auto"
    if explicit != "auto":
        return explicit

    sock_arg = getattr(args, "sock_path", None)
    http_arg = getattr(args, "http_url", None)
    db_arg = getattr(args, "db_path", None)
    spool_arg = getattr(args, "spool_dir", None)

    has_explicit_sock = bool(sock_arg or os.environ.get("FLEET_INBOX_SOCK", "").strip())
    has_explicit_http = bool(http_arg or os.environ.get("FLEET_INBOX_HTTP_URL", "").strip())
    has_explicit_db = bool(db_arg or os.environ.get("FLEET_INBOX_DB", "").strip())

    # Preserve strict local DB isolation when FLEET_INBOX_DB / --db is explicitly targeted
    if has_explicit_db and not has_explicit_sock and not has_explicit_http:
        return "sqlite"

    sock_p = Path(sock_arg).expanduser() if sock_arg else default_socket_path()
    # transport selection (2026-12-31): liveness-qualify the sock hint — a STALE explicit sock must
    # not defeat explicit-DB isolation (it used to fall through to the maildir branch
    # on `send`, silently splitting the message path from poll/claim).
    sock_live = probe_uds_available(sock_p)
    if has_explicit_db and not has_explicit_http and not (has_explicit_sock and sock_live):
        return "sqlite"

    if sock_live:
        return "uds"

    http_url = http_arg or os.environ.get("FLEET_INBOX_HTTP_URL", "").strip()
    if http_url:
        return "http"

    if args.command == "send" and (
        spool_arg or os.environ.get("FLEET_INBOX_SPOOL_DIR", "").strip()
    ):
        return "maildir"

    return "sqlite"


def _read_send_body(args: argparse.Namespace) -> str:
    body = args.body
    if args.body_file is not None:
        if args.body_file == "-":
            body = sys.stdin.read()
        else:
            body = Path(args.body_file).read_text(encoding="utf-8")
    return body


def _send_text(args: argparse.Namespace) -> tuple[str, str]:
    """Resolve send text once so every transport applies the same wire format."""
    body = _read_send_body(args)
    if getattr(args, "wire_format", "plain") == "capsule":
        try:
            return format_capsule_fields(args.summary, body)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                str(exc),
                code="ERR_CAPSULE_FORMAT",
                hint="Use one verdict summary and exactly two body lines: proof and remainder",
            ) from exc
    return args.summary, body


def _load_optional_hmac_key(hmac_key_path: str | None) -> bytes | None:
    p = Path(hmac_key_path).expanduser() if hmac_key_path else default_hmac_key_path()
    if p.exists():
        return ensure_hmac_key(p, create=False)
    return None


def _run_remote_command(
    transport: str,
    args: argparse.Namespace,
    *,
    as_json: bool,
) -> int:
    cmd = args.command
    token = getattr(args, "auth_token", None) or os.environ.get("FLEET_INBOX_TOKEN", "").strip() or None
    operator_key = os.environ.get("FLEET_INBOX_OPERATOR_KEY", "").strip() or None
    sock_arg = getattr(args, "sock_path", None)
    sock_p = Path(sock_arg).expanduser() if sock_arg else default_socket_path()
    http_url = getattr(args, "http_url", None) or os.environ.get("FLEET_INBOX_HTTP_URL", "").strip() or default_http_url(4100)

    params: dict[str, Any] = {}
    if cmd == "send":
        from_actor = args.from_actor or os.environ.get("FLEET_INBOX_ACTOR") or "cli:local:default"
        summary, body = _send_text(args)
        params = {
            "from": from_actor,
            "to": args.to_mailbox,
            "summary": summary,
            "kind": args.kind,
            "priority": args.priority,
            "body": body,
            "thread_id": args.thread_id,
            "reply_to": args.reply_to,
            "idempotency_key": args.idempotency_key,
            "ttl_s": args.ttl_s,
            "max_attempts": args.max_attempts,
            "hop_count": args.hop_count,
            "origin_chain": args.origin,
            "worker_codename": args.worker_codename or (args.sender_actor[:64] if args.sender_actor else None),
            "actor_label": args.sender_actor,
            "verdict": args.verdict,
            "confidence": args.confidence,
            "evidence_sha": args.evidence_sha,
            "choices": args.choices,
            "artifact_refs": args.artifact_refs,
        }
    elif cmd == "poll":
        params = {
            "to": args.to_mailbox,
            "priority_max": args.priority_max,
            "kinds": _split_csv(args.kinds),
            "states": _split_csv(args.states) or ["queued"],
            "limit": args.limit,
            "include_future": args.include_future,
        }
    elif cmd == "claim":
        params = {
            "to": args.to_mailbox,
            "actor": args.actor_id,
            "lease_ttl_s": args.lease_ttl_s,
            "priority_max": args.priority_max,
            "kinds": _split_csv(args.kinds),
        }
    elif cmd == "heartbeat":
        params = {
            "id": args.msg_id,
            "fence": args.fence,
            "actor": args.actor_id,
            "lease_ttl_s": args.lease_ttl_s,
        }
    elif cmd == "ack":
        params = {
            "id": args.msg_id,
            "fence": args.fence,
            "actor": args.actor_id,
            "lease_ttl_s": args.lease_ttl_s,
            "note": args.note,
        }
    elif cmd == "done":
        params = {
            "id": args.msg_id,
            "fence": args.fence,
            "actor": args.actor_id,
            "result_summary": args.result_summary,
            "verdict": args.verdict,
            "evidence_sha": args.evidence_sha,
        }
    elif cmd == "nack":
        params = {
            "id": args.msg_id,
            "fence": args.fence,
            "actor": args.actor_id,
            "reason": args.reason,
            "dead_letter": args.dead_letter,
        }
    elif cmd == "reap":
        params = {
            "to": args.to_mailbox,
            "archive_after_s": args.archive_after_s,
        }
    elif cmd == "status":
        params = {
            "to": args.to_mailbox,
            "dlq": args.dlq,
            "markdown_capsule": args.markdown_capsule,
        }
    elif cmd == "wait":
        params = {
            "to": args.to_mailbox,
            "timeout_s": args.timeout_s,
            "claim": args.claim,
            "actor": args.actor_id,
            "lease_ttl_s": args.lease_ttl_s,
            "priority_max": args.priority_max,
            "kinds": _split_csv(args.kinds),
        }
    else:
        raise ValidationError(f"command {cmd!r} is not supported over transport {transport!r}")

    if transport == "uds":
        timeout = (args.timeout_s + 5.0) if cmd == "wait" else 10.0
        resp = uds_call(cmd, params, sock_path=sock_p, auth_token=token, timeout_s=timeout)
    elif transport == "http":
        if cmd == "wait":
            resp = http_wait_sse(
                args.to_mailbox,
                base_url=http_url,
                timeout_s=args.timeout_s,
                claim=args.claim,
                actor_id=args.actor_id,
                lease_ttl_s=args.lease_ttl_s,
                priority_max=args.priority_max,
                kinds=_split_csv(args.kinds),
                auth_token=token,
                operator_key=operator_key,
            )
        else:
            _status, resp = http_call(
                cmd,
                params,
                base_url=http_url,
                auth_token=token,
                operator_key=operator_key,
            )
    else:  # pragma: no cover
        raise TransportError(f"unsupported remote transport: {transport}")

    if cmd == "poll" and not as_json and resp.get("ok"):
        lines = [
            f"{m['id']} P{m['priority']} {m['state']} {m['kind']} {_format_sender(m)} | {m['payload']['summary']}"
            for m in (resp.get("messages") or [])
        ] or ["(empty)"]
        sys.stdout.write("\n".join(lines) + "\n")
    elif not as_json and cmd == "status" and args.markdown_capsule and resp.get("ok") and "markdown" in resp:
        sys.stdout.write(resp["markdown"] + "\n")
    else:
        _emit(resp, as_json=as_json)
    return response_exit_code(resp)


def _consume_kinds_param(raw: str | None) -> list[str] | None:
    ks = ("progress,result_verdict" if raw is None else str(raw)).strip()
    if ks == "all":
        return None
    parts = [p.strip() for p in ks.split(",") if p.strip()]
    if not parts:
        raise ValidationError("consume --kind must not be empty (pass 'all' for all kinds)")
    return [validate_kind(p) for p in parts]


def _format_sender(m: dict[str, Any]) -> str:
    payload = m.get("payload") if isinstance(m.get("payload"), dict) else {}
    al = m.get("actor_label") or payload.get("actor_label") or m.get("worker_codename")
    base = f"from={m.get('from')}"
    return f"{base} actor={al}" if al and str(al) != str(m.get("from")) else base


def _consume_text_lines(res: dict[str, Any]) -> list[str]:
    items = res.get("messages") or []
    lines = [
        f"{m['id']} DONE P{m['priority']} {m['kind']} {_format_sender(m)} | {m['payload']['summary']}"
        for m in items
    ]
    lines.append(f"CONSUMED count={res.get('consumed_count', len(items))} to={res.get('to')}")
    return lines


def _run_consume_remote(transport: str, args: argparse.Namespace, *, as_json: bool) -> int:
    """Run `consume` over UDS/HTTP, falling back to lease-safe claim+done on pre-upgrade servers."""
    if isinstance(args.limit, bool) or not isinstance(args.limit, int) or not (1 <= args.limit <= 500):
        raise ValidationError(f"limit must be integer in [1, 500], got {args.limit}")
    validate_actor_uri(args.to_mailbox, "to")
    actor_id = validate_actor_uri(args.actor_id or "meta:consume", "actor")
    kinds_param = _consume_kinds_param(args.kinds)
    if args.priority_max is not None:
        validate_priority(args.priority_max)
    params = {
        "to": args.to_mailbox,
        "kinds": kinds_param,
        "limit": args.limit,
        "actor": actor_id,
        "priority_max": args.priority_max,
        "result_summary": args.result_summary,
    }
    token = getattr(args, "auth_token", None) or os.environ.get("FLEET_INBOX_TOKEN", "").strip() or None
    operator_key = os.environ.get("FLEET_INBOX_OPERATOR_KEY", "").strip() or None
    sock_arg = getattr(args, "sock_path", None)
    sock_p = Path(sock_arg).expanduser() if sock_arg else default_socket_path()
    http_url = getattr(args, "http_url", None) or os.environ.get("FLEET_INBOX_HTTP_URL", "").strip() or default_http_url(4100)

    def _call(op: str, call_params: dict[str, Any]) -> dict[str, Any]:
        if transport == "uds":
            return uds_call(op, call_params, sock_path=sock_p, auth_token=token, timeout_s=15.0)
        _st, body = http_call(
            op,
            call_params,
            base_url=http_url,
            auth_token=token,
            operator_key=operator_key,
            timeout_s=15.0,
        )
        return body

    native: dict[str, Any] | None = None
    try:
        native = _call("consume", params)
    except TransportError:
        raise

    unknown_op = (
        native is not None
        and not native.get("ok")
        and native.get("code") == "ERR_VALIDATION"
        and "unknown inbox operation" in str(native.get("error", ""))
    )
    if native is not None and not unknown_op:
        _emit(native, as_json=as_json, text_lines=_consume_text_lines(native))
        return response_exit_code(native)

    # Pre-upgrade embedding server server loaded into memory does not know `consume` yet.
    # Fallback uses only remote claim -> done (never touches foreign leases) and is
    # fence-safe by construction. P0 alerts/questions stay untouched unless kinds='all'.
    done_items: list[dict[str, Any]] = []
    failed_ids: list[str] = []
    released_ids: list[str] = []
    seen_ids: set[str] = set()
    failures = 0
    last_error: dict[str, Any] = {}
    claim_fatal: dict[str, Any] | None = None
    max_iters = max(int(args.limit) * 3, 12)
    for _ in range(max_iters):
        if len(done_items) >= args.limit:
            break
        c = _call(
            "claim",
            {
                "to": args.to_mailbox,
                "actor": actor_id,
                "lease_ttl_s": DEFAULT_LEASE_TTL_S,
                "priority_max": args.priority_max,
                "kinds": kinds_param,
            },
        )
        if c.get("ok") and c.get("message"):
            msg = c["message"]
        elif c.get("code") == "ERR_EMPTY" or (c.get("ok") and not c.get("message")):
            break  # genuinely empty for this filter
        else:
            # Auth / validation / runtime failure — never disguise as ok:true empty consume.
            claim_fatal = c
            break
        if msg["id"] in seen_ids:
            break  # loop guard; failed leases were already released below via nack
        seen_ids.add(msg["id"])
        d = _call(
            "done",
            {
                "id": msg["id"],
                "fence": msg["lease_fence"],
                "actor": actor_id,
                "result_summary": args.result_summary or "consumed via meta triage",
                "verdict": None,
                "evidence_sha": None,
            },
        )
        if d.get("ok"):
            done_items.append(d.get("message") or msg)
        else:
            failures += 1
            last_error = d
            failed_ids.append(msg["id"])
            # Release lease back to queued (with small nack backoff) rather than stranding
            # it for full lease TTL — only when nack cannot push it into DLQ.
            cur_attempt = int(msg.get("attempt_count") or msg.get("attempt") or 1)
            max_att = int(msg.get("max_attempts") or 5)
            if cur_attempt < max_att:
                nres = _call(
                    "nack",
                    {
                        "id": msg["id"],
                        "fence": msg["lease_fence"],
                        "actor": actor_id,
                        "reason": "consume done failed; releasing lease",
                        "dead_letter": False,
                    },
                )
                if nres.get("ok") and not nres.get("dead_lettered"):
                    released_ids.append(msg["id"])
            if failures >= 3:
                break

    if claim_fatal is not None:
        fatal_out = dict(claim_fatal)
        fatal_out.setdefault("v", SCHEMA_VER)
        fatal_out["op"] = "consume"
        fatal_out["consumed_count"] = len(done_items)
        fatal_out["ids"] = [m["id"] for m in done_items]
        _emit(fatal_out, as_json=as_json)
        return response_exit_code(fatal_out)

    if failed_ids:
        err_out = {
            "v": SCHEMA_VER,
            "ok": False,
            "op": "consume",
            "code": str(last_error.get("code") or "ERR_INTERNAL"),
            "error": str(last_error.get("error") or "failed to close claimed envelopes"),
            "to": args.to_mailbox,
            "consumed_count": len(done_items),
            "ids": [m["id"] for m in done_items],
            "failed_ids": failed_ids,
            "released_ids": released_ids,
            "messages": done_items,
            "via": "claim-done-fallback",
        }
        _emit(err_out, as_json=as_json)
        return response_exit_code(err_out)

    out = {
        "v": SCHEMA_VER,
        "ok": True,
        "op": "consume",
        "to": args.to_mailbox,
        "consumed_count": len(done_items),
        "ids": [m["id"] for m in done_items],
        "messages": done_items,
        "via": "claim-done-fallback",
    }
    _emit(out, as_json=as_json, text_lines=_consume_text_lines(out))
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv

    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except ValidationError as err:
        return _emit_error(err, as_json=wants_json)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_OK

    as_json = bool(getattr(args, "json_out", False))
    db_path = getattr(args, "db_path", None)

    try:
        cmd = args.command

        if cmd == "mint-token":
            hmac_arg = getattr(args, "hmac_key_path", None)
            key_p = Path(hmac_arg).expanduser() if hmac_arg else default_hmac_key_path()
            key = ensure_hmac_key(key_p, create=bool(args.init_key))
            tok = mint_token(
                key,
                tier=args.tier,
                from_prefix=args.from_prefix,
                parent_uri=args.parent_uri,
                ttl_s=args.ttl_s,
            )
            out = {
                "v": SCHEMA_VER,
                "ok": True,
                "op": "mint-token",
                "tier": args.tier,
                "from_prefix": args.from_prefix,
                "ttl_s": args.ttl_s,
                "token": tok,
            }
            _emit(out, as_json=as_json, text_lines=[tok])
            return EXIT_OK

        if cmd == "drain":
            scrubber = KnownSecretsScrubber()
            hmac_key = _load_optional_hmac_key(getattr(args, "hmac_key_path", None))
            spool_arg = getattr(args, "spool_dir", None)
            spool_p = Path(spool_arg).expanduser() if spool_arg else default_spool_dir()
            spool = MaildirSpool(spool_p, hmac_key=hmac_key, scrubber=scrubber)
            with InboxQueue(db_path=db_path, scrubber=scrubber) as q:
                res = spool.drain_tick(q, max_files=args.max_files)
            out = {"v": SCHEMA_VER, "ok": True, "op": "drain", **res}
            _emit(
                out,
                as_json=as_json,
                text_lines=[
                    f"DRAIN drained={res['drained_count']} quarantined={res['quarantined_count']} "
                    f"deferred={res['deferred_count']} remaining={res['remaining']}"
                ],
            )
            return EXIT_OK

        transport = _resolve_transport(args)

        # transport isolation (2026-12-31): uds/http transports execute against the SERVER-side DB;
        # an explicit --db is silently ignored there. Never let that be silent.
        if (
            transport in ("uds", "http")
            and (getattr(args, "db_path", None) or os.environ.get("FLEET_INBOX_DB", "").strip())
        ):
            print(
                "warning: --db/FLEET_INBOX_DB is ignored by the "
                f"{transport} transport (the server-side database is used)",
                file=sys.stderr,
            )

        if transport == "maildir":
            if cmd != "send":
                raise ValidationError(
                    f"transport 'maildir' only supports 'send' (got {cmd!r})",
                    code="ERR_UNSUPPORTED_TRANSPORT",
                )
            from_actor = args.from_actor or os.environ.get("FLEET_INBOX_ACTOR") or "cli:local:default"
            token = getattr(args, "auth_token", None) or os.environ.get("FLEET_INBOX_TOKEN", "").strip() or None
            hmac_key = _load_optional_hmac_key(getattr(args, "hmac_key_path", None))
            spool_arg = getattr(args, "spool_dir", None)
            spool_p = Path(spool_arg).expanduser() if spool_arg else default_spool_dir()
            spool = MaildirSpool(spool_p, hmac_key=hmac_key)
            summary, body = _send_text(args)
            ingress = {
                "from": from_actor,
                "to": args.to_mailbox,
                "kind": args.kind,
                "priority": args.priority,
                "summary": summary,
                "body": body,
                "thread_id": args.thread_id,
                "reply_to": args.reply_to,
                "idempotency_key": args.idempotency_key,
                "ttl_s": args.ttl_s,
                "max_attempts": args.max_attempts,
                "hop_count": args.hop_count,
                "origin_chain": args.origin,
                "worker_codename": args.worker_codename or (args.sender_actor[:64] if args.sender_actor else None),
                "verdict": args.verdict,
                "confidence": args.confidence,
                "evidence_sha": args.evidence_sha,
                "choices": args.choices,
                "artifact_refs": args.artifact_refs,
            }
            out = spool.spool_send(ingress, auth_token=token, sign=hmac_key is not None)
            _emit(
                out,
                as_json=as_json,
                text_lines=[f"SPOOLED {out['spool_id']} signed={out['signed']} path={out['path']}"],
            )
            return EXIT_OK

        if transport in ("uds", "http"):
            if cmd == "consume":
                return _run_consume_remote(transport, args, as_json=as_json)
            return _run_remote_command(transport, args, as_json=as_json)

        # Direct SQLite WAL transport (local default)
        scrubber = KnownSecretsScrubber()
        with InboxQueue(db_path=db_path, scrubber=scrubber) as q:
            if cmd == "send":
                from_actor = args.from_actor or os.environ.get("FLEET_INBOX_ACTOR") or "cli:local:default"
                summary, body = _send_text(args)

                res = q.enqueue(
                    from_actor=from_actor,
                    to_mailbox=args.to_mailbox,
                    summary=summary,
                    kind=args.kind,
                    priority=args.priority,
                    body=body,
                    thread_id=args.thread_id,
                    reply_to=args.reply_to,
                    idempotency_key=args.idempotency_key,
                    ttl_s=args.ttl_s,
                    max_attempts=args.max_attempts,
                    hop_count=args.hop_count,
                    origin_chain=args.origin,
                    verified_tier=args.verified_tier,
                    worker_codename=args.worker_codename,
                    actor_label=args.sender_actor,
                    verdict=args.verdict,
                    confidence=args.confidence,
                    evidence_sha=args.evidence_sha,
                    choices=args.choices,
                    artifact_refs=args.artifact_refs,
                    enforce_acl=args.enforce_acl,
                )
                env = res["envelope"]
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "send",
                    "id": env["id"],
                    "state": env["state"],
                    "deduped": res["deduped"],
                    "coalesced": res["coalesced"],
                    "quarantined": res["quarantined"],
                    "queue_position": res["queue_position"],
                    "voice_receipt": res["voice_receipt"],
                    "redaction_hits": res["redaction_hits"],
                    "redaction_kinds": res["redaction_kinds"],
                    "envelope": env,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[
                        f"{env['id']} state={env['state']} P{env['priority']} pos={res['queue_position']} "
                        f"deduped={res['deduped']} redactions={res['redaction_hits']}"
                    ],
                )
                return EXIT_OK

            if cmd == "poll":
                items = q.poll(
                    args.to_mailbox,
                    priority_max=args.priority_max,
                    kinds=_split_csv(args.kinds),
                    states=_split_csv(args.states) or ("queued",),
                    limit=args.limit,
                    include_future=args.include_future,
                )
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "poll",
                    "to": args.to_mailbox,
                    "count": len(items),
                    "messages": items,
                }
                lines = [
                    f"{m['id']} P{m['priority']} {m['state']} {m['kind']} {_format_sender(m)} | {m['payload']['summary']}"
                    for m in items
                ] or ["(empty)"]
                _emit(out, as_json=as_json, text_lines=lines)
                return EXIT_OK

            if cmd == "consume":
                items = q.consume(
                    args.to_mailbox,
                    kinds=_consume_kinds_param(args.kinds),
                    limit=args.limit,
                    actor_id=args.actor_id or "meta:consume",
                    priority_max=args.priority_max,
                    result_summary=args.result_summary,
                )
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "consume",
                    "to": args.to_mailbox,
                    "consumed_count": len(items),
                    "ids": [m["id"] for m in items],
                    "messages": items,
                }
                _emit(out, as_json=as_json, text_lines=_consume_text_lines(out))
                return EXIT_OK

            if cmd == "claim":
                msg = q.claim(
                    args.to_mailbox,
                    args.actor_id,
                    lease_ttl_s=args.lease_ttl_s,
                    priority_max=args.priority_max,
                    kinds=_split_csv(args.kinds),
                )
                if msg is None:
                    out = {
                        "v": SCHEMA_VER,
                        "ok": False,
                        "op": "claim",
                        "code": "ERR_EMPTY",
                        "error": f"no eligible messages for {args.to_mailbox}",
                        "retryable": True,
                        "message": None,
                    }
                    _emit(out, as_json=as_json, text_lines=["(empty)"])
                    return EXIT_EMPTY_OR_CONFLICT

                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "claim",
                    "id": msg["id"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "attempt": msg["attempt"],
                    "message": msg,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[
                        f"CLAIMED {msg['id']} fence={msg['lease_fence']} attempt={msg['attempt']}/{msg['max_attempts']}",
                        msg["fenced_xml"],
                    ],
                )
                return EXIT_OK

            if cmd == "heartbeat":
                msg = q.heartbeat(
                    args.msg_id,
                    fence=args.fence,
                    actor_id=args.actor_id,
                    lease_ttl_s=args.lease_ttl_s,
                )
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "heartbeat",
                    "id": msg["id"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "message": msg,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[f"HEARTBEAT {msg['id']} fence={msg['lease_fence']} until={msg['lease_until']}"],
                )
                return EXIT_OK

            if cmd == "ack":
                msg = q.ack(
                    args.msg_id,
                    fence=args.fence,
                    actor_id=args.actor_id,
                    lease_ttl_s=args.lease_ttl_s,
                    note=args.note,
                )
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "ack",
                    "id": msg["id"],
                    "state": msg["state"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "message": msg,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[f"ACKED {msg['id']} fence={msg['lease_fence']} until={msg['lease_until']}"],
                )
                return EXIT_OK

            if cmd == "done":
                msg = q.done(
                    args.msg_id,
                    fence=args.fence,
                    actor_id=args.actor_id,
                    result_summary=args.result_summary,
                    verdict=args.verdict,
                    evidence_sha=args.evidence_sha,
                )
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "done",
                    "id": msg["id"],
                    "state": msg["state"],
                    "result_summary": msg["result_summary"],
                    "message": msg,
                }
                _emit(out, as_json=as_json, text_lines=[f"DONE {msg['id']}"])
                return EXIT_OK

            if cmd == "nack":
                res = q.nack(
                    args.msg_id,
                    fence=args.fence,
                    actor_id=args.actor_id,
                    reason=args.reason,
                    dead_letter=args.dead_letter,
                )
                env = res["envelope"]
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "nack",
                    "id": env["id"],
                    "state": env["state"],
                    "dead_lettered": res["dead_lettered"],
                    "reason_code": res["reason_code"],
                    "backoff_ms": res["backoff_ms"],
                    "message": env,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[
                        f"NACK {env['id']} state={env['state']} dlq={res['dead_lettered']} backoff_ms={res['backoff_ms']}"
                    ],
                )
                return EXIT_OK

            if cmd == "reap":
                reclaimed = q.reclaim_expired(to_mailbox=args.to_mailbox)
                expired = q.expire_ttl(archive_after_s=args.archive_after_s)
                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "reap",
                    "reclaimed": reclaimed,
                    "ttl": expired,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[
                        f"REAP requeued={len(reclaimed['requeued'])} dlq={len(reclaimed['dead_lettered'])} "
                        f"expired={expired['expired_count']} archived={expired['archived_count']}"
                    ],
                )
                return EXIT_OK

            if cmd == "status":
                st = q.status(to_mailbox=args.to_mailbox, include_dlq=args.dlq)
                if args.markdown_capsule:
                    md = q.format_markdown_capsule(to_mailbox=args.to_mailbox)
                    if as_json:
                        _emit(
                            {"v": SCHEMA_VER, "ok": True, "op": "status", "status": st, "markdown": md},
                            as_json=True,
                        )
                    else:
                        sys.stdout.write(md + "\n")
                    return EXIT_OK

                out = {"v": SCHEMA_VER, "ok": True, "op": "status", **st}
                s_parts = " ".join(f"{k}={v}" for k, v in st["by_state"].items() if v > 0) or "empty"
                p_parts = " ".join(f"{k}={v}" for k, v in st["by_priority"].items() if v > 0) or "none"
                lines = [
                    f"DB: {st['db_path']}",
                    f"Total: {st['total']} ({s_parts})",
                    f"Active priorities: {p_parts}",
                    f"Oldest waiting age: {st['oldest_waiting_age_s']}s | DLQ: {st['dlq_count']} | Redactions: {st['redactions_total']}",
                ]
                for rec, counts in st["by_recipient"].items():
                    lines.append(
                        f"  {rec}: queued={counts['queued']} leased={counts['leased']} "
                        f"acked={counts['acked']} done={counts['done']} dlq={counts['dead_letter']}"
                    )
                _emit(out, as_json=as_json, text_lines=lines)
                return EXIT_OK

            if cmd == "wait":
                msg = q.wait(
                    args.to_mailbox,
                    timeout_s=args.timeout_s,
                    claim=args.claim,
                    actor_id=args.actor_id,
                    lease_ttl_s=args.lease_ttl_s,
                    priority_max=args.priority_max,
                    kinds=_split_csv(args.kinds),
                )
                if msg is None:
                    out = {
                        "v": SCHEMA_VER,
                        "ok": False,
                        "op": "wait",
                        "code": "ERR_TIMEOUT",
                        "error": f"timed out waiting for message on {args.to_mailbox}",
                        "retryable": True,
                        "message": None,
                    }
                    _emit(out, as_json=as_json, text_lines=["(timeout)"])
                    return EXIT_EMPTY_OR_CONFLICT

                out = {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "wait",
                    "claimed": bool(args.claim),
                    "id": msg["id"],
                    "message": msg,
                }
                _emit(
                    out,
                    as_json=as_json,
                    text_lines=[f"WAIT_READY {msg['id']} P{msg['priority']} state={msg['state']}"],
                )
                return EXIT_OK

            raise ValidationError(f"unknown command: {cmd!r}")

    except InboxError as err:
        return _emit_error(err, as_json=as_json)
    except OSError as exc:
        err = InboxError(str(exc), code="ERR_IO", exit_code=EXIT_ERROR, retryable=True)
        return _emit_error(err, as_json=as_json)
    except Exception as exc:  # pragma: no cover - safety net
        err = InboxError(f"unexpected error: {exc}", code="ERR_INTERNAL", exit_code=EXIT_ERROR)
        return _emit_error(err, as_json=as_json)


if __name__ == "__main__":
    raise SystemExit(main())
