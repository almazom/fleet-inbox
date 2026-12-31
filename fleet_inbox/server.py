"""Lightweight Thread-Safe UDS + Loopback HTTP/SSE Inbox Server (server and MCP API).

Design invariants:
- Pure Python 3 stdlib (`socket`, `selectors`, `http.server`, `threading`).
- Mountable `InboxRouter` class so `embedding server` can import and mount `/v1/inbox/*`
  and `/v1/stream` directly in embedded deployments.
- Dedicated `selectors.DefaultSelector` daemon thread owns Unix Domain Socket
  (`~/.fleet-inbox/run/fleet-inbox.sock`, `0600`), with stale-socket probe + wakeup pipe
  for zero-polling `wait` waiters.
- Optional loopback HTTP server (`127.0.0.1`) exposing `/v1/inbox/{send,poll,claim,heartbeat,ack,done,nack,reap,status}`
  and `Condition`-woken SSE `/v1/stream` protected by `x-inbox-token` (or `x-fleet-inbox-operator-key`)
  and `threading.BoundedSemaphore(16)` (`429 ERR_TOO_MANY_SSE_WAITERS`).
"""

from __future__ import annotations

import errno
import hmac
import json
import os
import selectors
import socket
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from . import observability
from .config import socket_path as configured_socket_path
from .maildir import MaildirSpool
from .queue import DEFAULT_ACK_TTL_S, DEFAULT_LEASE_TTL_S, InboxQueue
from .schema import (
    SCHEMA_VER,
    AclForbiddenError,
    AuthError,
    BackpressureError,
    ConflictError,
    InboxError,
    NotFoundError,
    PayloadTooLargeError,
    RateLimitError,
    ValidationError,
    now_ms as _now_ms,
)
from .security import (
    VerifiedIdentity,
    enforce_send_acl,
    resolve_uds_identity,
    verify_token,
)

DEFAULT_SOCK_RELATIVE = "~/.fleet-inbox/run/fleet-inbox.sock"
DEFAULT_MAX_SSE_WAITERS = 16
MAX_REQUEST_BYTES = 128 * 1024
_EVENT_RING_SIZE = 512


def default_socket_path() -> Path:
    """Resolve socket path from FLEET_INBOX_SOCK or the portable base directory."""
    return configured_socket_path()


def _http_status_for_error(err: InboxError) -> int:
    if isinstance(err, AuthError):
        return 401
    if isinstance(err, AclForbiddenError):
        return 403
    if isinstance(err, NotFoundError):
        return 404
    if isinstance(err, ConflictError):
        return 409
    if isinstance(err, PayloadTooLargeError):
        return 413
    if isinstance(err, (BackpressureError, RateLimitError)):
        return 429
    if isinstance(err, ValidationError):
        return 400
    if err.code == "ERR_TOO_MANY_SSE_WAITERS":
        return 429
    return 500


class InboxEventBus:
    """Thread-safe `threading.Condition` pub/sub bus with BoundedSemaphore SSE cap."""

    def __init__(self, *, max_sse_waiters: int = DEFAULT_MAX_SSE_WAITERS) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._seq = 0
        self._events: deque[dict[str, Any]] = deque(maxlen=_EVENT_RING_SIZE)
        self._callbacks: list[Callable[[dict[str, Any]], None]] = []
        self._sse_sem = threading.BoundedSemaphore(max(1, int(max_sse_waiters)))
        self.max_sse_waiters = max(1, int(max_sse_waiters))
        self._closed = False

    def add_callback(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            self._callbacks.append(cb)

    def remove_callback(self, cb: Callable[[dict[str, Any]], None]) -> None:
        with self._lock:
            try:
                self._callbacks.remove(cb)
            except ValueError:
                pass

    def publish(self, event_type: str, *, mailbox: str | None = None, data: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._cond:
            self._seq += 1
            ev = {
                "seq": self._seq,
                "type": event_type,
                "mailbox": mailbox,
                "ts_ms": _now_ms(),
                "data": data or {},
            }
            self._events.append(ev)
            callbacks = list(self._callbacks)
            self._cond.notify_all()
        for cb in callbacks:
            try:
                cb(ev)
            except Exception:
                pass
        return ev

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def current_seq(self) -> int:
        with self._lock:
            return self._seq

    def acquire_sse_slot(self) -> bool:
        return self._sse_sem.acquire(blocking=False)

    def release_sse_slot(self) -> None:
        try:
            self._sse_sem.release()
        except ValueError:
            pass

    def iter_events(
        self,
        *,
        last_seq: int = 0,
        mailbox: str | None = None,
        timeout_s: float = 30.0,
        keepalive_s: float = 15.0,
        once: bool = False,
    ) -> Iterator[dict[str, Any] | None]:
        """Yield matching events woken via Condition (yields None on keepalive tick)."""
        cursor = int(last_seq)
        deadline = time.monotonic() + float(timeout_s) if timeout_s > 0 else None

        while True:
            batch: list[dict[str, Any]] = []
            with self._cond:
                for ev in self._events:
                    if ev["seq"] > cursor:
                        cursor = ev["seq"]
                        if mailbox is None or ev["mailbox"] in (None, mailbox):
                            batch.append(ev)
                if not batch:
                    if self._closed:
                        return
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return
                        wait_for = min(keepalive_s, remaining)
                    else:
                        wait_for = keepalive_s
                    self._cond.wait(timeout=wait_for)
                    if self._closed:
                        return
                    for ev in self._events:
                        if ev["seq"] > cursor:
                            cursor = ev["seq"]
                            if mailbox is None or ev["mailbox"] in (None, mailbox):
                                batch.append(ev)

            if batch:
                for ev in batch:
                    yield ev
                    if once:
                        return
            else:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                yield None


class InboxRouter:
    """Mountable HTTP + UDS inbox router reusable by standalone server or `embedding server`."""

    def __init__(
        self,
        queue: InboxQueue,
        *,
        hmac_key: bytes | str | None = None,
        operator_key: str | None = None,
        maildir: MaildirSpool | None = None,
        event_bus: InboxEventBus | None = None,
        max_sse_waiters: int = DEFAULT_MAX_SSE_WAITERS,
    ) -> None:
        self.queue = queue
        self.hmac_key = hmac_key
        self.operator_key = operator_key.strip() if isinstance(operator_key, str) and operator_key.strip() else None
        self.maildir = maildir
        self.event_bus = event_bus if event_bus is not None else InboxEventBus(max_sse_waiters=max_sse_waiters)

    def authenticate_http(
        self,
        headers: Mapping[str, str],
        *,
        expected_from: str | None = None,
        now_s: int | None = None,
    ) -> VerifiedIdentity:
        """Verify `x-inbox-token` (or operator `x-fleet-inbox-operator-key`) using constant-time digest checks."""
        norm = {k.lower(): v for k, v in headers.items()}
        inbox_tok = norm.get("x-inbox-token", "").strip()
        if not inbox_tok:
            auth_hdr = norm.get("authorization", "").strip()
            if auth_hdr.lower().startswith("bearer "):
                inbox_tok = auth_hdr[7:].strip()

        if inbox_tok:
            if self.hmac_key is None:
                raise AuthError("server HMAC key not configured")
            return verify_token(self.hmac_key, inbox_tok, now_s=now_s, expected_from=expected_from)

        duty_hdr = norm.get("x-fleet-inbox-operator-key", "").strip()
        if duty_hdr and self.operator_key and hmac.compare_digest(duty_hdr, self.operator_key):
            return VerifiedIdentity(tier="operator", from_prefix="*", source="operator_key")

        raise AuthError("missing or invalid x-inbox-token", code="ERR_AUTH_REQUIRED")

    def dispatch_op(
        self,
        op: str,
        params: Mapping[str, Any],
        *,
        identity: VerifiedIdentity,
        forced_from: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Execute a validated inbox operation under `identity` and publish bus events."""
        try:
            if op == "health":
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "status": "healthy",
                    "seq": self.event_bus.current_seq(),
                }

            if op == "send":
                kind = str(params.get("kind", "task_dispatch"))
                requested_from = params.get("from") or params.get("from_actor")
                if forced_from is not None:
                    effective_from = forced_from
                elif requested_from:
                    effective_from = str(requested_from)
                elif identity.from_prefix != "*":
                    effective_from = identity.from_prefix
                else:
                    effective_from = f"token:{identity.tier}:default"

                enforce_send_acl(identity, kind, from_actor=effective_from)

                payload_obj = params.get("payload") if isinstance(params.get("payload"), dict) else {}
                summary = params.get("summary", payload_obj.get("summary", ""))
                body = params.get("body", payload_obj.get("body", ""))
                to_mbx = params.get("to") or params.get("to_mailbox")
                if not to_mbx:
                    raise ValidationError("to is required")

                res = self.queue.enqueue(
                    from_actor=effective_from,
                    to_mailbox=str(to_mbx),
                    summary=summary,
                    kind=kind,
                    priority=params.get("priority", 2),
                    body=body,
                    thread_id=params.get("thread_id"),
                    reply_to=params.get("reply_to"),
                    idempotency_key=params.get("idempotency_key"),
                    ttl_s=params.get("ttl_s"),
                    max_attempts=params.get("max_attempts", 5),
                    hop_count=params.get("hop_count", 0),
                    origin_chain=params.get("origin_chain"),
                    verified_tier=identity.tier,
                    worker_codename=params.get("worker_codename"),
                    actor_label=params.get("actor_label"),
                    verdict=params.get("verdict", payload_obj.get("verdict")),
                    confidence=params.get("confidence", payload_obj.get("confidence")),
                    evidence_sha=params.get("evidence_sha", payload_obj.get("evidence_sha")),
                    choices=params.get("choices", payload_obj.get("choices")),
                    artifact_refs=params.get("artifact_refs", payload_obj.get("artifact_refs")),
                    simple_ru=params.get("simple_ru", payload_obj.get("simple_ru")),
                    rpc_correlation=params.get("rpc_correlation", payload_obj.get("rpc_correlation")),
                    enforce_acl=True,
                )
                env = res["envelope"]
                self.event_bus.publish(
                    "inbox.enqueued",
                    mailbox=env["resolved_to"],
                    data={
                        "id": env["id"],
                        "from": env["from"],
                        "to": env["resolved_to"],
                        "priority": env["priority"],
                        "kind": env["kind"],
                        "state": env["state"],
                        "summary": env["payload"]["summary"],
                    },
                )
                return 200, {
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

            if op == "poll":
                to_mbx = params.get("to") or params.get("to_mailbox")
                if not to_mbx:
                    raise ValidationError("to is required")
                items = self.queue.poll(
                    str(to_mbx),
                    priority_max=params.get("priority_max"),
                    kinds=params.get("kinds"),
                    states=params.get("states") or ("queued",),
                    limit=int(params.get("limit", 20)),
                    include_future=bool(params.get("include_future", False)),
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "poll",
                    "to": str(to_mbx),
                    "count": len(items),
                    "messages": items,
                }

            if op == "claim":
                to_mbx = params.get("to") or params.get("to_mailbox")
                actor_id = params.get("actor") or params.get("actor_id")
                if not to_mbx or not actor_id:
                    raise ValidationError("to and actor are required")
                msg = self.queue.claim(
                    str(to_mbx),
                    str(actor_id),
                    lease_ttl_s=int(params.get("lease_ttl_s", DEFAULT_LEASE_TTL_S)),
                    priority_max=params.get("priority_max"),
                    kinds=params.get("kinds"),
                )
                if msg is None:
                    return 200, {
                        "v": SCHEMA_VER,
                        "ok": False,
                        "op": "claim",
                        "code": "ERR_EMPTY",
                        "error": f"no eligible messages for {to_mbx}",
                        "retryable": True,
                        "message": None,
                    }
                self.event_bus.publish(
                    "inbox.claimed",
                    mailbox=msg["resolved_to"],
                    data={"id": msg["id"], "actor": msg["lease_owner"], "fence": msg["lease_fence"]},
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "claim",
                    "id": msg["id"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "attempt": msg["attempt"],
                    "message": msg,
                }

            if op == "heartbeat":
                msg_id = params.get("id") or params.get("msg_id")
                if not msg_id:
                    raise ValidationError("id is required")
                msg = self.queue.heartbeat(
                    str(msg_id),
                    fence=params.get("fence"),
                    actor_id=params.get("actor") or params.get("actor_id"),
                    lease_ttl_s=int(params.get("lease_ttl_s", DEFAULT_LEASE_TTL_S)),
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "heartbeat",
                    "id": msg["id"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "message": msg,
                }

            if op == "ack":
                msg_id = params.get("id") or params.get("msg_id")
                if not msg_id:
                    raise ValidationError("id is required")
                msg = self.queue.ack(
                    str(msg_id),
                    fence=params.get("fence"),
                    actor_id=params.get("actor") or params.get("actor_id"),
                    lease_ttl_s=int(params.get("lease_ttl_s", DEFAULT_ACK_TTL_S)),
                    note=str(params.get("note", "")),
                )
                self.event_bus.publish(
                    "inbox.acked",
                    mailbox=msg["resolved_to"],
                    data={"id": msg["id"], "fence": msg["lease_fence"]},
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "ack",
                    "id": msg["id"],
                    "state": msg["state"],
                    "lease_fence": msg["lease_fence"],
                    "lease_until": msg["lease_until"],
                    "message": msg,
                }

            if op == "done":
                msg_id = params.get("id") or params.get("msg_id")
                if not msg_id:
                    raise ValidationError("id is required")
                msg = self.queue.done(
                    str(msg_id),
                    fence=params.get("fence"),
                    actor_id=params.get("actor") or params.get("actor_id"),
                    result_summary=str(params.get("result_summary", params.get("summary", ""))),
                    verdict=params.get("verdict"),
                    evidence_sha=params.get("evidence_sha"),
                )
                self.event_bus.publish(
                    "inbox.done",
                    mailbox=msg["resolved_to"],
                    data={"id": msg["id"], "verdict": msg["result_verdict"]},
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "done",
                    "id": msg["id"],
                    "state": msg["state"],
                    "result_summary": msg["result_summary"],
                    "message": msg,
                }

            if op == "nack":
                msg_id = params.get("id") or params.get("msg_id")
                if not msg_id:
                    raise ValidationError("id is required")
                res = self.queue.nack(
                    str(msg_id),
                    fence=params.get("fence"),
                    actor_id=params.get("actor") or params.get("actor_id"),
                    reason=str(params.get("reason", "nacked")),
                    dead_letter=bool(params.get("dead_letter", False)),
                )
                env = res["envelope"]
                self.event_bus.publish(
                    "inbox.nacked",
                    mailbox=env["resolved_to"],
                    data={"id": env["id"], "state": env["state"], "dead_lettered": res["dead_lettered"]},
                )
                return 200, {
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

            if op == "consume":
                to_mbx = params.get("to") or params.get("to_mailbox")
                if not to_mbx:
                    raise ValidationError("to is required")
                kinds = params.get("kinds", ["progress", "result_verdict"])
                items = self.queue.consume(
                    str(to_mbx),
                    kinds=kinds,
                    limit=params.get("limit", 50),
                    actor_id=str(params.get("actor") or "meta:consume"),
                    priority_max=params.get("priority_max"),
                    result_summary=str(params.get("result_summary") or ""),
                )
                self.event_bus.publish(
                    "inbox.consumed",
                    mailbox=str(to_mbx),
                    data={"count": len(items), "ids": [m["id"] for m in items]},
                )
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "consume",
                    "to": str(to_mbx),
                    "consumed_count": len(items),
                    "ids": [m["id"] for m in items],
                    "messages": items,
                }

            if op == "reap":
                reclaimed = self.queue.reclaim_expired(to_mailbox=params.get("to") or params.get("to_mailbox"))
                expired = self.queue.expire_ttl(archive_after_s=params.get("archive_after_s"))
                if reclaimed["requeued"]:
                    self.event_bus.publish("inbox.reaped", mailbox=None, data={"requeued": reclaimed["requeued"]})
                return 200, {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "reap",
                    "reclaimed": reclaimed,
                    "ttl": expired,
                }

            if op == "status":
                to_mbx = params.get("to") or params.get("to_mailbox")
                include_dlq = bool(params.get("dlq", params.get("include_dlq", False)))
                st = self.queue.status(to_mailbox=to_mbx, include_dlq=include_dlq)
                if params.get("markdown_capsule"):
                    md = self.queue.format_markdown_capsule(to_mailbox=to_mbx)
                    return 200, {"v": SCHEMA_VER, "ok": True, "op": "status", "status": st, "markdown": md}
                return 200, {"v": SCHEMA_VER, "ok": True, "op": "status", **st}

            raise ValidationError(f"unknown inbox operation: {op!r}")

        except InboxError as err:
            if err.code == "ERR_ACL_FORBIDDEN":
                observability.emit_lifecycle(
                    "acl_denied",
                    kind=str(params.get("kind") or "unknown"),
                    level="warn",
                    from_actor=forced_from,
                    to_mailbox=str(params.get("to") or params.get("to_mailbox") or ""),
                    details=f"{err.message[:120]} (tier={identity.tier})",
                )
            return _http_status_for_error(err), err.to_dict()
        except Exception as exc:  # pragma: no cover
            err = InboxError(f"unexpected server error: {exc}", code="ERR_INTERNAL")
            return 500, err.to_dict()

    def handle_http_json(
        self,
        method: str,
        raw_path: str,
        headers: Mapping[str, str],
        body_bytes: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        """Framework-agnostic mountable HTTP handler for `/v1/inbox/*` routes."""
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path.rstrip("/") or "/"
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        def _json_resp(status: int, obj: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
            raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            return status, {"Content-Type": "application/json; charset=utf-8"}, raw

        if method == "GET" and path in ("/health", "/v1/inbox/health"):
            status, body = self.dispatch_op("health", {}, identity=VerifiedIdentity(tier="delegate"))
            return _json_resp(status, body)

        if not path.startswith("/v1/inbox/"):
            return _json_resp(404, InboxError(f"route not found: {path}", code="ERR_NOT_FOUND").to_dict())

        op = path[len("/v1/inbox/") :]

        # Parse body / query params
        params: dict[str, Any] = {}
        if method == "POST":
            if len(body_bytes) > MAX_REQUEST_BYTES:
                return _json_resp(413, PayloadTooLargeError("HTTP request body exceeds 128 KiB").to_dict())
            if body_bytes:
                try:
                    loaded = json.loads(body_bytes.decode("utf-8"))
                    if not isinstance(loaded, dict):
                        raise ValidationError("JSON request body must be an object")
                    params = loaded
                except ValidationError as err:
                    return _json_resp(400, err.to_dict())
                except Exception as exc:
                    return _json_resp(400, ValidationError(f"invalid JSON body: {exc}").to_dict())
        elif method == "GET":
            for k, vals in qs.items():
                if not vals:
                    continue
                val = vals[-1]
                if k in ("priority_max", "limit"):
                    try:
                        params[k] = int(val)
                    except ValueError:
                        return _json_resp(400, ValidationError(f"{k} must be integer").to_dict())
                elif k in ("include_future", "dlq", "markdown_capsule"):
                    params[k] = val.lower() in ("1", "true", "yes")
                elif k == "kind":
                    params["kinds"] = [p.strip() for p in val.split(",") if p.strip()]
                elif k == "state":
                    params["states"] = [p.strip() for p in val.split(",") if p.strip()]
                else:
                    params[k] = val
        else:
            return _json_resp(405, ValidationError(f"method {method} not allowed").to_dict())

        # Enforce HTTP token auth
        expected_from = params.get("from") or params.get("from_actor") if op == "send" else None
        try:
            identity = self.authenticate_http(headers, expected_from=str(expected_from) if expected_from else None)
        except InboxError as err:
            return _json_resp(_http_status_for_error(err), err.to_dict())

        status, resp_obj = self.dispatch_op(op, params, identity=identity)
        return _json_resp(status, resp_obj)

    def parse_sse_request(
        self, raw_path: str, headers: Mapping[str, str]
    ) -> tuple[VerifiedIdentity, str | None, int, float, bool]:
        """Authenticate and parse query/headers for `/v1/stream` SSE."""
        identity = self.authenticate_http(headers)
        parsed = urllib.parse.urlsplit(raw_path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        mailbox = qs.get("to", [None])[-1]
        if not mailbox:
            session_q = qs.get("session", [None])[-1]
            if session_q and session_q.startswith("inbox:"):
                mailbox = session_q[len("inbox:") :]

        norm_h = {k.lower(): v for k, v in headers.items()}
        last_id_str = qs.get("last_event_id", [norm_h.get("last-event-id", "0")])[-1]
        try:
            last_seq = int(last_id_str)
        except (TypeError, ValueError):
            last_seq = 0

        try:
            timeout_s = float(qs.get("timeout", ["30"])[-1])
        except ValueError:
            timeout_s = 30.0
        once = (qs.get("once", ["0"])[-1]).lower() in ("1", "true", "yes")
        return identity, mailbox, last_seq, timeout_s, once


class _UDSConnState:
    __slots__ = ("sock", "buf", "waiting", "wait_params", "wait_deadline", "identity", "forced_from")

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()
        self.waiting = False
        self.wait_params: dict[str, Any] = {}
        self.wait_deadline: float = 0.0
        self.identity: VerifiedIdentity | None = None
        self.forced_from: str | None = None


class UnixInboxServer:
    """Thread-safe `selectors.DefaultSelector` Unix Domain Socket server (`0600`)."""

    def __init__(self, router: InboxRouter, sock_path: str | os.PathLike[str] | None = None) -> None:
        self.router = router
        self.sock_path = default_socket_path() if sock_path is None else Path(sock_path).expanduser()
        self._sel = selectors.DefaultSelector()
        self._listen_sock: socket.socket | None = None
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._conns: dict[socket.socket, _UDSConnState] = {}

    def _wake(self, _ev: dict[str, Any] | None = None) -> None:
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass

    def _prepare_socket_file(self) -> None:
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.sock_path.parent, 0o700)
        except OSError:
            pass

        if self.sock_path.exists():
            # Probe whether an active server is listening; unlink only if stale (ECONNREFUSED)
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.5)
            try:
                probe.connect(str(self.sock_path))
                probe.close()
                raise OSError(errno.EADDRINUSE, f"UDS socket already active at {self.sock_path}")
            except OSError as exc:
                probe.close()
                if exc.errno in (errno.ECONNREFUSED, errno.ENOENT, errno.ENOTSOCK):
                    self.sock_path.unlink(missing_ok=True)
                else:
                    raise

    def start(self) -> None:
        self._prepare_socket_file()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        os.chmod(self.sock_path, 0o600)
        srv.listen(64)
        srv.setblocking(False)
        self._listen_sock = srv

        self._sel.register(srv, selectors.EVENT_READ, data="accept")
        self._sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
        self.router.event_bus.add_callback(self._wake)

        self._thread = threading.Thread(target=self._serve_loop, name="fleet-inbox-uds", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.router.event_bus.remove_callback(self._wake)
        self._wake()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        for st in list(self._conns.values()):
            self._close_conn(st)
        if self._listen_sock is not None:
            try:
                self._sel.unregister(self._listen_sock)
            except Exception:
                pass
            self._listen_sock.close()
            self._listen_sock = None
        try:
            self._sel.unregister(self._wake_r)
        except Exception:
            pass
        self._wake_r.close()
        self._wake_w.close()
        self._sel.close()
        self.sock_path.unlink(missing_ok=True)

    def _close_conn(self, st: _UDSConnState) -> None:
        self._conns.pop(st.sock, None)
        try:
            self._sel.unregister(st.sock)
        except Exception:
            pass
        try:
            st.sock.close()
        except OSError:
            pass

    def _send_json_and_close(self, st: _UDSConnState, obj: dict[str, Any]) -> None:
        raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            st.sock.setblocking(True)
            st.sock.settimeout(2.0)
            st.sock.sendall(raw)
        except OSError:
            pass
        finally:
            self._close_conn(st)

    def _try_fulfill_waiter(self, st: _UDSConnState) -> bool:
        p = st.wait_params
        to_mbx = str(p.get("to") or p.get("to_mailbox"))
        want_claim = bool(p.get("claim", False))
        if want_claim:
            actor = p.get("actor") or p.get("actor_id")
            msg = self.router.queue.claim(
                to_mbx,
                str(actor),
                lease_ttl_s=int(p.get("lease_ttl_s", DEFAULT_LEASE_TTL_S)),
                priority_max=p.get("priority_max"),
                kinds=p.get("kinds"),
            )
            if msg is not None:
                self.router.event_bus.publish(
                    "inbox.claimed",
                    mailbox=msg["resolved_to"],
                    data={"id": msg["id"], "actor": msg["lease_owner"], "fence": msg["lease_fence"]},
                )
                self._send_json_and_close(
                    st,
                    {
                        "v": SCHEMA_VER,
                        "ok": True,
                        "op": "wait",
                        "claimed": True,
                        "id": msg["id"],
                        "message": msg,
                    },
                )
                return True
        else:
            items = self.router.queue.poll(
                to_mbx,
                priority_max=p.get("priority_max"),
                kinds=p.get("kinds"),
                limit=1,
            )
            if items:
                msg = items[0]
                self._send_json_and_close(
                    st,
                    {
                        "v": SCHEMA_VER,
                        "ok": True,
                        "op": "wait",
                        "claimed": False,
                        "id": msg["id"],
                        "message": msg,
                    },
                )
                return True
        return False

    def _handle_request_line(self, st: _UDSConnState, line: bytes) -> None:
        try:
            req = json.loads(line.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValidationError("UDS request must be a JSON object")
        except Exception as exc:
            self._send_json_and_close(st, ValidationError(f"invalid UDS JSON: {exc}").to_dict())
            return

        op = str(req.get("op", ""))
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        auth_token = req.get("auth_token") or params.get("auth_token")
        req_from = params.get("from") or params.get("from_actor")

        try:
            identity, effective_from = resolve_uds_identity(
                st.sock,
                auth_token=str(auth_token) if auth_token else None,
                hmac_key=self.router.hmac_key,
                requested_from=str(req_from) if req_from else None,
            )
        except InboxError as err:
            self._send_json_and_close(st, err.to_dict())
            return

        forced_from = effective_from if identity.source == "uds_peer_pid" else None

        if op == "wait":
            to_mbx = params.get("to") or params.get("to_mailbox")
            if not to_mbx:
                self._send_json_and_close(st, ValidationError("to is required").to_dict())
                return
            if params.get("claim") and not (params.get("actor") or params.get("actor_id")):
                self._send_json_and_close(st, ValidationError("actor is required when claim=True").to_dict())
                return
            timeout_s = float(params.get("timeout_s", 30.0))
            st.wait_params = dict(params)
            st.identity = identity
            st.forced_from = forced_from
            st.wait_deadline = time.monotonic() + max(0.0, timeout_s)
            try:
                if self._try_fulfill_waiter(st):
                    return
            except InboxError as err:
                self._send_json_and_close(st, err.to_dict())
                return
            if timeout_s <= 0:
                self._send_json_and_close(
                    st,
                    {
                        "v": SCHEMA_VER,
                        "ok": False,
                        "op": "wait",
                        "code": "ERR_TIMEOUT",
                        "error": f"timed out waiting for message on {to_mbx}",
                        "retryable": True,
                        "message": None,
                    },
                )
                return
            st.waiting = True
            return

        _status, resp = self.router.dispatch_op(op, params, identity=identity, forced_from=forced_from)
        self._send_json_and_close(st, resp)

    def _check_waiters(self) -> float:
        now_m = time.monotonic()
        next_timeout = 0.5
        for st in list(self._conns.values()):
            if not st.waiting:
                continue
            try:
                if self._try_fulfill_waiter(st):
                    continue
            except InboxError as err:
                self._send_json_and_close(st, err.to_dict())
                continue
            rem = st.wait_deadline - now_m
            if rem <= 0:
                to_mbx = st.wait_params.get("to") or st.wait_params.get("to_mailbox")
                self._send_json_and_close(
                    st,
                    {
                        "v": SCHEMA_VER,
                        "ok": False,
                        "op": "wait",
                        "code": "ERR_TIMEOUT",
                        "error": f"timed out waiting for message on {to_mbx}",
                        "retryable": True,
                        "message": None,
                    },
                )
            else:
                next_timeout = min(next_timeout, rem)
        return max(0.01, next_timeout)

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            wait_s = self._check_waiters()
            try:
                events = self._sel.select(timeout=wait_s)
            except OSError:
                break

            for key, _mask in events:
                if key.data == "accept":
                    assert self._listen_sock is not None
                    while True:
                        try:
                            client, _ = self._listen_sock.accept()
                        except BlockingIOError:
                            break
                        except OSError:
                            break
                        client.setblocking(False)
                        st = _UDSConnState(client)
                        self._conns[client] = st
                        self._sel.register(client, selectors.EVENT_READ, data=st)

                elif key.data == "wake":
                    try:
                        while self._wake_r.recv(1024):
                            pass
                    except BlockingIOError:
                        pass
                    except OSError:
                        pass

                elif isinstance(key.data, _UDSConnState):
                    st = key.data
                    if st.waiting:
                        # Check for client disconnect while waiting
                        try:
                            chunk = st.sock.recv(16)
                            if not chunk:
                                self._close_conn(st)
                        except BlockingIOError:
                            pass
                        except OSError:
                            self._close_conn(st)
                        continue
                    try:
                        chunk = st.sock.recv(16384)
                    except BlockingIOError:
                        continue
                    except OSError:
                        self._close_conn(st)
                        continue
                    if not chunk:
                        if st.buf.strip():
                            self._handle_request_line(st, bytes(st.buf.strip()))
                        else:
                            self._close_conn(st)
                        continue
                    st.buf.extend(chunk)
                    if len(st.buf) > MAX_REQUEST_BYTES:
                        self._send_json_and_close(
                            st, PayloadTooLargeError("UDS request exceeds 128 KiB").to_dict()
                        )
                        continue
                    nl = st.buf.find(b"\n")
                    if nl >= 0:
                        line = bytes(st.buf[:nl])
                        self._handle_request_line(st, line)


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _make_http_handler(router: InboxRouter) -> type[BaseHTTPRequestHandler]:
    class InboxHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, headers: Mapping[str, str], body: bytes) -> None:
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _handle_sse(self) -> None:
            hdrs = {k: v for k, v in self.headers.items()}
            try:
                _ident, mailbox, last_seq, timeout_s, once = router.parse_sse_request(self.path, hdrs)
            except InboxError as err:
                raw = (json.dumps(err.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                self._send_bytes(_http_status_for_error(err), {"Content-Type": "application/json; charset=utf-8"}, raw)
                return

            if not router.event_bus.acquire_sse_slot():
                err = InboxError(
                    f"too many concurrent SSE waiters (max {router.event_bus.max_sse_waiters})",
                    code="ERR_TOO_MANY_SSE_WAITERS",
                    exit_code=1,
                    retryable=True,
                )
                raw = (json.dumps(err.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                self._send_bytes(429, {"Content-Type": "application/json; charset=utf-8"}, raw)
                return

            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()

                for ev in router.event_bus.iter_events(
                    last_seq=last_seq,
                    mailbox=mailbox,
                    timeout_s=timeout_s,
                    keepalive_s=10.0,
                    once=once,
                ):
                    if ev is None:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    else:
                        payload = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
                        chunk = f"id: {ev['seq']}\nevent: {ev['type']}\ndata: {payload}\n\n".encode("utf-8")
                        self.wfile.write(chunk)
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                router.event_bus.release_sse_slot()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.rstrip("/") == "/v1/stream":
                self._handle_sse()
                return
            hdrs = {k: v for k, v in self.headers.items()}
            status, resp_hdrs, body = router.handle_http_json("GET", self.path, hdrs)
            self._send_bytes(status, resp_hdrs, body)

        def do_POST(self) -> None:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError:
                length = 0
            if length > MAX_REQUEST_BYTES:
                err = PayloadTooLargeError("HTTP request body exceeds 128 KiB")
                raw = (json.dumps(err.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                self._send_bytes(413, {"Content-Type": "application/json; charset=utf-8"}, raw)
                return
            body_bytes = self.rfile.read(length) if length > 0 else b""
            hdrs = {k: v for k, v in self.headers.items()}
            status, resp_hdrs, body = router.handle_http_json("POST", self.path, hdrs, body_bytes)
            self._send_bytes(status, resp_hdrs, body)

    return InboxHTTPHandler


class HttpInboxServer:
    """Optional loopback HTTP `/v1/inbox/*` + `/v1/stream` SSE server."""

    def __init__(self, router: InboxRouter, *, host: str = "127.0.0.1", port: int = 0) -> None:
        self.router = router
        self.host = host
        self.requested_port = int(port)
        self._httpd: _ReusableThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            return self.requested_port
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        handler_cls = _make_http_handler(self.router)
        self._httpd = _ReusableThreadingHTTPServer((self.host, self.requested_port), handler_cls)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="fleet-inbox-http",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self.router.event_bus.close()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


class InboxServer:
    """Combined UDS + optional loopback HTTP + optional Maildir drainer server facade."""

    def __init__(
        self,
        queue: InboxQueue,
        *,
        sock_path: str | os.PathLike[str] | None = None,
        enable_uds: bool = True,
        http_host: str | None = None,
        http_port: int = 0,
        hmac_key: bytes | str | None = None,
        operator_key: str | None = None,
        maildir: MaildirSpool | None = None,
        max_sse_waiters: int = DEFAULT_MAX_SSE_WAITERS,
    ) -> None:
        self.router = InboxRouter(
            queue,
            hmac_key=hmac_key,
            operator_key=operator_key,
            maildir=maildir,
            max_sse_waiters=max_sse_waiters,
        )
        self.uds = UnixInboxServer(self.router, sock_path=sock_path) if enable_uds else None
        self.http = (
            HttpInboxServer(self.router, host=http_host, port=http_port)
            if http_host is not None
            else None
        )

    def start(self) -> InboxServer:
        if self.uds is not None:
            self.uds.start()
        if self.http is not None:
            self.http.start()
        return self

    def stop(self) -> None:
        self.router.event_bus.close()
        if self.http is not None:
            self.http.stop()
        if self.uds is not None:
            self.uds.stop()

    def __enter__(self) -> InboxServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "DEFAULT_MAX_SSE_WAITERS",
    "DEFAULT_SOCK_RELATIVE",
    "HttpInboxServer",
    "InboxEventBus",
    "InboxRouter",
    "InboxServer",
    "UnixInboxServer",
    "default_socket_path",
]
