"""Client transport layer for `fleet-inbox` (`uds`, `http`, `maildir`, `sqlite`, `auto`).

Pure Python 3 stdlib implementation with zero-polling UDS `wait` and SSE `/v1/stream`
fallback for remote HTTP callers.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping

from .schema import SCHEMA_VER, InboxError, ValidationError
from .server import default_socket_path


class TransportError(InboxError):
    def __init__(self, message: str, *, code: str = "ERR_TRANSPORT", hint: str = "") -> None:
        super().__init__(message, code=code, exit_code=1, retryable=True, hint=hint)


def _exit_code_for_error_code(code: str) -> int:
    if code in ("ERR_EMPTY", "ERR_TIMEOUT", "ERR_WAIT_TIMEOUT", "ERR_STALE_FENCE", "ERR_LEASE_EXPIRED", "ERR_INVALID_STATE"):
        return 3
    if code in ("ERR_VALIDATION", "ERR_USAGE", "ERR_PAYLOAD_TOO_LARGE", "ERR_AUTH_REQUIRED", "ERR_INVALID_TOKEN", "ERR_TOKEN_EXPIRED", "ERR_ACL_FORBIDDEN"):
        return 2
    return 1


def uds_call(
    op: str,
    params: Mapping[str, Any],
    *,
    sock_path: str | os.PathLike[str] | None = None,
    auth_token: str | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Send a single newline-delimited JSON RPC request over the Unix Domain Socket."""
    path = default_socket_path() if sock_path is None else Path(sock_path).expanduser()
    if not path.exists():
        raise TransportError(f"UDS socket not found at {path}", code="ERR_UDS_UNAVAILABLE")

    req: dict[str, Any] = {"op": op, "params": dict(params)}
    if auth_token:
        req["auth_token"] = auth_token
    wire = (json.dumps(req, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(max(1.0, float(timeout_s)))
    try:
        sock.connect(str(path))
        sock.sendall(wire)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
    except OSError as exc:
        raise TransportError(f"UDS request failed ({path}): {exc}", code="ERR_UDS_UNAVAILABLE") from exc
    finally:
        try:
            sock.close()
        except OSError:
            pass

    raw = b"".join(chunks).strip()
    if not raw:
        raise TransportError("empty response from UDS server", code="ERR_UDS_EMPTY")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise TransportError(f"invalid JSON from UDS server: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TransportError("unexpected non-object response from UDS server")
    return parsed


def http_call(
    op: str,
    params: Mapping[str, Any],
    *,
    base_url: str,
    auth_token: str | None = None,
    operator_key: str | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    """Call `/v1/inbox/<op>` over HTTP with `x-inbox-token` (or `x-fleet-inbox-operator-key`)."""
    base = base_url.rstrip("/")
    headers: dict[str, str] = {"Accept": "application/json"}
    if auth_token:
        headers["x-inbox-token"] = auth_token
    elif operator_key:
        headers["x-fleet-inbox-operator-key"] = operator_key

    if op in ("poll", "status", "health"):
        qs_items: list[tuple[str, str]] = []
        for k, v in params.items():
            if v is None or v is False:
                continue
            if k == "kinds" and isinstance(v, (list, tuple)):
                qs_items.append(("kind", ",".join(str(x) for x in v)))
            elif k == "states" and isinstance(v, (list, tuple)):
                qs_items.append(("state", ",".join(str(x) for x in v)))
            elif isinstance(v, bool):
                qs_items.append((k, "1" if v else "0"))
            else:
                qs_items.append((k, str(v)))
        query = urllib.parse.urlencode(qs_items)
        url = f"{base}/v1/inbox/{op}" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, headers=headers, method="GET")
    else:
        url = f"{base}/v1/inbox/{op}"
        body = json.dumps(dict(params), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_s))) as resp:
            status = int(resp.status)
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
    except OSError as exc:
        raise TransportError(f"HTTP request failed ({url}): {exc}", code="ERR_HTTP_UNAVAILABLE") from exc

    try:
        parsed = json.loads(raw)
    except Exception as exc:
        raise TransportError(f"invalid JSON from HTTP server (status={status}): {exc}") from exc
    if not isinstance(parsed, dict):
        raise TransportError("unexpected non-object response from HTTP server")
    return status, parsed


def http_wait_sse(
    to_mailbox: str,
    *,
    base_url: str,
    timeout_s: float = 30.0,
    claim: bool = False,
    actor_id: str | None = None,
    lease_ttl_s: int = 120,
    priority_max: int | None = None,
    kinds: list[str] | None = None,
    auth_token: str | None = None,
    operator_key: str | None = None,
) -> dict[str, Any]:
    """Event-driven `wait` over HTTP `/v1/stream` SSE (zero polling)."""
    if claim and not actor_id:
        raise ValidationError("actor_id is required when claim=True")

    def _try_now() -> dict[str, Any] | None:
        if claim:
            status, resp = http_call(
                "claim",
                {
                    "to": to_mailbox,
                    "actor": actor_id,
                    "lease_ttl_s": lease_ttl_s,
                    "priority_max": priority_max,
                    "kinds": kinds,
                },
                base_url=base_url,
                auth_token=auth_token,
                operator_key=operator_key,
            )
            if status >= 400:
                return resp
            if resp.get("ok") and resp.get("message"):
                return {
                    "v": SCHEMA_VER,
                    "ok": True,
                    "op": "wait",
                    "claimed": True,
                    "id": resp["id"],
                    "message": resp["message"],
                }
            return None
        status, resp = http_call(
            "poll",
            {"to": to_mailbox, "priority_max": priority_max, "kinds": kinds, "limit": 1},
            base_url=base_url,
            auth_token=auth_token,
            operator_key=operator_key,
        )
        if status >= 400:
            return resp
        msgs = resp.get("messages") or []
        if msgs:
            return {
                "v": SCHEMA_VER,
                "ok": True,
                "op": "wait",
                "claimed": False,
                "id": msgs[0]["id"],
                "message": msgs[0],
            }
        return None

    immediate = _try_now()
    if immediate is not None:
        return immediate

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    parsed_url = urllib.parse.urlsplit(base_url)
    host = parsed_url.hostname or "127.0.0.1"
    port = parsed_url.port or (443 if parsed_url.scheme == "https" else 80)

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "v": SCHEMA_VER,
                "ok": False,
                "op": "wait",
                "code": "ERR_TIMEOUT",
                "error": f"timed out waiting for message on {to_mailbox}",
                "retryable": True,
                "message": None,
            }

        qs = urllib.parse.urlencode(
            {"session": f"inbox:{to_mailbox}", "timeout": f"{remaining:.2f}", "once": "1"}
        )
        path = f"/v1/stream?{qs}"
        headers = {"Accept": "text/event-stream"}
        if auth_token:
            headers["x-inbox-token"] = auth_token
        elif operator_key:
            headers["x-fleet-inbox-operator-key"] = operator_key

        conn_cls = http.client.HTTPSConnection if parsed_url.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=max(1.0, remaining + 1.0))
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    return json.loads(raw)
                except Exception:
                    raise TransportError(f"SSE stream rejected with HTTP {resp.status}")
            # Read SSE lines until an event arrives or stream closes
            while True:
                line = resp.readline()
                if not line:
                    break
                if line.startswith(b"data:"):
                    break
        except OSError as exc:
            raise TransportError(f"HTTP SSE stream failed: {exc}", code="ERR_HTTP_UNAVAILABLE") from exc
        finally:
            conn.close()

        found = _try_now()
        if found is not None:
            return found


def probe_uds_available(sock_path: str | os.PathLike[str] | None = None) -> bool:
    path = default_socket_path() if sock_path is None else Path(sock_path).expanduser()
    if not path.exists():
        return False
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(0.25)
    try:
        s.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def response_exit_code(resp: Mapping[str, Any]) -> int:
    if resp.get("ok") is True:
        return 0
    return _exit_code_for_error_code(str(resp.get("code", "ERR_INTERNAL")))


__all__ = [
    "TransportError",
    "http_call",
    "http_wait_sse",
    "probe_uds_available",
    "response_exit_code",
    "uds_call",
]
