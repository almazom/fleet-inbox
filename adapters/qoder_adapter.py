#!/usr/bin/env python3
"""Qoder Fail-Open Adapter & Active-Turn Busy Queue Guard (optional adapters / dispatch adapters, notification adapters).

Pure Python 3 stdlib adapter implementing:
1. Qoder fail-open wrapper (`QoderAdapter`) probing `http://localhost:4025/health` with
   strict `<= 1.0s` timeout. When Qoder (`qoder-bridge`) is offline, returns a clean
   HTTP-503-equivalent `ERR_HARNESS_OFFLINE` envelope immediately — never blocking
   the worker pool (never block more than 1s on an offline upstream).
2. `BusyQueueGuard` for OpenCode (`oc:local:a..f:...`), Kimi (`kimi:local:...`), and
   Antigravity (`agy:local:...`) so inbound messages stay cleanly in SQLite `queued`
   while target session `_ACTIVE_TURNS` / `is_running` is True (zero HTTP 409 drops).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters import uri_to_adapter_sid  # noqa: E402
from fleet_inbox.config import default_http_url  # noqa: E402
from fleet_inbox.schema import SCHEMA_VER, format_nonce_xml_fence  # noqa: E402

DEFAULT_QODER_URL = os.environ.get("QODER_BRIDGE_URL", default_http_url(4025))
MAX_HEALTH_TIMEOUT_S = 1.0


def _http_request(
    method: str,
    url: str,
    *,
    body: dict[str, Any] | None = None,
    timeout_s: float = MAX_HEALTH_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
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


def build_offline_envelope(
    *,
    harness: str = "qoder",
    base_url: str = DEFAULT_QODER_URL,
    reason: str = "upstream unavailable",
    latency_ms: int = 0,
) -> dict[str, Any]:
    """Build standard fail-open 503 / `ERR_HARNESS_OFFLINE` envelope."""
    return {
        "v": SCHEMA_VER,
        "ok": False,
        "status": 503,
        "code": "ERR_HARNESS_OFFLINE",
        "harness": harness,
        "base_url": base_url,
        "retryable": True,
        "latency_ms": int(latency_ms),
        "error": f"{harness} bridge offline ({base_url}): {reason}",
        "hint": "Message remains safely queued; retry when bridge is healthy",
    }


class QoderAdapter:
    """Fail-open Qoder (`:4025`) health prober & dispatcher."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_QODER_URL,
        health_timeout_s: float = MAX_HEALTH_TIMEOUT_S,
        dispatch_timeout_s: float = 2.0,
        http_fn: Callable[[str, str, dict[str, Any] | None, float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        # Enforce strict <= 1.0s health probe cap
        self.health_timeout_s = max(0.05, min(float(health_timeout_s), MAX_HEALTH_TIMEOUT_S))
        self.dispatch_timeout_s = max(0.1, min(float(dispatch_timeout_s), 5.0))
        self._http_fn = http_fn

    def _call(self, method: str, path: str, body: dict[str, Any] | None, timeout_s: float) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}{path}"
        if self._http_fn is not None:
            return self._http_fn(method, url, body, timeout_s)
        return _http_request(method, url, body=body, timeout_s=timeout_s)

    def probe_health(self) -> dict[str, Any]:
        """Probe `:4025/health` with `<=1.0s` timeout; fail open with 503 when offline."""
        t0 = time.monotonic()
        try:
            status, payload = self._call("GET", "/health", None, self.health_timeout_s)
        except OSError as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return build_offline_envelope(
                harness="qoder",
                base_url=self.base_url,
                reason=str(exc),
                latency_ms=elapsed_ms,
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if 200 <= status < 300:
            return {
                "v": SCHEMA_VER,
                "ok": True,
                "status": status,
                "code": "OK",
                "harness": "qoder",
                "base_url": self.base_url,
                "latency_ms": elapsed_ms,
                "health": payload,
            }
        return build_offline_envelope(
            harness="qoder",
            base_url=self.base_url,
            reason=f"HTTP {status}",
            latency_ms=elapsed_ms,
        )

    def dispatch(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        """Probe health first (fail-open); dispatch fenced payload only if Qoder is online."""
        health = self.probe_health()
        if not health.get("ok"):
            return health

        target_uri = str(envelope.get("resolved_to") or envelope.get("to") or "")
        job_sid = uri_to_adapter_sid(target_uri)
        body = {
            "session_id": job_sid,
            "envelope_id": envelope.get("id"),
            "priority": envelope.get("priority", 2),
            "text": format_nonce_xml_fence(dict(envelope)),
        }
        t0 = time.monotonic()
        try:
            status, resp = self._call("POST", "/v1/dispatch", body, self.dispatch_timeout_s)
        except OSError as exc:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return build_offline_envelope(
                harness="qoder",
                base_url=self.base_url,
                reason=str(exc),
                latency_ms=elapsed_ms,
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if 200 <= status < 300:
            return {
                "v": SCHEMA_VER,
                "ok": True,
                "status": status,
                "code": "OK",
                "harness": "qoder",
                "session_id": job_sid,
                "latency_ms": elapsed_ms,
                "response": resp,
            }
        return {
            "v": SCHEMA_VER,
            "ok": False,
            "status": status,
            "code": "ERR_HARNESS_OFFLINE" if status == 503 else "ERR_QODER_DISPATCH",
            "harness": "qoder",
            "session_id": job_sid,
            "retryable": status >= 500 or status == 429,
            "latency_ms": elapsed_ms,
            "response": resp,
        }


class BusyQueueGuard:
    """Idle-safe dispatch guard for AGY / OpenCode `a..f` / Kimi (dispatch adapters, notification adapters).

    Ensures inbound deliveries remain safely in SQLite `queued` whenever target session
    is actively running (`is_running=True` / in `_ACTIVE_TURNS`), eliminating HTTP 409 drops
    and preventing mid-turn aborts.
    """

    def __init__(self, is_busy_fn: Callable[[str], bool]) -> None:
        self._is_busy_fn = is_busy_fn

    def check_dispatchable(self, target_uri: str) -> dict[str, Any]:
        adapter_sid = uri_to_adapter_sid(target_uri)
        if self._is_busy_fn(adapter_sid):
            return {
                "v": SCHEMA_VER,
                "ok": False,
                "dispatchable": False,
                "action": "hold_queued",
                "code": "ERR_HARNESS_BUSY",
                "target_uri": target_uri,
                "adapter_sid": adapter_sid,
                "retryable": True,
            }
        return {
            "v": SCHEMA_VER,
            "ok": True,
            "dispatchable": True,
            "action": "dispatch_now",
            "target_uri": target_uri,
            "adapter_sid": adapter_sid,
        }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Qoder :4025 fail-open health & dispatch adapter")
    parser.add_argument("--url", default=DEFAULT_QODER_URL, help="Qoder bridge URL (default :4025)")
    parser.add_argument("--timeout", type=float, default=MAX_HEALTH_TIMEOUT_S, help="Health probe timeout (<=1.0s)")
    parser.add_argument("--json", action="store_true", help="Emit single-line JSON")
    args = parser.parse_args(argv)

    adapter = QoderAdapter(base_url=args.url, health_timeout_s=args.timeout)
    res = adapter.probe_health()
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())
