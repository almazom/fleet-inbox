"""Best-effort VictoriaLogs + VictoriaMetrics observability for fleet-inbox lifecycle events.

Hard contract:
  - NEVER raises into inbox code paths, NEVER blocks unboundedly on a slow/down `vl` or VM.
  - `vl emit --service fleet-inbox` runs via `subprocess.run(..., timeout=2.0)` inside a non-daemon
    worker thread (non-blocking `.start()` at call time; joined at process exit bounded by timeout)
    gated by a non-blocking bounded semaphore (no zombie procs, no thread pileups).
  - VictoriaMetrics pushes follow house convention (`host_harness_upgrades_total` pattern in
    host application): value `1 <now_ms>` lines POSTed to `/api/v1/import/prometheus` with timeout
    1.0s and `ProxyHandler({})` (localhost pushes never traverse HTTP_PROXY). Batch events emit
    `count` samples with distinct millisecond timestamps so `count_over_time()` is exact.
  - Low-cardinality VM invariant: the ONLY label on `fleet_inbox_events_total` is `event`
    (fixed 8-value vocabulary). Envelope ids, kinds, priorities, actors, mailboxes go ONLY to VL
    via `--kv` (VL stream fields are fixed `host,service,source`).
  - Tests disable obs globally via `_obs_disabled()` (`unittest` in `sys.modules` unless
    `FLEET_INBOX_OBS_DISABLE=0` is explicitly set with injected runner/poster).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .config import default_http_url

DEFAULT_VM_URL = f"{default_http_url(8428)}/api/v1/import/prometheus"
METRIC_EVENTS_TOTAL = "fleet_inbox_events_total"
METRIC_ENQUEUE_QUEUE_POSITION = "fleet_inbox_enqueue_queue_position"

VL_TIMEOUT_S = 2.0
VM_TIMEOUT_S = 1.0

_KNOWN_EVENTS = frozenset(
    {"send", "claim", "ack", "done", "nack", "dlq", "acl_denied", "consume"}
)
_LEVELS = frozenset({"debug", "info", "warn", "error", "fatal"})
_SAFE_LABEL_RE = re.compile(r"[^a-zA-Z0-9_.:/-]")

_VL_SEM = threading.BoundedSemaphore(16)
_VM_SEM = threading.BoundedSemaphore(16)
_VL_BIN_CACHE: str | None = None
_TS_LOCK = threading.Lock()
_LAST_TS_MS = 0


def _obs_disabled() -> bool:
    explicit = os.environ.get("FLEET_INBOX_OBS_DISABLE", "").strip()
    if explicit == "1":
        return True
    if explicit == "0":
        return False
    # Under unittest/pytest runs (and their discovery without importing tests/__init__),
    # default to disabled unless a test explicitly opts in with FLEET_INBOX_OBS_DISABLE=0.
    return ("unittest" in sys.modules) or ("pytest" in sys.modules)


def _vm_disabled() -> bool:
    return os.environ.get("FLEET_INBOX_VM_DISABLE", "").strip() == "1"


def _next_ms() -> int:
    global _LAST_TS_MS
    with _TS_LOCK:
        now = int(time.time() * 1000)
        _LAST_TS_MS = max(now, _LAST_TS_MS + 1)
        return _LAST_TS_MS


def _clean_kv_val(v: Any, limit: int = 200) -> str:
    s = str(v if v is not None else "")
    s = " ".join(s.split())
    return s[:limit]


def _resolve_vl_bin() -> str | None:
    global _VL_BIN_CACHE
    env_bin = os.environ.get("FLEET_INBOX_VL_BIN", "").strip()
    if env_bin:
        return env_bin
    if _VL_BIN_CACHE is not None:
        return _VL_BIN_CACHE or None
    found = shutil.which("vl") or str(Path.home() / "bin" / "vl")
    _VL_BIN_CACHE = found if (found and Path(found).exists()) else ""
    return _VL_BIN_CACHE or None


def _default_runner(cmd: list[str], timeout_s: float) -> Any:
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s)


def _default_poster(url: str, payload: bytes, timeout_s: float) -> Any:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "text/plain"},
        method="POST",
    )
    with opener.open(req, timeout=timeout_s) as resp:
        resp.read(64)
    return None


def _spawn_thread(fn: Callable[[], None]) -> None:
    # daemon=False is deliberate: caller is never blocked (`.start()` returns immediately),
    # while short-lived CLI processes JOIN worker threads at normal interpreter exit (Python
    # threading atexit) — bounded by VL_TIMEOUT_S (2s) / VM_TIMEOUT_S (1s) — instead of killing
    # an in-flight VM POST mid-flight on fast `fleet-inbox send` exit. Daemon=True was empirically
    # observed losing VM pushes on single-shot CLI calls.
    t = threading.Thread(target=fn, daemon=False, name="fleet-inbox-obs")
    t.start()


def emit_lifecycle(
    event: str,
    *,
    msg_id: str | None = None,
    kind: str | None = None,
    priority: int | str | None = None,
    from_actor: str | None = None,
    to_mailbox: str | None = None,
    level: str = "info",
    state: str | None = None,
    queue_position: int | None = None,
    details: str = "",
    count: int = 1,
    extra_kv: dict[str, Any] | None = None,
    runner: Callable[[list[str], float], Any] | None = None,
    poster: Callable[[str, bytes, float], Any] | None = None,
    async_spawn: Callable[[Callable[[], None]], Any] | None = None,
) -> None:
    """Emit best-effort VL + VM telemetry; never raises or blocks caller on I/O."""
    try:
        if _obs_disabled():
            return
        ev = str(event or "").strip().lower()
        if ev not in _KNOWN_EVENTS:
            ev = _SAFE_LABEL_RE.sub("_", ev)[:32] or "unknown"
        lvl = level if level in _LEVELS else "info"
        n = max(1, min(int(count), 500))

        msg_summary = f"fleet-inbox {ev}" + (f" id={msg_id}" if msg_id else "") + (f" {details[:80]}" if details else "")
        cmd_kv: list[str] = []
        extra_fields: dict[str, Any] = {
            "event": ev,
            "msg_id": msg_id,
            "kind": kind,
            "priority": f"P{priority}" if isinstance(priority, int) else (priority or ""),
            "from": from_actor,
            "to": to_mailbox,
            "state": state,
            "queue_position": queue_position,
        }
        if count > 1:
            extra_fields["consumed_count"] = n
        if extra_kv:
            extra_fields.update(extra_kv)
        for k, v in extra_fields.items():
            if v is None or v == "":
                continue
            cmd_kv.extend(["--kv", f"{k}={_clean_kv_val(v)}"])

        vm_url = os.environ.get("FLEET_INBOX_VM_URL", DEFAULT_VM_URL).strip()
        vm_enabled = bool(vm_url) and not _vm_disabled()
        vl_bin = _resolve_vl_bin() if os.environ.get("FLEET_INBOX_VL_DISABLE", "").strip() != "1" else None
        do_runner = runner or _default_runner
        do_poster = poster or _default_poster
        do_spawn = async_spawn or _spawn_thread

        # --- VictoriaLogs worker (bounded-timeout worker thread per call, semaphore-gated) ---
        if vl_bin:
            vl_cmd = [vl_bin, "emit", "--service", "fleet-inbox", "--msg", msg_summary[:400], "--level", lvl] + cmd_kv

            def _run_vl() -> None:
                if not _VL_SEM.acquire(blocking=False):
                    return
                try:
                    try:
                        do_runner(vl_cmd, VL_TIMEOUT_S)
                    except Exception:
                        pass
                finally:
                    _VL_SEM.release()

            try:
                do_spawn(_run_vl)
            except Exception:
                pass

        # --- VictoriaMetrics worker (semaphore-gated, timeout-bounded) ---
        if vm_enabled:
            # Build lines inside worker using fresh distinct ms timestamps per sample.
            lines_tmpl = f"{METRIC_EVENTS_TOTAL}{{event=\"{_SAFE_LABEL_RE.sub('', ev) or 'unknown'}\"}}"

            def _run_vm() -> None:
                if not _VM_SEM.acquire(blocking=False):
                    return
                try:
                    try:
                        base_ms = _next_ms()
                        ts_list = [base_ms - (n - 1 - i) for i in range(n)]
                        lines = [f"{lines_tmpl} 1 {ts}" for ts in ts_list]
                        if queue_position is not None and ev == "send":
                            lines.append(f"{METRIC_ENQUEUE_QUEUE_POSITION} {int(queue_position)} {base_ms + n}")
                        payload = ("\n".join(lines) + "\n").encode("utf-8")
                        do_poster(vm_url, payload, VM_TIMEOUT_S)
                    except Exception:
                        pass
                finally:
                    _VM_SEM.release()

            try:
                do_spawn(_run_vm)
            except Exception:
                pass
    except Exception:
        # Absolute fail-open guarantee: observability can NEVER break fleet-inbox.
        return
