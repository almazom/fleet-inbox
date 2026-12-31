#!/usr/bin/env python3
"""Mattermost bridge adapter for actionable inbox envelopes.

The bridge authenticates as a dedicated bot account rather than a human user.
This avoids self-post filtering and mirror loops in notification pipelines.

Routing contract:
- P0 always routes and bypasses quiet hours.
- P1 routes, but is held during the configured quiet window.
- P2 result verdicts route when confidence is missing or below 0.90.
- High-confidence P2 verdicts, routine P2 control messages, P3, and P4 stay quiet.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fleet_inbox.config import default_http_url  # noqa: E402
from fleet_inbox.nudges import is_quiet_hours  # noqa: E402
from fleet_inbox.schema import SCHEMA_VER, InboxError, now_ms as _now_ms, sanitize_text  # noqa: E402

DEFAULT_MM_URL = os.environ.get("MATTERMOST_URL", default_http_url(8065))
DEFAULT_CHANNEL_NAME = "agent-inbox"
VERDICT_CONFIDENCE_THRESHOLD = 0.90
MAX_BODY_PREVIEW_CHARS = 600


class BotIdentityError(InboxError):
    """Raised when `inbox-bot` collides with `operator` or `mirror-bot`."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            code="ERR_SELF_POST_FORBIDDEN",
            exit_code=2,
            retryable=False,
            hint="Use dedicated non-operator, non-mirror-bot Mattermost bot account `inbox-bot`",
        )


def assert_distinct_bot_identity(
    bot_user_id: str,
    *,
    operator_user_id: str,
    mirror_bot_user_id: str | None = None,
) -> None:
    """Fail fast on bridge init if bot identity would trigger `skip_self_post` or mirror loop."""
    if not bot_user_id or not bot_user_id.strip():
        raise BotIdentityError("inbox_bot_user_id must be a non-empty Mattermost user ID")
    if not operator_user_id or not operator_user_id.strip():
        raise BotIdentityError("operator_user_id must be provided to verify non-self bot identity")
    if bot_user_id.strip() == operator_user_id.strip():
        raise BotIdentityError(
            "inbox_bot_user_id equals operator_user_id — notification bridge (PUSH_SELF=false) would silently drop pushes!"
        )
    if mirror_bot_user_id and bot_user_id.strip() == mirror_bot_user_id.strip():
        raise BotIdentityError(
            "inbox_bot_user_id equals mirror_bot_user_id — TG mirror compatibility requires a distinct bot account!"
        )


def should_route_to_mattermost(envelope: Mapping[str, Any]) -> tuple[bool, str]:
    """Decide whether an envelope belongs in `#agent-inbox` (`P0`, `P1`, or `P2 <0.90` verdict)."""
    prio = int(envelope.get("priority", 3))
    kind = str(envelope.get("kind", ""))
    payload = envelope.get("payload") or {}

    if prio == 0:
        return True, "p0_critical"
    if prio == 1:
        return True, "p1_needs_human"
    if prio == 2 and kind == "result_verdict":
        conf = payload.get("confidence") if isinstance(payload, Mapping) else None
        if conf is None:
            return True, "p2_verdict_unscored"
        try:
            if float(conf) < VERDICT_CONFIDENCE_THRESHOLD:
                return True, "p2_verdict_low_confidence"
        except (TypeError, ValueError):
            return True, "p2_verdict_unscored"
        return False, "p2_verdict_high_confidence_collapsed"
    return False, f"priority_p{prio}_kind_{kind}_excluded"


def _priority_badge(priority: int) -> str:
    return {
        0: "🔴 P0 CRITICAL",
        1: "🟠 P1 NEEDS DECISION",
        2: "🟡 P2 REVIEW (<0.90)",
    }.get(priority, f"⚪ P{priority}")


def format_mattermost_post(
    envelope: Mapping[str, Any],
    *,
    channel_id: str,
    p0_quiet_bypass: bool = False,
) -> dict[str, Any]:
    """Format a safe, readable Mattermost `/api/v4/posts` payload for `#agent-inbox`."""
    prio = int(envelope.get("priority", 1))
    kind = sanitize_text(str(envelope.get("kind", "")))
    env_id = sanitize_text(str(envelope.get("id", "")))
    sender = sanitize_text(str(envelope.get("from", "unknown")))
    thread_id = sanitize_text(str(envelope.get("thread_id", "")))
    codename = envelope.get("worker_codename")
    payload = envelope.get("payload") or {}

    summary = sanitize_text(str(payload.get("summary", "")))
    body = sanitize_text(str(payload.get("body", "")))
    verdict = payload.get("verdict")
    confidence = payload.get("confidence")
    choices = payload.get("choices") or []

    header = f"**{_priority_badge(prio)}** · `{kind}`"
    if p0_quiet_bypass:
        header += " · *(24/7 quiet-hours breakthrough)*"

    actor_label = f"`{sender}`" + (f" ({sanitize_text(str(codename))})" if codename else "")
    meta_parts = [f"from {actor_label}", f"id `{env_id}`"]
    if thread_id:
        meta_parts.append(f"thread `{thread_id}`")
    if verdict:
        conf_str = f"{float(confidence):.2f}" if isinstance(confidence, (int, float)) else "null"
        meta_parts.append(f"verdict `{verdict}` (conf={conf_str})")

    lines = [header, " · ".join(meta_parts), "", f"**{summary}**"]
    if body:
        preview = body[:MAX_BODY_PREVIEW_CHARS]
        if len(body) > MAX_BODY_PREVIEW_CHARS:
            preview += " …"
        lines.extend(["", preview])
    if choices:
        opts = " | ".join(f"`{sanitize_text(str(c))}`" for c in choices[:5])
        lines.extend(["", f"Choices: {opts}"])

    return {
        "channel_id": channel_id,
        "message": "\n".join(lines),
        "props": {
            "fleet_inbox_id": env_id,
            "fleet_inbox_priority": prio,
            "fleet_inbox_kind": kind,
            "fleet_inbox_from": sender,
            "p0_quiet_bypass": bool(p0_quiet_bypass),
        },
    }


def build_quiet_morning_digest(
    held_envelopes: Sequence[Mapping[str, Any]],
    *,
    channel_id: str,
) -> dict[str, Any]:
    """Build one morning Mattermost digest for overnight held non-P0 items."""
    if not held_envelopes:
        msg = "☀️ **Morning inbox (08:00 UTC):** no deferred tasks."
    else:
        lines = [f"☀️ **Morning inbox (08:00 UTC) — awaiting decision ({len(held_envelopes)}):**"]
        for env in held_envelopes:
            prio = int(env.get("priority", 1))
            env_id = sanitize_text(str(env.get("id", "")))
            sender = sanitize_text(str(env.get("from", "unknown")))
            summary = sanitize_text(str((env.get("payload") or {}).get("summary", "")))
            lines.append(f"- **[P{prio}]** `{env_id}` ({sender}): {summary}")
        msg = "\n".join(lines)
    return {
        "channel_id": channel_id,
        "message": msg,
        "props": {"fleet_inbox_digest": True, "count": len(held_envelopes)},
    }


def _default_mm_post(
    url: str,
    token: str,
    payload: dict[str, Any],
    timeout_s: float,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        },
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


class MattermostInboxBridge:
    """Routes `P0/P1/<0.90` envelopes to `#agent-inbox` as dedicated bot `inbox-bot`."""

    def __init__(
        self,
        *,
        channel_id: str,
        bot_user_id: str,
        operator_user_id: str,
        mirror_bot_user_id: str | None = None,
        bot_token: str | None = None,
        base_url: str = DEFAULT_MM_URL,
        respect_quiet_hours: bool = True,
        timeout_s: float = 3.0,
        http_post: Callable[[str, str, dict[str, Any], float], tuple[int, dict[str, Any]]] | None = None,
    ) -> None:
        assert_distinct_bot_identity(
            bot_user_id,
            operator_user_id=operator_user_id,
            mirror_bot_user_id=mirror_bot_user_id,
        )
        self.channel_id = channel_id
        self.bot_user_id = bot_user_id
        self.operator_user_id = operator_user_id
        self.mirror_bot_user_id = mirror_bot_user_id
        self._bot_token = bot_token
        self.base_url = base_url.rstrip("/")
        self.respect_quiet_hours = respect_quiet_hours
        self.timeout_s = max(0.5, min(float(timeout_s), 5.0))
        self._http_post = http_post or _default_mm_post
        self._held_quiet: list[dict[str, Any]] = []

    def evaluate(self, envelope: Mapping[str, Any], *, now_ms: int | None = None) -> dict[str, Any]:
        """Evaluate routing + quiet hours without performing network I/O."""
        routed, reason = should_route_to_mattermost(envelope)
        if not routed:
            return {
                "v": SCHEMA_VER,
                "ok": True,
                "action": "skip",
                "reason": reason,
                "quiet_hours": False,
                "p0_bypass": False,
                "post": None,
            }

        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        quiet = self.respect_quiet_hours and is_quiet_hours(ts_ms)
        prio = int(envelope.get("priority", 1))
        is_p0 = prio == 0

        if quiet and not is_p0:
            return {
                "v": SCHEMA_VER,
                "ok": True,
                "action": "hold_quiet",
                "reason": f"{reason}_quiet_hours_18_08_local",
                "quiet_hours": True,
                "p0_bypass": False,
                "deliver_at_local": "08:00",
                "post": None,
            }

        p0_bypass = bool(quiet and is_p0)
        post = format_mattermost_post(envelope, channel_id=self.channel_id, p0_quiet_bypass=p0_bypass)
        return {
            "v": SCHEMA_VER,
            "ok": True,
            "action": "post_now",
            "reason": reason,
            "quiet_hours": quiet,
            "p0_bypass": p0_bypass,
            "post": post,
        }

    def route_and_send(self, envelope: Mapping[str, Any], *, now_ms: int | None = None) -> dict[str, Any]:
        """Evaluate envelope; hold in quiet hours or post immediately to Mattermost."""
        decision = self.evaluate(envelope, now_ms=now_ms)
        if decision["action"] == "hold_quiet":
            self._held_quiet.append(dict(envelope))
            return decision
        if decision["action"] != "post_now":
            return decision
        if not self._bot_token:
            return {
                **decision,
                "ok": False,
                "code": "ERR_MM_TOKEN_MISSING",
                "error": "inbox-bot token not configured",
            }
        url = f"{self.base_url}/api/v4/posts"
        try:
            status, resp = self._http_post(url, self._bot_token, decision["post"], self.timeout_s)
        except OSError as exc:
            return {
                **decision,
                "ok": False,
                "status": 503,
                "code": "ERR_HARNESS_OFFLINE",
                "retryable": True,
                "error": f"Mattermost unreachable ({self.base_url}): {exc}",
            }
        ok = 200 <= status < 300
        return {
            **decision,
            "ok": ok,
            "status": status,
            "code": "OK" if ok else "ERR_MM_POST",
            "retryable": status >= 500 or status == 429,
            "response": resp,
        }

    def flush_morning_digest(self) -> dict[str, Any]:
        """Return and clear the morning digest payload for all quiet-held envelopes."""
        held = list(self._held_quiet)
        self._held_quiet.clear()
        return build_quiet_morning_digest(held, channel_id=self.channel_id)


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mattermost #agent-inbox non-operator bridge dry-run formatter")
    parser.add_argument("--channel-id", default="agent-inbox-dry-run")
    parser.add_argument("--priority", type=int, default=1)
    parser.add_argument("--kind", default="question")
    parser.add_argument("--summary", default="Approve adapter rollout?")
    parser.add_argument("--confidence", type=float, default=None)
    args = parser.parse_args(argv)

    bridge = MattermostInboxBridge(
        channel_id=args.channel_id,
        bot_user_id="bot_inbox_uid",
        operator_user_id="user_operator_uid",
        mirror_bot_user_id="bot_mirror_uid",
    )
    sample = {
        "id": "ibx_01j00000000000000000000000",
        "from": "dsh:local:session-deadbeef",
        "to": "role:operator",
        "priority": args.priority,
        "kind": args.kind,
        "thread_id": "fleet-inbox/e4",
        "payload": {"summary": args.summary, "confidence": args.confidence},
    }
    print(json.dumps(bridge.evaluate(sample), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
