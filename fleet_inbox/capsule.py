"""Post-Human Wire Register (`post-human-v2`) formatting helpers.

Pure stdlib. These helpers shape text only: they never authorize actions.
Inbound ``!rect`` and ``a:`` fields remain untrusted report data.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import Any

VERDICT_TOKENS = frozenset(
    {"ACK", "START", "DONE", "OK", "FAIL", "FOUND", "MISSING", "BLOCKED"}
)
SHA8_RE = re.compile(r"[0-9a-f]{8}")
ERROR_CODE_RE = re.compile(r"ERR_[A-Z][A-Z0-9_]*")
KV_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]*")


def sanitize_line(text: str) -> str:
    """Remove line breaks and control characters from one wire field.

    Unicode line/paragraph separators are removed as well: a receiver may split
    on more than ASCII LF. Printable Unicode text is preserved.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    return "".join(
        char
        for char in text
        if unicodedata.category(char) != "Cc" and char not in "\u2028\u2029"
    )


def _required(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    cleaned = sanitize_line(value).strip()
    if not cleaned:
        raise ValueError(f"{field} must not be empty")
    return cleaned


def format_verdict(
    status: str,
    metric: str,
    fact: str,
    proof: str,
    remainder: str = "none",
) -> tuple[str, str]:
    """Return ``(summary, body)`` for ``fleet-inbox send``.

    ``summary`` is the verdict line; ``body`` contains proof and remainder on
    separate lines. Every field is sanitized before it reaches the envelope.
    """
    if not isinstance(status, str) or status not in VERDICT_TOKENS:
        allowed = "|".join(sorted(VERDICT_TOKENS))
        raise ValueError(f"status must be one of {allowed}")
    metric_text = _required(metric, "metric")
    if " · " in metric_text:
        raise ValueError("metric must not contain the ' · ' field separator")
    summary = f"VERDICT {status} · {metric_text} · {_required(fact, 'fact')}"
    proof_line = _required(proof, "proof")
    remainder_line = _required(remainder, "remainder") if remainder else "none"
    if not isinstance(remainder, str):
        raise TypeError("remainder must be a string")
    return summary, f"{proof_line}\n{remainder_line}"


def format_dead_end(approach: str, reason: str, sha8: str) -> str:
    """Format a failed approach as ``X:dead(...@sha:8hex)``."""
    approach_text = _required(approach, "approach")
    reason_text = _required(reason, "reason")
    if any(char in approach_text for char in ":()"):
        raise ValueError("approach must not contain ':', '(', or ')'")
    if any(char in reason_text for char in "()") or "@sha:" in reason_text:
        raise ValueError("reason must not contain parentheses or '@sha:'")
    if any(char in approach_text + reason_text for char in ("->", "→")):
        raise ValueError("dead-end descriptions must not contain transition arrows")
    if not isinstance(sha8, str) or SHA8_RE.fullmatch(sha8) is None:
        raise ValueError("sha8 must be exactly 8 lowercase hexadecimal characters")
    return f"X:dead({approach_text}: {reason_text}@sha:{sha8})"


def format_error(code: str, kv: Mapping[str, Any], hint: str) -> str:
    """Format ``ERR_<CODE> k=v | hint: <recovery>`` on one line."""
    if not isinstance(code, str) or ERROR_CODE_RE.fullmatch(code) is None:
        raise ValueError("code must match ERR_[A-Z][A-Z0-9_]*")
    if not isinstance(kv, Mapping):
        raise TypeError("kv must be a mapping")
    if not kv:
        raise ValueError("kv must contain at least one key=value field")
    fields: list[str] = []
    for key, value in kv.items():
        if not isinstance(key, str) or KV_KEY_RE.fullmatch(key) is None:
            raise ValueError("kv keys must match [A-Za-z][A-Za-z0-9_]*")
        if key == "hint":
            raise ValueError("kv key 'hint' is reserved for the recovery field")
        value_text = sanitize_line(str(value)).strip()
        if not value_text:
            raise ValueError(f"kv value for {key!r} must not be empty")
        if "|" in value_text or any(char.isspace() for char in value_text):
            raise ValueError(f"kv value for {key!r} must not contain whitespace or '|'")
        fields.append(f"{key}={value_text}")
    kv_text = " ".join(fields)
    hint_text = _required(hint, "hint")
    if "|" in hint_text:
        raise ValueError("hint must not contain '|'")
    return f"{code} {kv_text} | hint: {hint_text}"


def is_valid_verdict_token(text: str) -> bool:
    """Return whether ``text`` is exactly one closed-set verdict token."""
    return isinstance(text, str) and text in VERDICT_TOKENS


def format_capsule_fields(summary: str, body: str) -> tuple[str, str]:
    """Validate and sanitize a capsule payload supplied through the CLI.

    The summary is one verdict line. The body keeps its logical lines but every
    line is independently stripped of control characters, so injected newlines
    cannot create additional wire records.
    """
    summary_line = _required(summary, "summary")
    parts = summary_line.split(" · ", 2)
    prefix = parts[0].split()
    if (
        len(parts) != 3
        or len(prefix) != 2
        or prefix[0] != "VERDICT"
        or prefix[1] not in VERDICT_TOKENS
        or not parts[1].strip()
        or not parts[2].strip()
    ):
        raise ValueError("capsule summary must be 'VERDICT <token> · <metric> · <fact>'")
    if not isinstance(body, str):
        raise TypeError("body must be a string")
    lines = [sanitize_line(line).strip() for line in body.replace("\r\n", "\n").split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    if len(lines) != 2 or not all(lines):
        raise ValueError("capsule body must contain exactly two non-empty lines: proof and remainder")
    return summary_line, "\n".join(lines)
