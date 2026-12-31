"""Optional harness adapters for fleet-inbox.

The adapters are conveniences, not runtime dependencies of the core queue.
They translate between canonical ``harness:node:session`` actor URIs and the
session identifiers used by DSH, Qoder, OpenCode, Kimi, and related bridges.
"""

from __future__ import annotations

import re

from fleet_inbox.config import node_name

_OC_INSTANCES = frozenset({"a", "b", "c", "d", "e", "f"})
_HARNESSES = frozenset({"agy", "dsh", "zcode", "oc", "kimi", "qoder"})


def _split_canonical(uri: str) -> tuple[str, str, str] | None:
    parts = uri.split(":", 2)
    if len(parts) == 3 and parts[0] in _HARNESSES and parts[1] and parts[2]:
        return parts[0], parts[1], parts[2]
    return None


def uri_to_adapter_sid(uri: str) -> str:
    """Map a canonical inbox URI to an adapter session identifier."""
    if not isinstance(uri, str) or not uri:
        raise ValueError(f"invalid inbox URI: {uri!r}")

    parsed = _split_canonical(uri)
    if parsed is None:
        return uri
    harness, _node, rest = parsed

    if harness == "agy":
        if rest.startswith("dw:"):
            return "agy:" + rest[len("dw:") :]
        return "agy:" + rest
    if harness == "dsh":
        return rest
    if harness == "zcode":
        if _node == node_name():
            return "zcode:" + rest
        return uri
    if harness == "oc":
        match = re.fullmatch(r"([a-f]):(.+)", rest)
        if match and match.group(1) in _OC_INSTANCES:
            return f"oc:{match.group(1)}:{match.group(2)}"
        return uri
    if harness in {"kimi", "qoder"}:
        return f"{harness}:{rest}"
    return uri


def adapter_sid_to_uri(adapter_sid: str, *, host: str | None = None) -> str:
    """Map an adapter session identifier to a canonical inbox URI."""
    if not isinstance(adapter_sid, str) or not adapter_sid:
        raise ValueError(f"invalid adapter session_id: {adapter_sid!r}")

    node = host or node_name()
    if adapter_sid.startswith("agy:ide:"):
        return f"agy:{node}:ide:" + adapter_sid[len("agy:ide:") :]
    if adapter_sid.startswith("agy:cli:"):
        return f"agy:{node}:cli:" + adapter_sid[len("agy:cli:") :]
    if adapter_sid.startswith("agy:"):
        return f"agy:{node}:dw:" + adapter_sid[len("agy:") :]
    if adapter_sid.startswith("session-"):
        return f"dsh:{node}:{adapter_sid}"
    if adapter_sid.startswith("zcode:"):
        rest = adapter_sid[len("zcode:") :]
        if rest.startswith("remote:"):
            return adapter_sid
        return f"zcode:{node}:{rest}"
    match = re.fullmatch(r"oc:([a-f]):(.+)", adapter_sid)
    if match and match.group(1) in _OC_INSTANCES:
        return f"oc:{node}:{match.group(1)}:{match.group(2)}"
    for harness in ("kimi", "qoder"):
        if adapter_sid.startswith(harness + ":"):
            return f"{harness}:{node}:" + adapter_sid[len(harness) + 1 :]
    return adapter_sid


__all__ = ["adapter_sid_to_uri", "uri_to_adapter_sid"]
