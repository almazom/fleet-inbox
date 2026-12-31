"""Security hardening: HMAC keys, scoped tokens, UDS peer identity, ACL, and XML fencing.

Design invariants:
- Dedicated HMAC key (`~/.fleet-inbox/hmac.key`, 0600), NEVER auto-created unless explicitly requested (`create=True`).
- Never collides with master `FLEET_INBOX_OPERATOR_KEY`.
- All HMAC / token comparisons use constant-time `hmac.compare_digest`.
- Untokened UDS callers on macOS are mapped via `LOCAL_PEERPID` strictly to `verified_tier='delegate'`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import stat
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .config import hmac_key_path as configured_hmac_key_path, node_name
from .schema import (
    PRIVILEGED_CONTROL_KINDS,
    PRIVILEGED_TIERS,
    VERIFIED_TIERS,
    AclForbiddenError,
    AuthError,
    ValidationError,
    format_nonce_xml_fence,
    xml_escape,
)

DEFAULT_HMAC_KEY_RELATIVE = "~/.fleet-inbox/hmac.key"
TOKEN_VERSION = "v1"
MIN_HMAC_KEY_BYTES = 16
MINTABLE_TIERS = frozenset(t for t in VERIFIED_TIERS if t != "unverified_spool")

# macOS getsockopt constants for Unix Domain Socket peer PID
_SOL_LOCAL = 0
_LOCAL_PEERPID = 0x002

# Fields excluded when computing canonical HMAC signatures over ingress dicts
_SIG_EXCLUDED_KEYS = frozenset({"hmac_sig"})


@dataclass(frozen=True)
class VerifiedIdentity:
    """Verified caller identity extracted from a valid HMAC token or UDS peer."""

    tier: str
    from_prefix: str = "*"
    parent_uri: str = ""
    exp_s: int = 0
    source: str = "hmac_token"


def default_hmac_key_path() -> Path:
    """Resolve HMAC key path from the environment or portable base directory."""
    return configured_hmac_key_path()


def _assert_not_operator_key(raw_key: bytes, *, operator_key: str | None = None) -> None:
    """Reject any HMAC key that collides with master FLEET_INBOX_OPERATOR_KEY."""
    dk = os.environ.get("FLEET_INBOX_OPERATOR_KEY", "").strip() if operator_key is None else operator_key.strip()
    if dk and hmac.compare_digest(raw_key, dk.encode("utf-8")):
        raise ValidationError(
            "fleet-inbox HMAC key must be separate from and never equal to FLEET_INBOX_OPERATOR_KEY",
            code="ERR_KEY_COLLISION",
        )


def ensure_hmac_key(
    key_path: str | os.PathLike[str] | None = None,
    *,
    create: bool = False,
    operator_key: str | None = None,
) -> bytes:
    """Load HMAC signing key from disk; generate 0600 key ONLY when `create=True`.

    Never auto-generates on read-only calls (`create=False`).
    """
    path = default_hmac_key_path() if key_path is None else Path(key_path).expanduser()

    if path.exists():
        raw_text = path.read_text(encoding="utf-8").strip()
        raw_key = raw_text.encode("utf-8")
        if len(raw_key) < MIN_HMAC_KEY_BYTES:
            raise ValidationError(
                f"HMAC key at {path} is too short ({len(raw_key)} bytes < {MIN_HMAC_KEY_BYTES})",
                code="ERR_INVALID_KEY",
            )
        _assert_not_operator_key(raw_key, operator_key=operator_key)
        return raw_key

    if not create:
        raise AuthError(
            f"HMAC key file not found at {path}",
            code="ERR_HMAC_KEY_MISSING",
            hint="Generate it explicitly with create=True or `fleet-inbox mint-token --init-key`",
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    # Generate 256-bit random hex key guaranteed distinct from FLEET_INBOX_OPERATOR_KEY
    dk = os.environ.get("FLEET_INBOX_OPERATOR_KEY", "").strip() if operator_key is None else operator_key.strip()
    for _ in range(5):
        candidate = secrets.token_hex(32)
        if not dk or not hmac.compare_digest(candidate.encode("utf-8"), dk.encode("utf-8")):
            break
    else:  # pragma: no cover
        raise ValidationError("failed to generate unique HMAC key")

    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (candidate + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, path)
    os.chmod(path, 0o600)
    return candidate.encode("utf-8")


def load_hmac_key(
    key_path: str | os.PathLike[str] | None = None,
    *,
    create: bool = False,
    operator_key: str | None = None,
) -> bytes:
    """Alias for `ensure_hmac_key` (create defaults to False)."""
    return ensure_hmac_key(key_path, create=create, operator_key=operator_key)


def _b64u_encode(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")


def _b64u_decode(token_part: str) -> str:
    pad = "=" * ((4 - (len(token_part) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode((token_part + pad).encode("ascii")).decode("utf-8")
    except Exception as exc:
        raise AuthError(f"malformed base64url segment in token: {exc}", code="ERR_INVALID_TOKEN") from exc


def _normalize_key_bytes(key: bytes | str) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if len(raw) < MIN_HMAC_KEY_BYTES:
        raise ValidationError(f"HMAC key must be >= {MIN_HMAC_KEY_BYTES} bytes")
    return raw


def mint_token(
    key: bytes | str,
    *,
    tier: str,
    from_prefix: str = "*",
    parent_uri: str = "",
    ttl_s: int = 86400,
    now_s: int | None = None,
) -> str:
    """Mint a scoped HMAC-SHA256 capability token:
    `v1.<tier>.<from_prefix_b64>.<parent_uri_b64>.<exp_s>.<hmac_sha256_hex>`.
    """
    key_bytes = _normalize_key_bytes(key)
    if tier not in MINTABLE_TIERS:
        raise ValidationError(f"tier must be one of {sorted(MINTABLE_TIERS)}, got {tier!r}")
    if not isinstance(from_prefix, str) or not from_prefix or len(from_prefix) > 128:
        raise ValidationError("from_prefix must be non-empty string <= 128 chars")
    if not isinstance(parent_uri, str) or len(parent_uri) > 128:
        raise ValidationError("parent_uri must be string <= 128 chars")
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s <= 0:
        raise ValidationError("ttl_s must be positive integer")

    cur_s = int(time.time()) if now_s is None else int(now_s)
    exp_s = cur_s + ttl_s

    body = ".".join(
        (
            TOKEN_VERSION,
            tier,
            _b64u_encode(from_prefix),
            _b64u_encode(parent_uri),
            str(exp_s),
        )
    )
    sig = hmac.new(key_bytes, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_token(
    key: bytes | str,
    token: str,
    *,
    now_s: int | None = None,
    expected_from: str | None = None,
) -> VerifiedIdentity:
    """Constant-time verify a scoped HMAC token; raises `AuthError` or `AclForbiddenError`."""
    key_bytes = _normalize_key_bytes(key)
    if not isinstance(token, str) or not token:
        raise AuthError("missing inbox token", code="ERR_AUTH_REQUIRED")

    parts = token.strip().split(".")
    if len(parts) != 6:
        raise AuthError("malformed inbox token format", code="ERR_INVALID_TOKEN")

    ver, tier, from_b64, parent_b64, exp_str, provided_sig = parts
    if ver != TOKEN_VERSION:
        raise AuthError(f"unsupported token version {ver!r}", code="ERR_INVALID_TOKEN")
    if tier not in MINTABLE_TIERS:
        raise AuthError(f"invalid token tier {tier!r}", code="ERR_INVALID_TOKEN")

    body = ".".join(parts[:5])
    expected_sig = hmac.new(key_bytes, body.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig.lower(), expected_sig):
        raise AuthError("invalid token HMAC signature", code="ERR_INVALID_TOKEN")

    try:
        exp_s = int(exp_str)
    except ValueError as exc:
        raise AuthError("invalid token expiration timestamp", code="ERR_INVALID_TOKEN") from exc

    cur_s = int(time.time()) if now_s is None else int(now_s)
    if exp_s < cur_s:
        raise AuthError(f"inbox token expired at {exp_s} (now={cur_s})", code="ERR_TOKEN_EXPIRED")

    from_prefix = _b64u_decode(from_b64)
    parent_uri = _b64u_decode(parent_b64)

    if expected_from is not None and from_prefix != "*" and not expected_from.startswith(from_prefix):
        raise AclForbiddenError(
            f"sender {expected_from!r} does not match token from_prefix {from_prefix!r}"
        )

    return VerifiedIdentity(
        tier=tier,
        from_prefix=from_prefix,
        parent_uri=parent_uri,
        exp_s=exp_s,
        source="hmac_token",
    )


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    filtered = {k: v for k, v in payload.items() if k not in _SIG_EXCLUDED_KEYS}
    return json.dumps(filtered, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sign_payload(key: bytes | str, payload: Mapping[str, Any]) -> str:
    """Compute canonical HMAC-SHA256 hex digest over a JSON-serializable mapping."""
    key_bytes = _normalize_key_bytes(key)
    return hmac.new(key_bytes, _canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def verify_payload_signature(key: bytes | str, payload: Mapping[str, Any], signature: str) -> bool:
    """Constant-time verify HMAC-SHA256 hex digest for a JSON mapping."""
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    expected = sign_payload(key, payload)
    return hmac.compare_digest(signature.lower(), expected)


def get_uds_peer_pid(sock: socket.socket) -> int | None:
    """Extract peer PID on Unix Domain Socket (macOS `LOCAL_PEERPID`, Linux `SO_PEERCRED`)."""
    try:
        if sys.platform == "darwin":
            raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERPID, 4)
            if len(raw) == 4:
                pid = int(struct.unpack("i", raw)[0])
                return pid if pid > 0 else None
        elif sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
            cred_size = struct.calcsize("3i")
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, cred_size)
            if len(raw) == cred_size:
                pid, _uid, _gid = struct.unpack("3i", raw)
                return int(pid) if pid > 0 else None
    except OSError:
        return None
    return None


def resolve_uds_identity(
    sock: socket.socket | None,
    *,
    auth_token: str | None = None,
    hmac_key: bytes | str | None = None,
    requested_from: str | None = None,
    now_s: int | None = None,
) -> tuple[VerifiedIdentity, str]:
    """Resolve verified tier and authoritative `from_actor` for a UDS caller.

    - If `auth_token` is supplied, validates it against `hmac_key` (constant-time).
    - If untokened, forces `verified_tier='delegate'` and `from='local:<node>:pid-<pid>'`.
    """
    if auth_token:
        if hmac_key is None:
            raise AuthError("server HMAC key not configured to verify auth_token")
        ident = verify_token(hmac_key, auth_token, now_s=now_s, expected_from=requested_from)
        sender = requested_from or (
            ident.from_prefix if ident.from_prefix != "*" else f"token:{ident.tier}:default"
        )
        return ident, sender

    pid = get_uds_peer_pid(sock) if sock is not None else None
    pid_num = pid if pid is not None else 0
    forced_from = f"local:{node_name()}:pid-{pid_num}"
    return (
        VerifiedIdentity(
            tier="delegate",
            from_prefix=forced_from,
            parent_uri="",
            exp_s=0,
            source="uds_peer_pid",
        ),
        forced_from,
    )


def enforce_send_acl(
    identity: VerifiedIdentity,
    kind: str,
    *,
    from_actor: str | None = None,
) -> None:
    """Enforce v1.1 send ACL: only `operator`/`meta_manager` may send `task_dispatch`/`steer`."""
    if kind in PRIVILEGED_CONTROL_KINDS and identity.tier not in PRIVILEGED_TIERS:
        raise AclForbiddenError(
            f"tier {identity.tier!r} is not permitted to send {kind!r}"
        )
    if (
        from_actor is not None
        and identity.from_prefix != "*"
        and not from_actor.startswith(identity.from_prefix)
    ):
        raise AclForbiddenError(
            f"sender {from_actor!r} violates allowed prefix {identity.from_prefix!r}"
        )


def check_key_permissions(path: str | os.PathLike[str]) -> bool:
    """Return True if file exists and has strict 0600 permissions."""
    p = Path(path).expanduser()
    if not p.exists():
        return False
    return stat.S_IMODE(os.stat(p).st_mode) == 0o600


render_fenced_envelope = format_nonce_xml_fence

__all__ = [
    "DEFAULT_HMAC_KEY_RELATIVE",
    "MINTABLE_TIERS",
    "TOKEN_VERSION",
    "VerifiedIdentity",
    "check_key_permissions",
    "default_hmac_key_path",
    "enforce_send_acl",
    "ensure_hmac_key",
    "format_nonce_xml_fence",
    "get_uds_peer_pid",
    "load_hmac_key",
    "mint_token",
    "render_fenced_envelope",
    "resolve_uds_identity",
    "sign_payload",
    "verify_payload_signature",
    "verify_token",
    "xml_escape",
]
