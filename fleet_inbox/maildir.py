"""Signed Atomic Maildir Spool Fallback (CLI transport / spool transport).

Design invariants:
- Directory layout: `<spool_dir>/{tmp,new,cur,dead}` (`0700` dirs, `0600` files).
- Atomic write: `tmp/<ulid>.json` -> `os.fsync` -> `os.replace` -> `new/<ulid>.json`.
- Atomic drain claim: `os.replace(new/<name>, cur/<name>)`.
- Preserves `meta_manager` / `operator` verified tier across proxy reloads via HMAC-verified
  `auth_token` (+ optional canonical `hmac_sig` tamper protection).
- Unsigned files NEVER trust file-asserted `verified_tier` or `from`: forced strictly to
  `verified_tier='unverified_spool'` and `from='spool:local:<ulid>'`.
- Bounded drain: at most `MAX_SPOOL_DRAIN_PER_TICK = 64` ULID-ordered files per tick.
- Corrupt or tampered files are `KnownSecrets`-scrubbed BEFORE writing to `dead/` and `inbox_dlq`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping

from .config import spool_dir as configured_spool_dir
from .queue import InboxQueue
from .schema import (
    SCHEMA_VER,
    AclForbiddenError,
    AuthError,
    BackpressureError,
    InboxError,
    ValidationError,
    new_envelope_id,
    now_ms as _now_ms,
)
from .secrets import KnownSecretsScrubber
from .security import (
    enforce_send_acl,
    sign_payload,
    verify_payload_signature,
    verify_token,
)

DEFAULT_SPOOL_RELATIVE = "~/.fleet-inbox/spool"
MAX_SPOOL_DRAIN_PER_TICK = 64


def default_spool_dir() -> Path:
    """Resolve spool path from FLEET_INBOX_SPOOL_DIR or the portable base directory."""
    return configured_spool_dir()


def _fsync_dir_best_effort(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


class MaildirSpool:
    """Offline / sandboxed Maildir spool with HMAC verification and 64/tick bounded drain."""

    def __init__(
        self,
        spool_dir: str | os.PathLike[str] | None = None,
        *,
        hmac_key: bytes | str | None = None,
        scrubber: KnownSecretsScrubber | None = None,
    ) -> None:
        self.spool_dir = default_spool_dir() if spool_dir is None else Path(spool_dir).expanduser()
        self.hmac_key = hmac_key
        self.scrubber = KnownSecretsScrubber(load_env=False) if scrubber is None else scrubber

        self.tmp_dir = self.spool_dir / "tmp"
        self.new_dir = self.spool_dir / "new"
        self.cur_dir = self.spool_dir / "cur"
        self.dead_dir = self.spool_dir / "dead"
        self._ensure_dirs()

    def _ensure_dirs(self) -> None:
        for d in (self.spool_dir, self.tmp_dir, self.new_dir, self.cur_dir, self.dead_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass

    def spool_send(
        self,
        ingress: Mapping[str, Any],
        *,
        auth_token: str | None = None,
        sign: bool = True,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Atomically write an ingress message to `tmp/<ulid>.json` and rename into `new/`."""
        self._ensure_dirs()
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        spool_id = new_envelope_id(ts_ms)
        filename = f"{spool_id}.json"

        # Copy ingress and strip any self-asserted verified_tier (server-assigned only)
        record: dict[str, Any] = {
            k: v for k, v in ingress.items() if k not in ("verified_tier", "hmac_sig")
        }
        record["schema_ver"] = SCHEMA_VER
        record["spooled_at_ms"] = ts_ms

        effective_token = auth_token or record.get("auth_token")
        if effective_token:
            record["auth_token"] = str(effective_token)
        else:
            record.pop("auth_token", None)

        signed = False
        if sign and self.hmac_key is not None:
            record["hmac_sig"] = sign_payload(self.hmac_key, record)
            signed = True

        raw_bytes = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

        tmp_path = self.tmp_dir / filename
        new_path = self.new_dir / filename

        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, raw_bytes)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        os.replace(tmp_path, new_path)
        _fsync_dir_best_effort(self.new_dir)

        return {
            "v": SCHEMA_VER,
            "ok": True,
            "op": "send",
            "transport": "maildir",
            "spooled": True,
            "spool_id": spool_id,
            "path": str(new_path),
            "signed": signed,
            "has_auth_token": bool(effective_token),
            # spool warning (2026-12-31): an unsigned spool file is QUARANTINED at drain for
            # privileged kinds (tier unverified_spool, acl_forbidden). The sender must
            # learn that now, not via a silent loss later.
            **({} if effective_token else {
                "warnings": ["unsigned: drain will quarantine privileged kinds without a token"],
            }),
        }

    def pending_count(self) -> int:
        if not self.new_dir.exists():
            return 0
        return sum(1 for p in self.new_dir.iterdir() if p.is_file() and p.name.endswith(".json"))

    def _quarantine_cur(
        self,
        cur_path: Path,
        raw_text: str,
        *,
        queue: InboxQueue,
        reason_code: str,
        error_msg: str,
        from_actor: str = "spool:local:corrupt",
        to_mailbox: str = "role:operator",
        kind: str = "system_alert",
        ts_ms: int,
    ) -> dict[str, Any]:
        """Scrub raw buffer with KnownSecrets BEFORE persisting to `dead/` and `inbox_dlq`."""
        scrubber = queue.scrubber if queue.scrubber is not None else self.scrubber
        scrubbed_raw, _, _ = scrubber.scrub_text(raw_text)
        scrubbed_err, _, _ = scrubber.scrub_text(error_msg)

        dead_path = self.dead_dir / cur_path.name
        fd = os.open(str(dead_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, scrubbed_raw.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        cur_path.unlink(missing_ok=True)

        dlq_id = cur_path.stem
        queue.record_dlq_external(
            msg_id=dlq_id,
            from_actor=from_actor,
            to_mailbox=to_mailbox,
            kind=kind,
            reason_code=reason_code,
            last_error=scrubbed_err,
            raw_envelope=scrubbed_raw,
            now_ms=ts_ms,
        )
        return {
            "file": cur_path.name,
            "dead_path": str(dead_path),
            "reason_code": reason_code,
            "error": scrubbed_err,
        }

    def drain_tick(
        self,
        queue: InboxQueue,
        *,
        max_files: int = MAX_SPOOL_DRAIN_PER_TICK,
        now_ms: int | None = None,
        on_enqueued: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Drain up to `max_files` (default 64) ULID-ordered files from `new/` -> `cur/` -> SQLite."""
        self._ensure_dirs()
        ts_ms = _now_ms() if now_ms is None else int(now_ms)
        now_s = ts_ms // 1000

        all_files = sorted(
            p.name for p in self.new_dir.iterdir() if p.is_file() and p.name.endswith(".json")
        )
        batch = all_files[: max(0, int(max_files))]

        drained: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []
        deferred: list[str] = []

        for filename in batch:
            new_path = self.new_dir / filename
            cur_path = self.cur_dir / filename
            try:
                os.replace(new_path, cur_path)
            except FileNotFoundError:
                continue

            try:
                raw_text = cur_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                quarantined.append(
                    self._quarantine_cur(
                        cur_path,
                        "",
                        queue=queue,
                        reason_code="schema_corrupt",
                        error_msg=f"unreadable spool file: {exc}",
                        ts_ms=ts_ms,
                    )
                )
                continue

            try:
                doc = json.loads(raw_text)
                if not isinstance(doc, dict):
                    raise ValueError("spool JSON root must be an object")
            except Exception as exc:
                quarantined.append(
                    self._quarantine_cur(
                        cur_path,
                        raw_text,
                        queue=queue,
                        reason_code="schema_corrupt",
                        error_msg=f"invalid spool JSON: {exc}",
                        ts_ms=ts_ms,
                    )
                )
                continue

            # Never trust self-asserted verified_tier in spool files
            doc.pop("verified_tier", None)

            hmac_sig = doc.get("hmac_sig")
            auth_token = doc.get("auth_token")
            raw_from = doc.get("from") or doc.get("from_actor")
            to_mailbox = doc.get("to") or doc.get("to_mailbox") or ""
            kind = str(doc.get("kind", "progress"))

            # Verify optional payload HMAC signature first (catches any tampering on disk)
            if hmac_sig is not None:
                if self.hmac_key is None or not verify_payload_signature(self.hmac_key, doc, str(hmac_sig)):
                    quarantined.append(
                        self._quarantine_cur(
                            cur_path,
                            raw_text,
                            queue=queue,
                            reason_code="acl_forbidden",
                            error_msg="maildir HMAC signature verification failed",
                            from_actor=str(raw_from or f"spool:local:{cur_path.stem[:20]}"),
                            to_mailbox=str(to_mailbox or "role:operator"),
                            kind=kind,
                            ts_ms=ts_ms,
                        )
                    )
                    continue

            # Verify auth_token (preserves meta_manager/operator identity across proxy reloads)
            if auth_token:
                try:
                    if self.hmac_key is None:
                        raise AuthError("HMAC key not configured to verify maildir auth_token")
                    ident = verify_token(
                        self.hmac_key,
                        str(auth_token),
                        now_s=now_s,
                        expected_from=str(raw_from) if raw_from else None,
                    )
                    enforce_send_acl(ident, kind, from_actor=str(raw_from) if raw_from else None)
                    verified_tier = ident.tier
                    effective_from = str(
                        raw_from
                        or (ident.from_prefix if ident.from_prefix != "*" else f"token:{ident.tier}:maildir")
                    )
                except (AuthError, AclForbiddenError, ValidationError) as exc:
                    quarantined.append(
                        self._quarantine_cur(
                            cur_path,
                            raw_text,
                            queue=queue,
                            reason_code="acl_forbidden",
                            error_msg=f"maildir auth failed: {exc}",
                            from_actor=str(raw_from or f"spool:local:{cur_path.stem[:20]}"),
                            to_mailbox=str(to_mailbox or "role:operator"),
                            kind=kind,
                            ts_ms=ts_ms,
                        )
                    )
                    continue
            else:
                # Unsigned spool drop: strictly forced to unverified_spool & spool:local:<stem>
                verified_tier = "unverified_spool"
                safe_stem = "".join(ch for ch in cur_path.stem.lower() if ch.isalnum() or ch in "._:-")[:64]
                effective_from = f"spool:local:{safe_stem or 'unknown'}"

            # Extract payload fields (support both flat ingress and nested payload dict)
            payload_obj = doc.get("payload") if isinstance(doc.get("payload"), dict) else {}
            summary = doc.get("summary", payload_obj.get("summary", ""))
            body = doc.get("body", payload_obj.get("body", ""))

            try:
                res = queue.enqueue(
                    from_actor=effective_from,
                    to_mailbox=str(to_mailbox),
                    summary=summary,
                    kind=kind,
                    priority=doc.get("priority", 2),
                    body=body,
                    thread_id=doc.get("thread_id"),
                    reply_to=doc.get("reply_to"),
                    idempotency_key=doc.get("idempotency_key") or f"spool:{cur_path.stem}",
                    ttl_s=doc.get("ttl_s"),
                    max_attempts=doc.get("max_attempts", 5),
                    hop_count=doc.get("hop_count", 0),
                    origin_chain=doc.get("origin_chain"),
                    verified_tier=verified_tier,
                    worker_codename=doc.get("worker_codename"),
                    verdict=doc.get("verdict", payload_obj.get("verdict")),
                    confidence=doc.get("confidence", payload_obj.get("confidence")),
                    evidence_sha=doc.get("evidence_sha", payload_obj.get("evidence_sha")),
                    choices=doc.get("choices", payload_obj.get("choices")),
                    artifact_refs=doc.get("artifact_refs", payload_obj.get("artifact_refs")),
                    simple_ru=doc.get("simple_ru", payload_obj.get("simple_ru")),
                    rpc_correlation=doc.get("rpc_correlation", payload_obj.get("rpc_correlation")),
                    enforce_acl=True,
                    now_ms=ts_ms,
                )
            except BackpressureError:
                # Defer back to new/ for next tick
                try:
                    os.replace(cur_path, new_path)
                except OSError:
                    pass
                deferred.append(filename)
                continue
            except AclForbiddenError as exc:
                quarantined.append(
                    self._quarantine_cur(
                        cur_path,
                        raw_text,
                        queue=queue,
                        reason_code="acl_forbidden",
                        error_msg=str(exc),
                        from_actor=effective_from,
                        to_mailbox=str(to_mailbox or "role:operator"),
                        kind=kind,
                        ts_ms=ts_ms,
                    )
                )
                continue
            except (ValidationError, InboxError) as exc:
                quarantined.append(
                    self._quarantine_cur(
                        cur_path,
                        raw_text,
                        queue=queue,
                        reason_code="schema_corrupt",
                        error_msg=str(exc),
                        from_actor=effective_from,
                        to_mailbox=str(to_mailbox or "role:operator"),
                        kind=kind,
                        ts_ms=ts_ms,
                    )
                )
                continue

            cur_path.unlink(missing_ok=True)
            drained.append(
                {
                    "file": filename,
                    "id": res["envelope"]["id"],
                    "from": res["envelope"]["from"],
                    "to": res["envelope"]["resolved_to"],
                    "verified_tier": res["envelope"]["verified_tier"],
                    "deduped": res["deduped"],
                }
            )
            if on_enqueued is not None:
                on_enqueued(res["envelope"])

        remaining = self.pending_count()
        return {
            "drained": drained,
            "quarantined": quarantined,
            "deferred": deferred,
            "drained_count": len(drained),
            "quarantined_count": len(quarantined),
            "deferred_count": len(deferred),
            "remaining": remaining,
        }


__all__ = [
    "DEFAULT_SPOOL_RELATIVE",
    "MAX_SPOOL_DRAIN_PER_TICK",
    "MaildirSpool",
    "default_spool_dir",
]
