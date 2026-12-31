"""Portable configuration defaults for fleet-inbox.

All paths and network targets can be overridden without code changes. The
public defaults are deliberately local and operator-neutral.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

DEFAULT_HOST = "localhost"
DEFAULT_NODE = "local"
DEFAULT_DIR = "~/.fleet-inbox"
DEFAULT_TZ = "UTC"


def base_dir() -> Path:
    raw = os.environ.get("FLEET_INBOX_DIR", "").strip() or DEFAULT_DIR
    return Path(raw).expanduser()


def host_name() -> str:
    raw = os.environ.get("FLEET_INBOX_HOST", "").strip() or DEFAULT_HOST
    return raw.rstrip("/")


def node_name() -> str:
    raw = os.environ.get("FLEET_INBOX_NODE", "").strip() or DEFAULT_NODE
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", raw).strip("-") or DEFAULT_NODE


def timezone_name() -> str:
    return os.environ.get("FLEET_INBOX_DEFAULT_TZ", "").strip() or DEFAULT_TZ


def default_http_url(port: int) -> str:
    return f"http://{host_name()}:{int(port)}"


def db_path() -> Path:
    raw = os.environ.get("FLEET_INBOX_DB", "").strip()
    return Path(raw).expanduser() if raw else base_dir() / "inbox.db"


def spool_dir() -> Path:
    raw = os.environ.get("FLEET_INBOX_SPOOL_DIR", "").strip()
    return Path(raw).expanduser() if raw else base_dir() / "spool"


def socket_path() -> Path:
    raw = os.environ.get("FLEET_INBOX_SOCK", "").strip()
    return Path(raw).expanduser() if raw else base_dir() / "run" / "fleet-inbox.sock"


def hmac_key_path() -> Path:
    raw = os.environ.get("FLEET_INBOX_HMAC_KEY_PATH", "").strip()
    return Path(raw).expanduser() if raw else base_dir() / "hmac.key"


__all__ = [
    "DEFAULT_DIR",
    "DEFAULT_HOST",
    "DEFAULT_NODE",
    "DEFAULT_TZ",
    "base_dir",
    "db_path",
    "default_http_url",
    "hmac_key_path",
    "host_name",
    "node_name",
    "socket_path",
    "spool_dir",
    "timezone_name",
]
