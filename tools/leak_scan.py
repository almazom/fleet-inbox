#!/usr/bin/env python3
"""Audit the public tree for credentials, private network literals, and forbidden artifacts.

Every exact content regex is printed with its hit count. The path audit fails on
caches, databases, keys, tokens, private operational directories, build output,
and oversized files instead of silently skipping them. Matched values are never
echoed; only file and line locations are reported.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

USERS_PREFIX = "/" + "Users/"
MAX_FILE_BYTES = 2_000_000

PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "personal_home_path",
        re.compile(re.escape(USERS_PREFIX) + r"[^/\s\"'<>]+"),
        USERS_PREFIX + "example",
    ),
    (
        "non_loopback_private_ipv4",
        re.compile(
            r"\b(?:10\.\d{1,3}|192\.168\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}|"
            r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3})\.\d{1,3}\b"
        ),
        "10." + "1.2.3",
    ),
    (
        "openai_style_key",
        re.compile(r"\bsk-(?:proj-|live-|test-|ant-api\d+-)?[A-Za-z0-9_-]{16,}\b"),
        "sk-" + "proj-" + "A" * 24,
    ),
    (
        "github_token",
        re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
        "ghp_" + "B" * 24,
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "AKIA" + "C" * 16,
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "eyJ" + "D" * 12 + ".eyJ" + "E" * 12 + "." + "F" * 12,
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+(?=[A-Za-z0-9._~+/=-]{12,})(?=[A-Za-z0-9._~+/=-]*\d)[A-Za-z0-9._~+/=-]+"),
        "Bearer" + " " + "G1" + "H" * 14,
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "-----BEGIN " + "PRIVATE KEY-----",
    ),
    (
        "uuid",
        re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
        "11111111-2222-3333-4444-" + "555555555555",
    ),
    (
        "telegram_chat_id",
        re.compile(r"(?<!\d)-100\d{6,}(?!\d)"),
        "-100" + "1234567",
    ),
    (
        "trello_style_id",
        re.compile(r"\b[0-9a-f]{24}\b"),
        "a" * 24,
    ),
    (
        "sha256_hex",
        re.compile(r"\b[0-9a-fA-F]{64}\b"),
        "b" * 64,
    ),
    (
        "secret_assignment",
        re.compile(r"(?i)\b(?:api[_-]?key|token|secret|password)\s*[:=]\s*[\"']?[A-Za-z0-9_./+-]{16,}"),
        "token" + "=" + "H" * 20,
    ),
]

FORBIDDEN_DIR_NAMES = frozenset(
    {
        "evidence",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "build",
        "dist",
    }
)
FORBIDDEN_NAME_PREFIXES = (".frello-", "id_rsa")
FORBIDDEN_NAMES = frozenset(
    {
        ".env",
        "FIELD-NOTES.md",
        "OSS-AUDIT.md",
    }
)
FORBIDDEN_SUFFIXES = frozenset(
    {
        ".pyc",
        ".pyo",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".db-wal",
        ".db-shm",
        ".sqlite-wal",
        ".sqlite-shm",
        ".key",
        ".pem",
        ".token",
        ".egg-info",
    }
)
CONTENT_SKIP_PREFIXES = (".git/objects/", ".git/hooks/")
CONTENT_SKIP_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".zst", ".whl"})
DEV_ENV_NAMES = frozenset({".venv", "venv"})


def path_violation(rel: Path, size_bytes: int) -> str | None:
    for part in rel.parts:
        if part in FORBIDDEN_DIR_NAMES or part.endswith(".egg-info"):
            return f"forbidden directory: {part}"
        if part.startswith(FORBIDDEN_NAME_PREFIXES):
            return f"forbidden name prefix: {part}"
    if rel.name in FORBIDDEN_NAMES or rel.name.startswith(".env."):
        return f"forbidden file name: {rel.name}"
    if rel.suffix in FORBIDDEN_SUFFIXES or rel.name.endswith((".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm")):
        return f"forbidden file suffix: {rel.name}"
    if size_bytes > MAX_FILE_BYTES:
        return f"oversize file: {size_bytes} > {MAX_FILE_BYTES}"
    return None


def _is_dev_env(rel: Path) -> bool:
    return any(part in DEV_ENV_NAMES for part in rel.parts)


def iter_files(root: Path, *, allow_dev_env: bool = False):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if rel.as_posix().startswith(CONTENT_SKIP_PREFIXES):
            continue
        if rel.suffix.lower() in CONTENT_SKIP_SUFFIXES:
            continue
        if allow_dev_env and _is_dev_env(rel):
            continue
        if path_violation(rel, path.stat().st_size):
            continue
        yield path


def self_test() -> int:
    failures = 0
    for name, pattern, sample in PATTERNS:
        if pattern.search(sample) is None:
            print(f"CONTROL FAIL: {name} did not match its positive control")
            failures += 1
    clean = "fleet-inbox localhost UTC local worker"
    if any(pattern.search(clean) for _, pattern, _ in PATTERNS):
        print("CONTROL FAIL: negative control matched")
        failures += 1
    path_controls = [
        (Path("state.db"), 10, True),
        (Path("__pycache__/x.pyc"), 10, True),
        (Path("large.md"), MAX_FILE_BYTES + 1, True),
        (Path("README.md"), 10, False),
    ]
    for rel, size, should_fail in path_controls:
        if (path_violation(rel, size) is not None) != should_fail:
            print(f"CONTROL FAIL: path control {rel}")
            failures += 1
    if failures:
        return 1
    print(
        f"CONTROL PASS: {len(PATTERNS)} positive regex controls + "
        f"{len(path_controls)} path controls + 1 negative regex control"
    )
    return 0


def scan(root: Path, *, allow_dev_env: bool = False) -> int:
    all_files = sorted(path for path in root.rglob("*") if path.is_file())
    violations: list[tuple[str, str]] = []
    for path in all_files:
        rel = path.relative_to(root)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        reason = path_violation(rel, size)
        if reason and not (allow_dev_env and _is_dev_env(rel)):
            violations.append((str(rel), reason))

    print("FORBIDDEN ARTIFACT AUDIT")
    print(f"  directories={sorted(FORBIDDEN_DIR_NAMES)!r}")
    print(f"  name_prefixes={FORBIDDEN_NAME_PREFIXES!r}")
    print(f"  names={sorted(FORBIDDEN_NAMES)!r}")
    print(f"  suffixes={sorted(FORBIDDEN_SUFFIXES)!r}")
    print(f"  max_bytes={MAX_FILE_BYTES}")
    print(f"  -> {len(violations)} hits")
    for rel, reason in violations[:50]:
        print(f"  {rel}: {reason}")

    total_hits = 0
    files = list(iter_files(root, allow_dev_env=allow_dev_env))
    for name, pattern, _sample in PATTERNS:
        hits: list[tuple[str, int]] = []
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line_no, line in enumerate(text.splitlines(), 1):
                if pattern.search(line):
                    hits.append((str(path.relative_to(root)), line_no))
        print(f"[{name}] {pattern.pattern!r} -> {len(hits)} hits")
        for rel, line_no in hits[:20]:
            print(f"  {rel}:{line_no}")
        total_hits += len(hits)

    print(f"SCAN RESULT: {total_hits} content hits + {len(violations)} artifact hits across {len(all_files)} files")
    return 1 if total_hits or violations else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".", help="Tree to scan (default: current directory)")
    parser.add_argument("--self-test", action="store_true", help="Run positive and negative controls only")
    parser.add_argument("--allow-dev-env", action="store_true", help="Allow a local .venv or venv directory")
    args = parser.parse_args(argv)
    if self_test() != 0:
        return 1
    if args.self_test:
        return 0
    return scan(Path(args.root).resolve(), allow_dev_env=args.allow_dev_env)


if __name__ == "__main__":
    raise SystemExit(main())
