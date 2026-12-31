"""Pre-WAL KnownSecrets exact-value + regex backstop scrubber.

Design invariants:
- Secret values are kept in memory only and NEVER printed, logged, or included in repr().
- Runs BEFORE writing any envelope text to SQLite WAL so raw secrets never hit disk.
- Returns `(sanitized_text, hit_count, hit_kinds)` where `hit_kinds` lists rule categories only.
"""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

MIN_EXACT_SECRET_LEN = 8
MIN_INNER_B64_SECRET_LEN = 12

# Environment variable name patterns likely to carry credentials (v1.1 allowlist + denylist)
_SECRET_ENV_KEY_RE = re.compile(
    r"(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|PRIVATE_?KEY|AUTH_?KEY|"
    r"ACCESS_?KEY|CLIENT_?SECRET|SIGNING_?KEY|DUTY_?KEY|CREDENTIAL|CRED|AUTH|PAT|COOKIE|"
    r"WEBHOOK|DSN|BEARER)(?:$|_)",
    re.IGNORECASE,
)
_NON_SECRET_ENV_KEY_RE = re.compile(
    r"(?:^|_)(?:SESSION|URL|ORIGIN|HOST|PORT|MODEL|USER_?ID|DIR|PATH|TIMEOUT|LIMIT)(?:$|_)",
    re.IGNORECASE,
)

# Common non-secret values that may appear in *_KEY / *_TOKEN env vars during config/testing
_IGNORED_PLACEHOLDERS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "changeme",
        "placeholder",
        "disabled",
        "undefined",
        "development",
        "production",
        "testing",
        "default",
        "example",
        "password",
        "secret",
        "anonymous",
    }
)

def _kv_env_style_repl(match: "re.Match[str]") -> str:
    """Redact `NAME=value` only when NAME passes the secret-key-name semantics."""
    key, sep, q1, val, q2 = match.group(1), match.group(2), match.group(3) or "", match.group(4), match.group(5) or ""
    if not _is_secret_key_name(key):
        return match.group(0)
    return f"{key}{sep}{q1}[REDACTED:SECRET_VALUE]{q2}"


# Compiled targeted regex backstop rules: (kind, pattern, replacement_fn_or_str)
_REGEX_RULES: tuple[tuple[str, re.Pattern[str], Any], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "sk_api_key",
        re.compile(r"\bsk-(?:proj-|live-|test-|ant-api\d+-)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "gitlab_token",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:GITLAB_TOKEN]",
    ),
    (
        "tokenharbor_key",
        re.compile(r"\bthk_(?:live|test)_[A-Za-z0-9_-]{12,}\b"),
        "[REDACTED:TOKENHARBOR_KEY]",
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)(\bBearer\s+)(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{8,}"),
        r"\1[REDACTED:BEARER_TOKEN]",
    ),
    (
        "operator_key_header",
        re.compile(r"(?i)(\bx-fleet-inbox-operator-key\s*[:=]\s*)(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{6,}"),
        r"\1[REDACTED:FLEET_INBOX_OPERATOR_KEY]",
    ),
    (
        "basic_auth_url",
        re.compile(r"(?i)(\bhttps?://[^/\s:@]+:)(?!\[REDACTED:)[^/\s@]{6,}(@)"),
        r"\1[REDACTED:URL_PASSWORD]\2",
    ),
    (
        "kv_secret",
        re.compile(
            r'(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|'
            r'client[_-]?secret|password|passwd)\s*[:=]\s*["\']?)'
            r'(?!\[REDACTED:)([A-Za-z0-9._~+/=-]{12,})(["\']?)'
        ),
        r"\1[REDACTED:SECRET_VALUE]\3",
    ),
    (
        "kv_secret_env_style",
        # Secret redaction: generic `NAME=value` assignments whose NAME passes
        # _is_secret_key_name (allowlist + non-secret denylist) — catches TEST_CANARY_KEY=,
        # FOO_SECRET=, MY_TOKEN= … that the hard-coded kv list above misses.
        re.compile(
            r'(?i)\b([a-z_][a-z0-9_]{1,48})\s*([:=])\s*("|\'|)'
            r'(?!\[REDACTED:)([a-z0-9._~+/=-]{12,})("|\'|)'
        ),
        _kv_env_style_repl,
    ),
)

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")



def _strip_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _is_candidate_secret(value: str) -> bool:
    v = value.strip()
    if len(v) < MIN_EXACT_SECRET_LEN:
        return False
    low = v.lower()
    if low in _IGNORED_PLACEHOLDERS:
        return False
    # Ignore pure filesystem paths or simple URLs without credentials
    if v.startswith("/") and " " not in v and "@" not in v:
        return False
    if low.startswith(("http://", "https://")) and "@" not in v and "key=" not in low and "token=" not in low:
        return False
    return True


def _is_secret_key_name(key: str) -> bool:
    if not _SECRET_ENV_KEY_RE.search(key):
        return False
    if _NON_SECRET_ENV_KEY_RE.search(key):
        return False
    return True


def _expand_variants(secret: str) -> list[str]:
    """Return raw, URL-encoded, JSON-escaped, std/urlsafe base64, and 3-alignment b64 slices."""
    raw = secret.strip()
    if not _is_candidate_secret(raw):
        return []
    variants = {raw}
    url_q = urllib.parse.quote(raw, safe="")
    if len(url_q) >= MIN_EXACT_SECRET_LEN:
        variants.add(url_q)
    url_qp = urllib.parse.quote_plus(raw)
    if len(url_qp) >= MIN_EXACT_SECRET_LEN:
        variants.add(url_qp)
    json_esc = json.dumps(raw)[1:-1]
    if len(json_esc) >= MIN_EXACT_SECRET_LEN:
        variants.add(json_esc)

    raw_bytes = raw.encode("utf-8")
    for b64_bytes in (base64.b64encode(raw_bytes), base64.urlsafe_b64encode(raw_bytes)):
        b64_s = b64_bytes.decode("ascii")
        if len(b64_s) >= MIN_EXACT_SECRET_LEN:
            variants.add(b64_s)
            stripped = b64_s.rstrip("=")
            if len(stripped) >= MIN_EXACT_SECRET_LEN:
                variants.add(stripped)

    # All 3 byte-alignment inner base64 slices (catches `Basic base64(user:secret)`)
    if len(raw_bytes) >= MIN_INNER_B64_SECRET_LEN:
        for offset in (0, 1, 2):
            padded = (b"\x00" * offset) + raw_bytes
            for enc_fn in (base64.b64encode, base64.urlsafe_b64encode):
                enc = enc_fn(padded).decode("ascii")
                # Trim the first 4 chars when offset>0 (corrupted by leading \x00) and trailing partial quantum
                start = 4 if offset > 0 else 0
                end = (len(padded) // 3) * 4
                inner = enc[start:end]
                if len(inner) >= MIN_EXACT_SECRET_LEN:
                    variants.add(inner)
    return list(variants)


def _extract_secrets_from_file(path: Path) -> list[str]:
    """Safely extract candidate secret values from a .env or single-token file."""
    if not path.is_file():
        return []
    if path.suffix.lower() in {".jks", ".p12", ".der", ".bin", ".db", ".sqlite", ".png", ".jpg"}:
        return []
    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return []
    # Skip binary files containing NUL bytes
    if b"\x00" in raw_bytes or len(raw_bytes) > 512 * 1024:
        return []
    text = raw_bytes.decode("utf-8", errors="ignore")
    found: list[str] = []
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    matched_kv = False
    for line in lines:
        m = _ENV_LINE_RE.match(line)
        if m:
            matched_kv = True
            key, val = m.group(1), _strip_quotes(m.group(2))
            if _is_secret_key_name(key) and _is_candidate_secret(val):
                found.append(val)
    if not matched_kv and len(lines) == 1:
        val = _strip_quotes(lines[0])
        if _is_candidate_secret(val):
            found.append(val)
    return found


class KnownSecretsScrubber:
    """In-memory exact-value + regex backstop scrubber.

    Never stores secret names alongside values in output, and never logs secret values.
    """

    def __init__(
        self,
        *,
        extra_secrets: Iterable[str] | None = None,
        env: Mapping[str, str] | None = None,
        load_env: bool = True,
        secret_files: Sequence[str | os.PathLike[str]] | None = None,
    ) -> None:
        self._exact_values: set[str] = set()
        self._exact_pattern: re.Pattern[str] | None = None

        if load_env:
            source_env = os.environ if env is None else env
            for key, val in source_env.items():
                if _is_secret_key_name(key) and isinstance(val, str):
                    self._add_secret(val)

        if secret_files:
            for item in secret_files:
                for val in _extract_secrets_from_file(Path(item).expanduser()):
                    self._add_secret(val)

        if extra_secrets:
            for val in extra_secrets:
                if isinstance(val, str):
                    self._add_secret(val)

        self._rebuild_pattern()

    def _add_secret(self, raw_value: str) -> None:
        for variant in _expand_variants(raw_value):
            self._exact_values.add(variant)

    def _rebuild_pattern(self) -> None:
        if not self._exact_values:
            self._exact_pattern = None
            return
        # Longest first so superstrings win over substrings
        ordered = sorted(self._exact_values, key=len, reverse=True)
        self._exact_pattern = re.compile("|".join(re.escape(v) for v in ordered))

    def add_secret(self, raw_value: str) -> None:
        """Register an additional secret value in memory."""
        before = len(self._exact_values)
        self._add_secret(raw_value)
        if len(self._exact_values) != before:
            self._rebuild_pattern()

    @property
    def exact_variant_count(self) -> int:
        return len(self._exact_values)

    def __repr__(self) -> str:
        return (
            f"KnownSecretsScrubber(exact_variants={len(self._exact_values)}, "
            f"regex_rules={len(_REGEX_RULES)})"
        )

    def scrub_text(self, text: str) -> tuple[str, int, list[str]]:
        """Redact known exact secrets and regex patterns in `text`.

        Returns `(sanitized_text, hit_count, hit_kinds)`.
        """
        if not text:
            return text, 0, []

        result = text
        total_hits = 0
        kinds: list[str] = []

        # 1. Exact-value dictionary runs first (handles custom passwords / encoded variants)
        if self._exact_pattern is not None:
            result, n = self._exact_pattern.subn("[REDACTED:KNOWN_SECRET]", result)
            if n > 0:
                total_hits += n
                kinds.append("known_secret")

        # 2. Targeted regex backstop
        for kind, pattern, repl in _REGEX_RULES:
            if callable(repl):
                # function-backed rule: count only matches the function actually CHANGED
                # (a preserved value must not inflate redaction_hits)
                pieces: list[str] = []
                last = 0
                n = 0
                for m in pattern.finditer(result):
                    new = repl(m)
                    if new != m.group(0):
                        pieces.append(result[last:m.start()])
                        pieces.append(new)
                        last = m.end()
                        n += 1
                result = "".join(pieces) + result[last:]
                if n > 0:
                    total_hits += n
                    if kind not in kinds:
                        kinds.append(kind)
            else:
                result, n = pattern.subn(repl, result)
                if n > 0:
                    total_hits += n
                    if kind not in kinds:
                        kinds.append(kind)

        return result, total_hits, kinds

    def scrub_value(self, value: Any) -> tuple[Any, int, list[str]]:
        """Recursively scrub strings inside dicts, lists, and tuples."""
        if isinstance(value, str):
            return self.scrub_text(value)
        if isinstance(value, list):
            out_list = []
            hits = 0
            kinds: list[str] = []
            for item in value:
                s_item, h, ks = self.scrub_value(item)
                out_list.append(s_item)
                hits += h
                for k in ks:
                    if k not in kinds:
                        kinds.append(k)
            return out_list, hits, kinds
        if isinstance(value, dict):
            out_dict: dict[str, Any] = {}
            hits = 0
            kinds = []
            for k, v in value.items():
                s_val, h, ks = self.scrub_value(v)
                out_dict[k] = s_val
                hits += h
                for kind in ks:
                    if kind not in kinds:
                        kinds.append(kind)
            return out_dict, hits, kinds
        return value, 0, []

    def scrub_payload(self, payload: dict[str, Any]) -> tuple[dict[str, Any], int, list[str]]:
        """Scrub an Envelope v1 payload dictionary in-place-safe copy before WAL persistence."""
        scrubbed, hits, kinds = self.scrub_value(payload)
        return scrubbed, hits, kinds
