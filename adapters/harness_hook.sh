#!/usr/bin/env bash
# harness_hook.sh — Universal zero-blocking shell hook for Claude Code / Codex / OpenCode / Kimi (optional adapters / notification adapters).
#
# Safety Invariants:
# - Strictly gated on `[ -n "${FLEET_INBOX_TOKEN:-}" ]` by default so ordinary interactive
#   human chats NEVER trigger delegate inbox callbacks (notification adapters).
# - Zero-blocking: `send` runs detached in the background by default (or `--sync` for tests);
#   `status` fails open (`exit 0` in hook mode) so a transient hiccup NEVER breaks a harness turn.
# - Supports `--dry-run` for deterministic syntax & routing verification.

set -euo pipefail

INBOX_BIN="${FLEET_INBOX_CLI:-fleet-inbox}"
DRY_RUN=0
FORCE=0
ASYNC_SEND=1

usage() {
  cat <<'EOF' >&2
Usage: harness_hook.sh [--dry-run] [--force] [--sync] <status|send> [fleet-inbox args...]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --sync)
      ASYNC_SEND=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      break
      ;;
  esac
done

ACTION="${1:-status}"
if [[ $# -gt 0 ]]; then
  shift
fi

# Token gate: ordinary human sessions without FLEET_INBOX_TOKEN exit 0 immediately (<1ms).
if [[ "$FORCE" -eq 0 && -z "${FLEET_INBOX_TOKEN:-}" ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '{"v":1,"ok":true,"skipped":true,"reason":"no_fleet_inbox_token","action":"%s"}\n' "$ACTION"
  fi
  exit 0
fi

if [[ ! -x "$INBOX_BIN" && "$DRY_RUN" -eq 0 ]]; then
  printf '{"v":1,"ok":false,"code":"ERR_CLI_MISSING","retryable":true,"error":"fleet-inbox CLI not executable at %s"}\n' "$INBOX_BIN"
  exit 0
fi

case "$ACTION" in
  status)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '{"v":1,"ok":true,"dry_run":true,"action":"status","cli":"%s","blocking":false}\n' "$INBOX_BIN"
      exit 0
    fi
    "$INBOX_BIN" status "$@" --json || true
    exit 0
    ;;
  send)
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf '{"v":1,"ok":true,"dry_run":true,"action":"send","cli":"%s","async":%s,"argc":%d}\n' \
        "$INBOX_BIN" "$([[ "$ASYNC_SEND" -eq 1 ]] && echo true || echo false)" "$#"
      exit 0
    fi
    if [[ "$ASYNC_SEND" -eq 1 ]]; then
      ( "$INBOX_BIN" send "$@" --json >/dev/null 2>&1 || true ) &
      disown 2>/dev/null || true
      printf '{"v":1,"ok":true,"dispatched_async":true,"action":"send"}\n'
      exit 0
    fi
    "$INBOX_BIN" send "$@" --json || true
    exit 0
    ;;
  *)
    printf '{"v":1,"ok":false,"code":"ERR_USAGE","error":"unsupported action: %s (expected status|send)"}\n' "$ACTION"
    exit 2
    ;;
esac
