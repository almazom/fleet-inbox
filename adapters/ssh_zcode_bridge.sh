#!/usr/bin/env bash
# ssh_zcode_bridge.sh — Safe SSH / Tailnet wrapper calling a remote `fleet-inbox` CLI (optional adapters / dispatch adapters).
#
# Security & Reliability Invariants:
# - Always uses `ssh -o BatchMode=yes -o ConnectTimeout=5` (zero interactive hang, <=5s fail-open).
# - Authenticates strictly via scoped `tier=delegate` `FLEET_INBOX_TOKEN` (from env or 0600 token file).
# - NEVER reads, uses, or forwards master `FLEET_INBOX_OPERATOR_KEY`.
# - Passes `FLEET_INBOX_TOKEN` via stdin to the remote shell (NEVER visible in `ps` argv on remote or local).
# - Returns structured single-line JSON on offline/unreachable SSH (`ERR_HARNESS_UNREACHABLE`).

set -euo pipefail

SSH_HOST="${FLEET_INBOX_SSH_HOST:-localhost}"
REMOTE_BIN="${FLEET_INBOX_REMOTE_BIN:-\$HOME/bin/fleet-inbox}"
TOKEN_FILE="${FLEET_INBOX_TOKEN_FILE:-$HOME/.fleet-inbox/delegate.token}"
DRY_RUN=0

usage() {
  cat <<'EOF' >&2
Usage: ssh_zcode_bridge.sh [--dry-run] [--host <ssh_host>] [--] <fleet-inbox args...>
Env:
  FLEET_INBOX_TOKEN       Scoped tier=delegate HMAC token (NEVER FLEET_INBOX_OPERATOR_KEY)
  FLEET_INBOX_TOKEN_FILE  Optional 0600 token file (default ~/.fleet-inbox/delegate.token)
  FLEET_INBOX_SSH_HOST    SSH target alias (default: localhost)
EOF
}

emit_err() {
  local code="$1"
  local msg="$2"
  local retryable="${3:-true}"
  printf '{"v":1,"ok":false,"code":"%s","harness":"zcode_ssh","retryable":%s,"error":"%s"}\n' \
    "$code" "$retryable" "${msg//\"/\\\"}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --host)
      [[ $# -ge 2 ]] || { emit_err "ERR_USAGE" "--host requires a value" "false"; exit 2; }
      SSH_HOST="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      break
      ;;
  esac
done

if [[ $# -eq 0 ]]; then
  emit_err "ERR_USAGE" "missing fleet-inbox subcommand arguments" "false"
  exit 2
fi

# Never allow master FLEET_INBOX_OPERATOR_KEY to be silently repurposed as an remote delegate token
unset FLEET_INBOX_OPERATOR_KEY

TOKEN="${FLEET_INBOX_TOKEN:-}"
if [[ -z "$TOKEN" && -f "$TOKEN_FILE" ]]; then
  # Enforce strict 0600 (or 0400) permissions on token file
  if stat -f '%Lp' "$TOKEN_FILE" >/dev/null 2>&1; then
    MODE="$(stat -f '%Lp' "$TOKEN_FILE")"
  else
    MODE="$(stat -c '%a' "$TOKEN_FILE")"
  fi
  if [[ "$MODE" != "600" && "$MODE" != "400" ]]; then
    emit_err "ERR_INSECURE_TOKEN_FILE" "refusing token file $TOKEN_FILE with mode $MODE (must be 600)" "false"
    exit 2
  fi
  TOKEN="$(head -n 1 "$TOKEN_FILE" | tr -d '\r\n')"
fi

if [[ -z "$TOKEN" ]]; then
  emit_err "ERR_AUTH_REQUIRED" "FLEET_INBOX_TOKEN (scoped delegate token) is not set" "false"
  exit 2
fi

# Build shell-escaped remote command (token is NEVER placed in argv!)
REMOTE_ARGS=""
for arg in "$@"; do
  printf -v escaped '%q' "$arg"
  REMOTE_ARGS+=" ${escaped}"
done

SSH_OPTS=(
  -o BatchMode=yes
  -o ConnectTimeout=5
  -o ServerAliveInterval=5
  -o ServerAliveCountMax=1
  -o StrictHostKeyChecking=accept-new
)

REMOTE_CMD="IFS= read -r FLEET_INBOX_TOKEN; export FLEET_INBOX_TOKEN; exec ${REMOTE_BIN}${REMOTE_ARGS}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '{"v":1,"ok":true,"dry_run":true,"harness":"zcode_ssh","ssh_host":"%s","ssh_opts":["BatchMode=yes","ConnectTimeout=5"],"token_via":"stdin_redacted","argc":%d}\n' \
    "${SSH_HOST//\"/\\\"}" "$#"
  exit 0
fi

set +e
OUT="$(printf '%s\n' "$TOKEN" | ssh "${SSH_OPTS[@]}" "$SSH_HOST" "$REMOTE_CMD" 2>&1)"
RC=$?
set -e

if [[ $RC -eq 255 ]]; then
  emit_err "ERR_HARNESS_UNREACHABLE" "SSH to ${SSH_HOST} failed (rc=255): ${OUT:0:200}" "true"
  exit 1
fi

printf '%s\n' "$OUT"
exit "$RC"
