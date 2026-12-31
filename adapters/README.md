# Optional adapters

Adapters connect `fleet-inbox` to external harnesses and notification systems. They are optional and are not installed as console entry points.

| File | Purpose |
|---|---|
| [`__init__.py`](__init__.py) | Generic canonical URI to adapter session-ID mapping |
| [`dsh_adapter.py`](dsh_adapter.py) | Read-only DSH event reader and non-blocking RPC router |
| [`qoder_adapter.py`](qoder_adapter.py) | Fail-open health probe, dispatcher, and busy-session guard |
| [`mattermost_inbox_bridge.py`](mattermost_inbox_bridge.py) | Actionable-envelope routing with quiet-hours digest support |
| [`ssh_zcode_bridge.sh`](ssh_zcode_bridge.sh) | Token-safe SSH wrapper for a remote CLI |
| [`harness_hook.sh`](harness_hook.sh) | Non-blocking, token-gated shell hook |

## Configuration

Adapters use loopback defaults and environment overrides:

- `DSH_RPC_URL`, `DSH_SESSIONS_DB`
- `QODER_BRIDGE_URL`
- `MATTERMOST_URL`
- `FLEET_INBOX_HOST`, `FLEET_INBOX_NODE`
- `FLEET_INBOX_SSH_HOST`, `FLEET_INBOX_REMOTE_BIN`
- `FLEET_INBOX_TOKEN`, `FLEET_INBOX_TOKEN_FILE`
- `FLEET_INBOX_CLI`

Never pass tokens in command-line arguments. The SSH bridge sends the token over stdin.

## Smoke checks

```bash
bash -n adapters/ssh_zcode_bridge.sh adapters/harness_hook.sh
FLEET_INBOX_TOKEN=demo adapters/ssh_zcode_bridge.sh --dry-run status --json
FLEET_INBOX_TOKEN=demo adapters/harness_hook.sh --dry-run send --to role:meta-manager -s ping
python3 adapters/qoder_adapter.py --help
python3 adapters/mattermost_inbox_bridge.py --help
```
