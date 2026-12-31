# fleet-inbox for DeepSeek Harness

This configuration-only DSH bundle mounts the zero-dependency `fleet-inbox` stdio MCP server through `@deepseek-ai/dsh-mcp-client`.

## What it exposes

After activation, DSH tools appear under the `mcp__fleet-inbox__` namespace:

- `inbox_send`
- `inbox_poll`
- `inbox_claim`
- `inbox_ack`
- `inbox_done`
- `inbox_nack`
- `inbox_status`

## Requirements

- DeepSeek Harness with the bundled MCP client available.
- Node.js 18 or newer.
- Python 3.11 or newer and the `fleet-inbox` CLI installed.

## Configure

From the repository root, set the root and database before starting DSH:

```bash
export FLEET_INBOX_ROOT="$(pwd)"
export FLEET_INBOX_DB="$HOME/.fleet-inbox/inbox.db"
export FLEET_INBOX_TRANSPORT=sqlite
```

`FLEET_INBOX_MCP_PATH` can override the default `mcp/fleet-inbox-mcp.mjs` entry point.

## Install

1. Open **Plugins → Add plugin** in DSH.
2. Select this directory: `integrations/dsh-plugin`.
3. Enable the bundle and start a new session.
4. Ask the agent to call `mcp__fleet-inbox__inbox_status`.

CLI equivalent:

```bash
dsh plugin --profile "${DSH_PROFILE:-web}" add "$FLEET_INBOX_ROOT/integrations/dsh-plugin"
```

## Verify

```text
mcp__fleet-inbox__inbox_status {}
```

A healthy result contains the CLI's JSON queue status. If activation fails, confirm `FLEET_INBOX_ROOT`, `FLEET_INBOX_DB`, Node.js, and the `fleet-inbox` executable.

## Security

- The bundle contains no dependencies or install scripts.
- The MCP server uses `execFile` with `shell: false`.
- Tokens stay in environment variables or DSH credential references; never commit them.
- MCP server commands are trusted executable code. Review the bridge before installation.

## Rollback

Remove `fleet-inbox-dsh` from the profile's bundle list and restart the DSH lane.

## License

MIT — see the repository root `LICENSE`.
