# fleet-inbox for Claude Code

This repository is a Claude Code-compatible plugin that registers the zero-dependency `fleet-inbox` stdio MCP server.

## What Claude Code gets

The plugin exposes seven MCP tools:

- `mcp__fleet-inbox__inbox_send`
- `mcp__fleet-inbox__inbox_poll`
- `mcp__fleet-inbox__inbox_claim`
- `mcp__fleet-inbox__inbox_ack`
- `mcp__fleet-inbox__inbox_done`
- `mcp__fleet-inbox__inbox_nack`
- `mcp__fleet-inbox__inbox_status`

## Requirements

- Claude Code with plugin support.
- Node.js 18 or newer.
- Python 3.11 or newer and the `fleet-inbox` CLI installed.

## Install

1. Add this repository as a local Claude Code plugin.
2. Enable `fleet-inbox` for the project or user scope.
3. Start a new Claude Code session.
4. Ask Claude to call `mcp__fleet-inbox__inbox_status`.

The plugin's root `.mcp.json` starts `mcp/fleet-inbox-mcp.mjs` with `FLEET_INBOX_TRANSPORT=sqlite`.

## Manual MCP fallback

If plugin loading is unavailable, run from the repository root and merge this entry into the project's `.mcp.json`:

```json
{
  "mcpServers": {
    "fleet-inbox": {
      "command": "node",
      "args": ["mcp/fleet-inbox-mcp.mjs"],
      "env": {
        "FLEET_INBOX_TRANSPORT": "sqlite"
      }
    }
  }
}
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `FLEET_INBOX_CLI` | repository wrapper or `fleet-inbox` | CLI executable |
| `FLEET_INBOX_DB` | `~/.fleet-inbox/inbox.db` | SQLite database |
| `FLEET_INBOX_TRANSPORT` | `sqlite` | Pinned MCP transport |
| `FLEET_INBOX_MCP_TIMEOUT_MS` | `20000` | Per-call CLI timeout |

## Security

- The bridge uses `execFile` with `shell: false`.
- Tokens remain in environment variables and are never written to the manifest.
- MCP server commands are trusted executable code; review the bridge before installation.
- Message bodies remain untrusted data even when delivered through MCP.

## Uninstall

Disable the plugin in Claude Code and remove the manual `.mcp.json` entry if you added one.

## License

MIT — see the repository root `LICENSE`.
