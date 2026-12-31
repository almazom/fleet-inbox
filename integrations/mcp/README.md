# stdio MCP integration

`mcp/fleet-inbox-mcp.mjs` is a zero-dependency Node.js ESM server that exposes the `fleet-inbox` CLI over newline-delimited JSON-RPC 2.0 on stdin/stdout.

## Requirements

- Node.js 18 or newer.
- `fleet-inbox` installed on `PATH`, or set `FLEET_INBOX_CLI` to the executable.
- Python 3.11 or newer for the CLI.

## Start the server

```bash
node mcp/fleet-inbox-mcp.mjs
```

The server speaks MCP protocol `2024-11-05` and identifies itself as `fleet-inbox` version `0.1.0`.

## Client configuration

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

Run from the repository root, or set `FLEET_INBOX_CLI` and `FLEET_INBOX_DB` in the environment. The bridge pins `FLEET_INBOX_TRANSPORT` and `FLEET_INBOX_DB` for every CLI call so sends, polls, and claims cannot diverge between a Maildir spool and SQLite.

## Protocol contract

### Initialize

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
```

Response:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "protocolVersion": "2024-11-05",
    "capabilities": { "tools": {} },
    "serverInfo": { "name": "fleet-inbox", "version": "0.1.0" }
  }
}
```

Send `notifications/initialized` after initialization. It produces no response.

### List tools

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
```

### Call a tool

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "inbox_send",
    "arguments": {
      "from": "meta:local",
      "to": "worker:local",
      "kind": "task_dispatch",
      "priority": 1,
      "thread_id": "demo-001",
      "summary": "Review the patch"
    }
  }
}
```

Tool results are returned as MCP text content containing the CLI's single-line JSON envelope. `isError` is `true` when the CLI returns `ok: false`.

## Tools

| Tool | Required arguments | Purpose |
|---|---|---|
| `inbox_send` | `to`, `summary` | Send a durable envelope |
| `inbox_poll` | `to` | Peek without leasing |
| `inbox_claim` | `to`, `actor` | Lease the highest-priority eligible message |
| `inbox_ack` | `id`, `fence` | Acknowledge a leased message |
| `inbox_done` | `id`, `fence` | Finish with verdict and summary |
| `inbox_nack` | `id`, `fence` | Retry or dead-letter |
| `inbox_status` | none | Read queue or DLQ status |

## Errors

- Unknown method: JSON-RPC `-32601`.
- Unknown tool: JSON-RPC `-32602`.
- Tool execution failure: JSON-RPC `-32603` or MCP `isError: true` for CLI-level failures.
- Malformed JSON lines are ignored; the server does not write diagnostics to stdout.

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `FLEET_INBOX_CLI` | repository wrapper or `fleet-inbox` | CLI executable |
| `FLEET_INBOX_DB` | CLI default | SQLite database |
| `FLEET_INBOX_TRANSPORT` | `sqlite` | Pinned transport |
| `FLEET_INBOX_MCP_TIMEOUT_MS` | `20000` | Per-call CLI timeout |

## Security

MCP tool arguments are untrusted input. The bridge uses `execFile` with `shell: false`, never interpolates a shell command, and does not log tokens or message bodies. Treat the MCP server command as trusted executable code and review it before installation.

## License

MIT — see the repository root `LICENSE`.
