# Using fleet-inbox in DSH

The bundle starts `mcp/fleet-inbox-mcp.mjs` as a stdio MCP server and registers its seven tools in DSH.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `FLEET_INBOX_ROOT` | current working directory | Repository root used to resolve the MCP entry point |
| `FLEET_INBOX_MCP_PATH` | `mcp/fleet-inbox-mcp.mjs` | Optional MCP entry-point override |
| `FLEET_INBOX_DB` | CLI default | SQLite database path |
| `FLEET_INBOX_TRANSPORT` | `sqlite` | Pinned MCP transport |

## Tool flow

1. `inbox_send` writes a durable envelope.
2. `inbox_poll` peeks without leasing.
3. `inbox_claim` leases the highest-priority eligible message.
4. `inbox_ack` records receipt.
5. `inbox_done` records the terminal verdict.
6. `inbox_nack` retries or dead-letters.
7. `inbox_status` reads queue or DLQ state.

## Limits

The bundle is configuration-only. It does not add a web UI, background worker, or custom DSH service. The MCP server command runs with the DSH process privileges and must be trusted.
