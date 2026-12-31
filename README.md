<p align="center">
  <img src="assets/hero-banner.svg" alt="fleet-inbox for agents" width="100%">
</p>

<p align="center">
  <strong>Lightweight, zero-dependency, post-human agent mailroom — Maildir + SQLite + Priority Queue &amp; Steer.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/v0.1.0-0d5cab?style=flat-square" alt="v0.1.0">
  <img src="https://img.shields.io/badge/python-3.11%2B-141413?style=flat-square" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/runtime_deps-0-0d5cab?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/audit-97%2F100_GO-141413?style=flat-square" alt="Export self-audit: 97 out of 100 GO">
  <img src="https://img.shields.io/badge/MIT-0d5cab?style=flat-square" alt="MIT">
</p>

---

### The problem

Agent work moves faster than human attention.

Chat threads forget. Retries duplicate. Offline workers lose context. Urgent steer messages get buried under routine progress reports.

### The idea

One durable mailbox. Send work, claim it with a fence, steer it when priorities change, and close it with a verdict.

```text
  producer ──► signed Maildir ──► SQLite priority queue ──► worker
                    ▲                    │
                    └──── offline bridge ─┘
                                 │
                          P0 steer overtakes P2
```

---

### Four rules

- **Durable by default.** SQLite WAL survives restarts; signed Maildir envelopes bridge offline workers.
- **No duplicate delivery.** Idempotency keys and monotonic lease fences make retries safe.
- **No silent loss.** TTL expiry, bounded retries, and a dead-letter queue keep failures visible.
- **Zero lock-in.** Files, SQLite, Unix sockets, and loopback HTTP. No cloud. No runtime packages.

---

### Try it in 30 seconds

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .

export FLEET_INBOX_DIR="$HOME/.fleet-inbox"
export FLEET_INBOX_DB="$FLEET_INBOX_DIR/inbox.db"
export FLEET_INBOX_TRANSPORT=sqlite
export FLEET_INBOX_NODE=local

# Send a task
fleet-inbox send \
  --from meta:local \
  --to worker:local \
  --kind task_dispatch \
  --priority 1 \
  --thread demo-001 \
  --summary "Review the patch" \
  --json

# Worker peeks, then claims with a fencing lease
fleet-inbox poll --to worker:local --json
CLAIM_JSON=$(fleet-inbox claim --to worker:local --actor worker:local --json)
MSG_ID=$(printf '%s' "$CLAIM_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
FENCE=$(printf '%s' "$CLAIM_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["lease_fence"])')

fleet-inbox ack --id "$MSG_ID" --fence "$FENCE" --json
fleet-inbox done --id "$MSG_ID" --fence "$FENCE" --summary "Patch reviewed" --json

# P0 urgent steer overtakes routine work
fleet-inbox send \
  --from meta:local \
  --to worker:local \
  --kind steer \
  --priority 0 \
  --thread demo-001 \
  --summary "Stop and use the safer approach" \
  --json
```

`poll` is read-only. `claim` (or `wait --claim`) is the normal leasing path. `ack` records receipt; `done` records the terminal verdict. A stale worker cannot mutate a message after its fence has advanced.

---

### Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="fleet-inbox architecture: ingress, identity, Maildir, SQLite priority queue, leases, and workers" width="100%">
</p>

`fleet-inbox` keeps the transport boring and the semantics strict.

- **Signed Maildir spool.** Atomic `tmp → new → cur → dead` moves, fsync-before-publish, bounded drains, and HMAC-verified identity preservation.
- **SQLite WAL queue.** `BEGIN IMMEDIATE` transactions, monotonic lease fences, indexed priority ordering, and crash-safe expired-lease reaping.
- **Idempotent enqueue.** `(from_actor, idempotency_key)` uniqueness prevents duplicate dispatches across retries and restarts.
- **Dead-letter queue.** Poison messages are quarantined with reason codes instead of silently dropped.
- **TTL and backoff.** Expiry is deterministic; `nack` applies exponential backoff before retry or explicit dead-lettering.
- **One-shot `consume`.** Atomically terminalizes eligible queued reports in one transaction. By default it consumes `progress` and `result_verdict`, leaving P0 alerts and questions untouched.
- **Hybrid quota snapshots.** Producers can merge several local provider CLIs into one normalized envelope; consumers select the latest `generated_utc` snapshot and route on remaining headroom. No quota provider is required or bundled.

### Transports

| Transport | Use case | Notes |
|---|---|---|
| `sqlite` | Explicit isolated database | Default when `--db` or `FLEET_INBOX_DB` is set |
| `maildir` | Offline or sandboxed producer | Signed spool; drain later |
| `uds` | Same-host daemon | Peer identity on macOS; token upgrade supported |
| `http` | Loopback service integration | Token-authenticated JSON + SSE |
| `auto` | Convenience | Prefers a live socket, then explicit HTTP, then SQLite |

The core server can expose a mountable `InboxRouter` for an embedding application.

### Configuration

All defaults are portable and can be overridden without code changes.

| Variable | Default | Purpose |
|---|---|---|
| `FLEET_INBOX_DIR` | `~/.fleet-inbox` | Base directory for DB, spool, socket, and key |
| `FLEET_INBOX_DB` | `<base>/inbox.db` | SQLite database path |
| `FLEET_INBOX_SPOOL_DIR` | `<base>/spool` | Maildir spool path |
| `FLEET_INBOX_SOCK` | `<base>/run/fleet-inbox.sock` | Unix socket path |
| `FLEET_INBOX_HMAC_KEY_PATH` | `<base>/hmac.key` | Dedicated signing key |
| `FLEET_INBOX_HOST` | `localhost` | Loopback host for optional HTTP integrations |
| `FLEET_INBOX_NODE` | `local` | Node label used in actor URIs |
| `FLEET_INBOX_DEFAULT_TZ` | `UTC` | IANA timezone for quiet hours |
| `FLEET_INBOX_TOKEN` | unset | Scoped bearer capability token |
| `FLEET_INBOX_OBS_DISABLE` | unset | Set `1` to disable optional telemetry |

### MCP

The zero-dependency Node ESM bridge in [`mcp/fleet-inbox-mcp.mjs`](mcp/fleet-inbox-mcp.mjs) exposes send, poll, claim, ack, done, nack, and status tools over stdio. It pins the configured database and transport to avoid split-brain between spooled sends and SQLite reads.

### Security summary

- HMAC tokens are scoped bearer capabilities; theft permits impersonation until expiry.
- The known-secret scrubber runs before SQLite WAL writes, but it is defense in depth, not DLP.
- Maildir assumes a trusted filesystem owner and downgrades unsigned spool authority.
- XML nonce fences delimit untrusted data; they are **not** a prompt-injection boundary.
- Same-user processes are outside the trust boundary.

Read [`SECURITY.md`](SECURITY.md) before deploying.

---

### Go deeper

- [Architecture & semantics](README.md#architecture)
- [Configuration](README.md#configuration)
- [MCP bridge](mcp/fleet-inbox-mcp.mjs)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [MIT License](LICENSE)

<p align="center"><em>Durable work. Clear priorities. No silent loss.</em></p>
